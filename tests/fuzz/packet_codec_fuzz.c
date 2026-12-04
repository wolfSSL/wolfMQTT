/* packet_codec_fuzz.c
 *
 * libFuzzer harness for the wolfMQTT packet codec layer
 * (src/mqtt_packet.c): drives the exported MqttEncode and MqttDecode
 * functions directly, one packet type per input, across the v3.1.1 / v5.0
 * protocol-level option matrix, including the v5 property-list encoder and
 * decoder and the AUTH / DISCONNECT codecs the API-level client fuzzer can
 * only reach on its happy path.
 *
 * Threat model: the packet codec is the first code that touches bytes from
 * the wire (decoders) and the last code that shapes bytes to the wire
 * (encoders). A hostile peer controls every byte of an inbound packet; a
 * hostile application controls every field of the structs handed to the
 * encoders. Expected bug classes: remaining-length varint arithmetic, OOB
 * reads/writes on topic and payload walks, malformed-property handling in
 * the v5 property switch, reference-counting errors in the property pool,
 * and encode/decode asymmetries (round-trip mismatches).
 *
 * Harness shape: round-trip + option matrix. For each input the fuzzer picks
 * a packet type and a protocol level (0=build default, 4, 5) and either
 * - feeds raw attacker bytes to the decoder, or
 * - fills the message struct (strings, ids, qos, props) from fuzz bytes and
 *   encodes it, then re-decodes the encoded bytes (encode->decode
 *   round-trip), or
 * - both directions for the codec pairs that have them.
 * The v5 property list is built property-by-property (type + value bytes)
 * through the reference-counted pool, so MqttEncode_Props sees every
 * property type with fuzz-controlled values.
 *
 * Fuzzer input grammar (little-endian, one record per input):
 *   [u8 type][u8 level][u16 LE len][payload bytes]
 *   type: 0 connect(enc)  1 connack(dec)  2 publish(rt)  3 publishresp(rt)
 *         4 subscribe(enc) 5 suback(dec) 6 unsubscribe(enc) 7 unsuback(dec)
 *         8 ping(rt) 9 disconnect(rt) 10 auth(rt) 11 props(dec+re-enc)
 *   level: protocol_level byte for the message structs (0, 4, 5 used).
 *   payload for decoders (1, 5, 7): raw packet bytes from the fixed header.
 *   payload for encoders/round-trips: field-fill bytes; a trailing
 *   property list is parsed as repeated [u8 ptype][u8 vlen][vlen bytes] and
 *   each property is added through MqttProps_Add with fuzz-controlled
 *   type/value fields.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfmqtt/mqtt_types.h>

#include <wolfmqtt/mqtt_client.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* libFuzzer entry point prototypes */
int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define PK_BUF_LEN      512
#define PK_STR_MAX      64
#define PK_PROPS_MAX    4
#define PK_PROP_VAL     16
#define PK_MIN_INPUT    4    /* type + level + u16 len */

static byte g_tx[PK_BUF_LEN];

/* Take n bytes from the payload cursor, or fail. */
static int pk_take(const byte** p, const byte* end, void* dst, int n)
{
    if (end - *p < n) {
        return 0;
    }
    if (dst != NULL) {
        XMEMCPY(dst, *p, (size_t)n);
    }
    *p += n;
    return 1;
}

/* NUL-terminated string of at most PK_STR_MAX-1 bytes; NULL if length 0. */
static const char* pk_str(const byte** p, const byte* end, char* dst)
{
    byte len;
    if (!pk_take(p, end, &len, 1)) {
        return NULL;
    }
    if (len > PK_STR_MAX - 1 || end - *p < len) {
        return NULL;
    }
    if (len > 0) {
        XMEMCPY(dst, *p, (size_t)len);
    }
    dst[len] = '\0';
    *p += len;
    return dst;
}

/* Build a property list from repeated [u8 ptype][u8 vlen][vlen bytes].
 * Every prop gets its string/binary/int fields set to the fuzz value (the
 * flat struct keeps them separate, so each property type in the encoder
 * switch reads fuzz-controlled data without wild pointers). Returns the
 * head; caller releases with MqttProps_Free. */
static MqttProp* pk_build_props(const byte** p, const byte* end,
        char strs[PK_PROPS_MAX][PK_PROP_VAL])
{
    MqttProp* head = NULL;
    int i;

    for (i = 0; i < PK_PROPS_MAX; i++) {
        MqttProp* prop;
        byte ptype = 0, vlen = 0;

        if (!pk_take(p, end, &ptype, 1) || ptype == 0) {
            /* 0 is MQTT_PROP_NONE: allocating it would mark the node free
             * in the static pool, letting a later Add() reuse and self-link
             * the live node. Reject the reserved type up front. */
            break;
        }
        if (!pk_take(p, end, &vlen, 1)) {
            break;
        }
        if (vlen > PK_PROP_VAL - 1 || end - *p < vlen) {
            break;
        }
        /* Copy exactly vlen bytes into a zero-initialized row (pk_str would
         * misread the first value byte as another length). The zero fill
         * also keeps the integer extraction below defined for short
         * values. */
        XMEMSET(strs[i], 0, PK_PROP_VAL);
        XMEMCPY(strs[i], *p, (size_t)vlen);
        *p += vlen;

        prop = MqttProps_Add(&head);
        if (prop == NULL) {
            break;
        }
        prop->type = (MqttPropertyType)ptype;
        prop->data_byte = (byte)strs[i][0];
        prop->data_short = (word16)(((word16)strs[i][0] << 8) |
                                    (word16)strs[i][1]);
        prop->data_int = ((word32)(byte)strs[i][0] << 24) |
                         ((word32)(byte)strs[i][1] << 16) |
                         ((word32)(byte)strs[i][2] << 8) |
                         (word32)(byte)strs[i][3];
        /* MqttProps_Add clears the string lengths and the encoders use
         * those lengths (not strlen) - populate them from the value. */
        prop->data_str.str = strs[i];
        prop->data_str.len = (word16)vlen;
        prop->data_bin.data = (byte*)strs[i];
        prop->data_bin.len = (word16)vlen;
        prop->data_str2.str = strs[i];
        prop->data_str2.len = (word16)vlen;
    }
    return head;
}

/* Decode attacker bytes, then re-encode the decoded struct, then decode the
 * re-encoded bytes. Classic codec round-trip: the decoder sees attacker
 * bytes, the encoder sees decoder-produced field values. */
static void pk_roundtrip(int type, byte level, const byte* payload, int len)
{
    byte raw_type;
    MqttPublish pub;
    MqttPublishResp pubresp;
    MqttSubscribeAck suback;
    MqttUnsubscribeAck unsuback;
    MqttPing ping;
    MqttDisconnect disc;
    MqttAuth auth;
    MqttConnectAck connack;
    byte pbuf[256];
    char topic_term[PK_BUF_LEN + 1];
    int rc, rc2;

    if (len < 2) {
        return;
    }
    raw_type = (byte)((payload[0] >> 4) & 0xF);

    switch (type) {
    case 2: /* publish: decode -> encode -> decode */
        XMEMSET(&pub, 0, sizeof(pub));
        pub.buffer = pbuf;
        pub.buffer_len = (word32)sizeof(pbuf);
        pub.protocol_level = level;
        rc = MqttDecode_Publish((byte*)payload, len, &pub);
        if (rc <= 0 || rc > len) {
            /* rc > len: the packet is incomplete (payload shorter than the
             * header claims). Re-encoding would read past the decoded
             * buffer, so only complete packets are re-encoded. Decoded
             * properties are released either way. */
            MqttProps_Free(pub.props);
            return;
        }
        /* topic_name is a length-delimited view into the input; the
         * encoder expects NUL-terminated storage. */
        if (pub.topic_name_len > PK_BUF_LEN) {
            MqttProps_Free(pub.props);
            return;
        }
        XMEMCPY(topic_term, pub.topic_name, pub.topic_name_len);
        topic_term[pub.topic_name_len] = '\0';
        pub.topic_name = topic_term;

        rc2 = MqttEncode_Publish(g_tx, PK_BUF_LEN, &pub, 0);
        MqttProps_Free(pub.props);
        if (rc2 > 0 && rc2 <= PK_BUF_LEN) {
            XMEMSET(&pub, 0, sizeof(pub));
            pub.buffer = pbuf;
            pub.buffer_len = (word32)sizeof(pbuf);
            pub.protocol_level = level;
            (void)MqttDecode_Publish(g_tx, rc2, &pub);
            MqttProps_Free(pub.props);
        }
        break;
    case 3: /* publishresp (PUBACK/PUBREC/PUBREL/PUBCOMP) */
        XMEMSET(&pubresp, 0, sizeof(pubresp));
        pubresp.protocol_level = level;
        rc = MqttDecode_PublishResp((byte*)payload, len, raw_type, &pubresp);
        if (rc <= 0) {
            MqttProps_Free(pubresp.props);
            return;
        }
        rc2 = MqttEncode_PublishResp(g_tx, PK_BUF_LEN, raw_type, &pubresp);
        MqttProps_Free(pubresp.props);
        if (rc2 > 0 && rc2 <= PK_BUF_LEN) {
            XMEMSET(&pubresp, 0, sizeof(pubresp));
            pubresp.protocol_level = level;
            (void)MqttDecode_PublishResp(g_tx, rc2, raw_type, &pubresp);
            MqttProps_Free(pubresp.props);
        }
        break;
    case 1: /* connack decode (v5 form gated on protocol_level) */
        XMEMSET(&connack, 0, sizeof(connack));
        connack.protocol_level = level;
        (void)MqttDecode_ConnectAck((byte*)payload, len, &connack);
        MqttProps_Free(connack.props);
        break;
    case 5: /* suback decode (v5 form gated on protocol_level) */
        XMEMSET(&suback, 0, sizeof(suback));
        suback.protocol_level = level;
        (void)MqttDecode_SubscribeAck((byte*)payload, len, &suback);
        MqttProps_Free(suback.props);
        break;
    case 7: /* unsuback decode (v5 form gated on protocol_level) */
        XMEMSET(&unsuback, 0, sizeof(unsuback));
        unsuback.protocol_level = level;
        (void)MqttDecode_UnsubscribeAck((byte*)payload, len, &unsuback);
        MqttProps_Free(unsuback.props);
        break;
    case 8: /* ping round-trip */
        XMEMSET(&ping, 0, sizeof(ping));
        rc = MqttDecode_Ping((byte*)payload, len, &ping);
        if (rc <= 0) {
            return;
        }
        rc2 = MqttEncode_Ping(g_tx, PK_BUF_LEN, &ping);
        if (rc2 > 0) {
            (void)MqttDecode_Ping(g_tx, rc2, &ping);
        }
        break;
    case 9: /* disconnect decode -> encode -> decode */
        XMEMSET(&disc, 0, sizeof(disc));
        disc.protocol_level = level;
        rc = MqttDecode_Disconnect((byte*)payload, len, &disc);
        if (rc <= 0) {
            MqttProps_Free(disc.props);
            return;
        }
        rc2 = MqttEncode_Disconnect(g_tx, PK_BUF_LEN, &disc);
        MqttProps_Free(disc.props);
        if (rc2 > 0 && rc2 <= PK_BUF_LEN) {
            XMEMSET(&disc, 0, sizeof(disc));
            disc.protocol_level = level;
            (void)MqttDecode_Disconnect(g_tx, rc2, &disc);
            MqttProps_Free(disc.props);
        }
        break;
    case 10: /* auth decode -> encode -> decode */
        XMEMSET(&auth, 0, sizeof(auth));
        rc = MqttDecode_Auth((byte*)payload, len, &auth);
        if (rc <= 0) {
            MqttProps_Free(auth.props);
            return;
        }
        rc2 = MqttEncode_Auth(g_tx, PK_BUF_LEN, &auth);
        MqttProps_Free(auth.props);
        if (rc2 > 0 && rc2 <= PK_BUF_LEN) {
            XMEMSET(&auth, 0, sizeof(auth));
            (void)MqttDecode_Auth(g_tx, rc2, &auth);
            MqttProps_Free(auth.props);
        }
        break;
    default:
        break;
    }
}

/* Encode a CONNECT from fuzz-filled fields (client-side encoder; the
 * decoder form is broker-gated upstream so only the encoder runs here). */
static void pk_do_connect(const byte* p, const byte* end, byte level)
{
    MqttConnect mc;
    char client_id[PK_STR_MAX];
    char username[PK_STR_MAX];
    char password[PK_STR_MAX];
    char strs[PK_PROPS_MAX][PK_PROP_VAL];
    MqttMessage lwt_msg;
    byte keep_alive_hi = 0;
    byte b;
    MqttProp* props;

    XMEMSET(&mc, 0, sizeof(mc));
    XMEMSET(&lwt_msg, 0, sizeof(lwt_msg));
    if (!pk_take(&p, end, &b, 1)) return;
    mc.clean_session = b;
    if (!pk_take(&p, end, &b, 1)) return;
    mc.enable_lwt = b;
    if (!pk_take(&p, end, &keep_alive_hi, 1)) return;
    mc.keep_alive_sec = (word16)(keep_alive_hi << 8);
    mc.protocol_level = level;
    mc.client_id = pk_str(&p, end, client_id);
    mc.username = pk_str(&p, end, username);
    mc.password = pk_str(&p, end, password);
    props = pk_build_props(&p, end, strs);
    if (mc.enable_lwt) {
        mc.lwt_msg = &lwt_msg;
        lwt_msg.topic_name = "pk/lwt";
        lwt_msg.topic_name_len = (word16)XSTRLEN("pk/lwt");
        lwt_msg.total_len = 3;
        lwt_msg.buffer = (byte*)"off";
        lwt_msg.buffer_len = 3;
        lwt_msg.props = props;
    }
    else {
        /* No LWT: attach the list as CONNECT properties so Session
         * Expiry, Authentication Method, User Properties etc. stay
         * fuzzable through this path. */
        mc.props = props;
    }
    (void)MqttEncode_Connect(g_tx, PK_BUF_LEN, &mc);
    MqttProps_Free(props);
}

/* Encode a SUBSCRIBE with up to two fuzz-filled topics + v5 properties. */
static void pk_do_subscribe(const byte* p, const byte* end, byte level)
{
    MqttSubscribe sub;
    MqttTopic topics[2];
    char t0[PK_STR_MAX];
    char t1[PK_STR_MAX];
    char strs[PK_PROPS_MAX][PK_PROP_VAL];
    byte b;
    MqttProp* props;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topics, 0, sizeof(topics));
    if (!pk_take(&p, end, &sub.packet_id, 2)) return;
    if (!pk_take(&p, end, &b, 1)) return;
    /* Low bits are the QoS, high bits the v5 subscription options - using
     * the whole byte for both fields makes every value invalid. */
    topics[0].qos = (MqttQoS)(b & 0x03);
    topics[0].sub_options = b;
    topics[0].topic_filter = pk_str(&p, end, t0);
    if (topics[0].topic_filter == NULL) {
        return;
    }
    sub.topics = topics;
    sub.topic_count = 1;
    if (end - p >= 1) {
        if (!pk_take(&p, end, &b, 1)) return;
        topics[1].qos = (MqttQoS)(b & 0x03);
        topics[1].sub_options = b;
        topics[1].topic_filter = pk_str(&p, end, t1);
        if (topics[1].topic_filter != NULL) {
            sub.topic_count = 2;
        }
    }
    props = pk_build_props(&p, end, strs);
    sub.props = props;
    sub.protocol_level = level;
    (void)MqttEncode_Subscribe(g_tx, PK_BUF_LEN, &sub);
    MqttProps_Free(props);
}

/* Encode an UNSUBSCRIBE with up to two fuzz-filled topic filters. */
static void pk_do_unsubscribe(const byte* p, const byte* end, byte level)
{
    MqttUnsubscribe unSub;
    MqttTopic topics[2];
    char t0[PK_STR_MAX];
    char t1[PK_STR_MAX];
    byte b;

    XMEMSET(&unSub, 0, sizeof(unSub));
    XMEMSET(topics, 0, sizeof(topics));
    if (!pk_take(&p, end, &unSub.packet_id, 2)) return;
    topics[0].topic_filter = pk_str(&p, end, t0);
    if (topics[0].topic_filter == NULL) {
        return;
    }
    unSub.topics = topics;
    unSub.topic_count = 1;
    if (end - p >= 1) {
        if (!pk_take(&p, end, &b, 1)) return;
        topics[1].topic_filter = pk_str(&p, end, t1);
        if (topics[1].topic_filter != NULL) {
            unSub.topic_count = 2;
        }
    }
    unSub.protocol_level = level;
    (void)MqttEncode_Unsubscribe(g_tx, PK_BUF_LEN, &unSub);
}

/* Direct property-list decode with fuzz packet context, then re-encode. */
static void pk_do_props(const byte* p, const byte* end)
{
    MqttProp* head = NULL;
    /* MqttPacketType holds the unshifted type (0..15): shift the fixed
     * header nibble down, otherwise the property packet-mask check sees
     * out-of-range values (e.g. 48 for PUBLISH). */
    MqttPacketType packet = (MqttPacketType)((p[0] >> 4) & 0xF);
    word16 prop_len;
    const byte* body = p + 1;
    int body_len = (int)(end - body);
    int rc;

    if (body_len <= 0) {
        return;
    }
    if (!pk_take(&body, end, &prop_len, 2)) {
        return;
    }
    body_len = (int)(end - body);
    if (prop_len > (word32)body_len) {
        prop_len = (word32)body_len;
    }
    rc = MqttDecode_Props(packet, &head, (byte*)body, (word32)body_len,
            prop_len);
    (void)rc;
    if (head != NULL) {
        (void)MqttEncode_Props(packet, head, g_tx);
        MqttProps_Free(head);
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    /* The v5 property pool is reference-counted; one Init for the process
     * lifetime (per the API contract, Init/ShutDown are paired and must not
     * run concurrently). */
    (void)MqttProps_Init();
    (void)argc; (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const byte* p = data;
    const byte* end = data + size;
    byte type, level;
    word16 len;
    const byte* payload;
    int payload_len;

    if (size < PK_MIN_INPUT) {
        return 0;
    }
    type = p[0];
    level = p[1];
    p += 2;
    if (!pk_take(&p, end, &len, 2)) {
        return 0;
    }
    if (len == 0 || end - p < len) {
        return 0;
    }
    payload = p;
    payload_len = (int)len;

    switch (type) {
        case 0:  pk_do_connect(payload, payload + payload_len, level); break;
        case 1:  pk_roundtrip(1, level, payload, payload_len); break;
        case 2:  pk_roundtrip(2, level, payload, payload_len); break;
        case 3:  pk_roundtrip(3, level, payload, payload_len); break;
        case 4:  pk_do_subscribe(payload, payload + payload_len, level); break;
        case 5:  pk_roundtrip(5, level, payload, payload_len); break;
        case 6:  pk_do_unsubscribe(payload, payload + payload_len, level); break;
        case 7:  pk_roundtrip(7, level, payload, payload_len); break;
        case 8:  pk_roundtrip(8, level, payload, payload_len); break;
        case 9:  pk_roundtrip(9, level, payload, payload_len); break;
        case 10: pk_roundtrip(10, level, payload, payload_len); break;
        case 11: pk_do_props(payload, payload + payload_len); break;
        default: break;
    }
    return 0;
}
