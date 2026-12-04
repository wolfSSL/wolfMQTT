/* sn_client_fuzz.c
 *
 * libFuzzer harness for the wolfMQTT MQTT-SN client (src/mqtt_sn_client.c,
 * src/mqtt_sn_packet.c). Built only when WOLFMQTT_SN is configured in.
 *
 * Threat model: MQTT-SN is a UDP datagram protocol for constrained networks;
 * the client's peer (a gateway or broker) is untrusted, so every datagram
 * that arrives is attacker-controlled. The harness drives the public
 * SN_Client_* API over a mock MqttNet whose read side serves fuzz-supplied
 * datagram frames and whose write side is fault-injectable. Expected bug
 * classes: 2-byte length field arithmetic and overflows, OOB reads/writes on
 * the TLV/topic/payload walk, use-after-free in the pending-response and
 * will-handshake state machines (both have upstream regression history),
 * leaks in topic/payload copies, and logic errors in retransmission and
 * reconnect paths.
 *
 * Mocks the MqttNet callbacks to serve raw MQTT-SN datagrams from the fuzzer
 * to the client's read path. SN_Packet_Read pulls the 2-byte header then the
 * remaining body with sequential reads, so each scripted frame is served in
 * byte-region order; MQTT_CLIENT_FLAG_IS_DTLS selects the datagram framing.
 * All state is per-iteration; the client struct is re-initialized for every
 * input, so LeakSanitizer sees exactly one client lifetime per input.
 *
 * Fuzzer input grammar (little-endian record headers, repeated until the
 * input ends):
 *
 *   gateway frame record: [u8 0x01][u16 len][len bytes of raw MQTT-SN
 *       datagram] -> queued as the next datagram the mock read() delivers
 *       (each frame is one datagram; frames are consumed in order)
 *   op record: [u8 0x02][u16 len][u8 opcode][payload bytes ...]
 *       opcode 0  connect        [u8 will_qos][u8 clean][u8 lwt][u16
 *                                keep_alive][u8 id_len][id][u8 wt_len][wt]
 *                                [u8 wm_len][wm]
 *       opcode 1  subscribe      [u8 qos][u8 topic_type][u16 packet_id]
 *                                [u8 topic_len][topic]
 *       opcode 2  publish        [u8 qos][u8 retain][u8 topic_type][u16
 *                                packet_id][u8 topic_len][topic][u16
 *                                payload_len][payload]
 *       opcode 3  unsubscribe    [u8 qos][u8 topic_type][u16 packet_id]
 *                                [u8 topic_len][topic]
 *       opcode 4  ping           [u8 id_len][id]
 *       opcode 5  disconnect     [u16 sleep_tmr]
 *       opcode 6  register       [u16 packet_id][u8 topic_len][topic]
 *       opcode 7  searchgw       [u8 radius]
 *       opcode 8  will topic upd [u8 qos][u8 retain][u8 topic_len][topic]
 *                                (topic_len 0 = NULL topic = delete form)
 *       opcode 9  will msg upd   [u8 msg_len][msg]
 *       opcode 10 waitmessage    - (drains one queued gateway datagram)
 *   control record: [u8 0xF0][u16 2][u8 op][u8 arg]
 *       op 0: write() returns MQTT_CODE_CONTINUE arg times before accepting
 *       op 1: next write() fails once (MQTT_CODE_ERROR_NETWORK)
 *       op 2: next read() fails once (MQTT_CODE_ERROR_NETWORK)
 *       op 3: read() makes no progress arg times before delivering
 *       op 4: write() accepts at most arg bytes per call
 *       op 5: each frame boundary returns MQTT_CODE_CONTINUE arg times
 *
 * Each op is pumped until it stops returning MQTT_CODE_CONTINUE or a 50-call
 * cap trips, mirroring how the upstream SN tests drive the blocking API on a
 * datagram transport (sn_connect_pump and friends in
 * tests/test_mqtt_sn_client.c). Ops never implicitly wait for responses: a
 * completed exchange consumes its response datagram, and unsolicited
 * datagrams are drained with the waitmessage op (10). If the cap trips
 * mid-operation the script stops, since the client keeps ownership of the
 * op's static storage and of the next write. Seed corpus (gen_sn_corpus.py)
 * contains full handshake sequences so the fuzzer starts inside the state
 * machines.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfmqtt/mqtt_types.h>

#ifdef WOLFMQTT_SN

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_sn_client.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* libFuzzer entry point prototypes */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Datagram transport limits (mirrors the upstream SN tests) */
#define FUZZ_MAX_FRAMES         8
#define FUZZ_MAX_FRAME_LEN      512
#define FUZZ_OUT_LEN            1024

/* Scripted-operation limits */
#define FUZZ_MAX_OPS            12
#define FUZZ_PUMP_MAX_ITERS     50
#define FUZZ_STR_MAX            64      /* topics, client ids */
#define FUZZ_PAYLOAD_MAX        128
#define FUZZ_MIN_INPUT_SIZE     3       /* one record header */

/* Record selectors */
#define FUZZ_REC_GATEWAY        0x01
#define FUZZ_REC_OP             0x02
#define FUZZ_REC_CTRL           0xF0

typedef struct FuzzMockNet {
    /* scripted gateway datagrams */
    const byte* in_frame[FUZZ_MAX_FRAMES];
    int         in_len[FUZZ_MAX_FRAMES];
    int         in_count;
    int         in_idx;
    int         in_off;
    int         continues;      /* CONTINUEs left before current frame */
    int         continues_cfg;  /* CONTINUEs armed at each frame boundary */

    byte        out[FUZZ_OUT_LEN];
    int         out_len;

    int         write_fail_rc;      /* if nonzero, next write fails once */
    int         write_continue;     /* CONTINUEs before accepting a write */
    int         write_zero;         /* zero-progress writes before accepting */
    int         write_chunk;        /* max bytes per write accepted, 0=off */
    int         read_fail;          /* if nonzero, next read fails once */
    int         read_zero;          /* zero-progress reads before delivering */
} FuzzMockNet;

/* Per-iteration client state (client re-initialized for every input) */
static MqttClient  g_client;
static MqttNet     g_mqttNet;
static FuzzMockNet g_mock;
static byte        g_tx[512];
static byte        g_rx[512];

/* Take n bytes from the payload cursor, or fail the op. */
static int fuzz_take(const byte** p, const byte* end, void* dst, int n)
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

/* Inbound PUBLISH callback: accept everything. Returning an error here
 * makes SN_Client_HandlePacket drop the packet before it can send
 * PUBACK/PUBREC or record inbound QoS 2 state, leaving the receive-side
 * state machines unreachable. */
static int fuzz_publish_cb(MqttClient* client, MqttMessage* message,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)message;
    (void)msg_new;
    (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* NUL-terminated string of at most FUZZ_STR_MAX-1 bytes. */
static int fuzz_str(const byte** p, const byte* end, char* dst)
{
    byte len;
    if (!fuzz_take(p, end, &len, 1)) {
        return 0;
    }
    if (len > FUZZ_STR_MAX - 1 || end - *p < len) {
        return 0;
    }
    if (len > 0) {
        XMEMCPY(dst, *p, (size_t)len);
    }
    dst[len] = '\0';
    *p += len;
    return 1;
}

static int mock_connect(void *ctx, const char* host, word16 port,
        int timeout_ms)
{
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mock_disconnect(void *ctx)
{
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static int mock_write(void *ctx, const byte* buf, int buf_len, int timeout_ms)
{
    FuzzMockNet* net = (FuzzMockNet*)ctx;
    (void)timeout_ms;

    if (net->write_fail_rc != 0) {
        int rc = net->write_fail_rc;
        net->write_fail_rc = 0;
        return rc;
    }
    if (net->write_continue > 0) {
        net->write_continue--;
        return MQTT_CODE_CONTINUE;
    }
    if (net->write_zero > 0) {
        net->write_zero--;
        return 0;
    }
    if (net->write_chunk > 0 && buf_len > net->write_chunk) {
        buf_len = net->write_chunk;
    }
    if (buf_len > 0 && net->out_len + buf_len <= FUZZ_OUT_LEN) {
        XMEMCPY(&net->out[net->out_len], buf, (size_t)buf_len);
        net->out_len += buf_len;
    }
    return buf_len;
}

static int mock_read(void *ctx, byte* buf, int buf_len, int timeout_ms)
{
    FuzzMockNet* net = (FuzzMockNet*)ctx;
    int avail, n;
    (void)timeout_ms;

    if (net->read_fail != 0) {
        int rc = net->read_fail;
        net->read_fail = 0;
        return rc;
    }
    if (net->in_idx >= net->in_count) {
        return MQTT_CODE_CONTINUE; /* nothing left to deliver */
    }
    /* At a frame boundary, optionally simulate "would block" first. */
    if (net->in_off == 0 && net->continues > 0) {
        net->continues--;
        return MQTT_CODE_CONTINUE;
    }
    if (net->read_zero > 0) {
        net->read_zero--;
        return 0;
    }
    avail = net->in_len[net->in_idx] - net->in_off;
    n = (buf_len < avail) ? buf_len : avail;
    XMEMCPY(buf, &net->in_frame[net->in_idx][net->in_off], (size_t)n);
    net->in_off += n;
    if (net->in_off >= net->in_len[net->in_idx]) {
        net->in_idx++;
        net->in_off = 0;
        net->continues = net->continues_cfg;
    }
    return n;
}

/* peek is required by MqttSocket for the non-DTLS SN path; the DTLS framing
 * used here never calls it, but keep a real non-consuming implementation so
 * any code that does call it is exercised. */
static int mock_peek(void *ctx, byte* buf, int buf_len, int timeout_ms)
{
    FuzzMockNet* net = (FuzzMockNet*)ctx;
    int avail, n;
    (void)timeout_ms;

    if (net->in_idx >= net->in_count) {
        return MQTT_CODE_CONTINUE;
    }
    if (net->in_off == 0 && net->continues > 0) {
        return MQTT_CODE_CONTINUE;
    }
    avail = net->in_len[net->in_idx] - net->in_off;
    n = (buf_len < avail) ? buf_len : avail;
    XMEMCPY(buf, &net->in_frame[net->in_idx][net->in_off], (size_t)n);
    return n;
}

static void fuzz_net_init(FuzzMockNet* net, MqttNet* mqttNet)
{
    XMEMSET(mqttNet, 0, sizeof(*mqttNet));
    mqttNet->context = net;
    mqttNet->connect = mock_connect;
    mqttNet->disconnect = mock_disconnect;
    mqttNet->read = mock_read;
    mqttNet->write = mock_write;
    mqttNet->peek = mock_peek;
    XMEMSET(net, 0, sizeof(*net));
}

/* Pump one SN API call until it stops returning MQTT_CODE_CONTINUE or the
 * iteration cap trips (same pattern as the upstream tests' pump helpers: the
 * per-op struct carries the handshake state across iterations).
 * fuzz_pump_completed reports which of the two happened: if the cap tripped,
 * the operation is still in progress and the client keeps ownership of the
 * (static) op storage and of the next write. */
static int fuzz_pump_completed;

#define FUZZ_PUMP(call)                       \
    do {                                      \
        int rc = MQTT_CODE_CONTINUE;          \
        int i;                                \
        for (i = 0; i < FUZZ_PUMP_MAX_ITERS && rc == MQTT_CODE_CONTINUE; \
                i++) {                        \
            rc = (call);                      \
        }                                     \
        fuzz_pump_completed = (rc != MQTT_CODE_CONTINUE); \
    } while (0)

static int fuzz_do_connect(const byte* p, const byte* end)
{
    static SN_Connect mc;
    char client_id[FUZZ_STR_MAX];
    char will_topic[FUZZ_STR_MAX];
    byte will_msg[FUZZ_PAYLOAD_MAX];
    int will_msg_len = 0;
    byte b, wt_len, id_len;

    XMEMSET(&mc, 0, sizeof(mc));
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    mc.will.qos = b;
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    mc.clean_session = b;
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    mc.enable_lwt = b;
    if (!fuzz_take(&p, end, &mc.keep_alive_sec, 2)) return 0;
    if (!fuzz_take(&p, end, &id_len, 1)) return 0;
    if (id_len > FUZZ_STR_MAX - 1 || end - p < id_len) return 0;
    if (id_len > 0) XMEMCPY(client_id, p, id_len);
    client_id[id_len] = '\0';
    p += id_len;
    if (!fuzz_take(&p, end, &wt_len, 1)) return 0;
    if (wt_len > FUZZ_STR_MAX - 1 || end - p < wt_len) return 0;
    if (wt_len > 0) XMEMCPY(will_topic, p, wt_len);
    will_topic[wt_len] = '\0';
    p += wt_len;
    if (!fuzz_take(&p, end, &will_msg_len, 1)) return 0;
    if (will_msg_len < 0) return 0;
    if (will_msg_len > FUZZ_PAYLOAD_MAX || end - p < will_msg_len) return 0;
    if (will_msg_len > 0) XMEMCPY(will_msg, p, (size_t)will_msg_len);
    p += will_msg_len;

    mc.client_id = client_id;
    mc.protocol_level = SN_PROTOCOL_ID;
    if (mc.enable_lwt) {
        mc.will.willTopic = will_topic;
        mc.will.willMsg = will_msg;
        mc.will.willMsgLen = (word16)will_msg_len;
    }
    FUZZ_PUMP(SN_Client_Connect(&g_client, &mc));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_subscribe(const byte* p, const byte* end)
{
    static SN_Subscribe sub;
    char topic[FUZZ_STR_MAX];
    byte b;

    XMEMSET(&sub, 0, sizeof(sub));
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    sub.qos = b;
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    sub.topic_type = b;
    if (!fuzz_take(&p, end, &sub.packet_id, 2)) return 0;
    if (!fuzz_str(&p, end, topic)) return 0;
    sub.topicNameId = topic;
    FUZZ_PUMP(SN_Client_Subscribe(&g_client, &sub));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_publish(const byte* p, const byte* end)
{
    static SN_Publish pub;
    char topic[FUZZ_STR_MAX];
    byte payload[FUZZ_PAYLOAD_MAX];
    int payload_len = 0;
    byte b;

    XMEMSET(&pub, 0, sizeof(pub));
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    pub.qos = (MqttQoS)b;
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    pub.retain = b;
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    pub.topic_type = b;
    if (!fuzz_take(&p, end, &pub.packet_id, 2)) return 0;
    if (!fuzz_str(&p, end, topic)) return 0;
    if (!fuzz_take(&p, end, &payload_len, 2)) return 0;
    if (payload_len < 0) return 0;
    if (payload_len > FUZZ_PAYLOAD_MAX || end - p < payload_len) return 0;
    if (payload_len > 0) XMEMCPY(payload, p, (size_t)payload_len);
    p += payload_len;

    pub.topic_name = topic;
    pub.topic_name_len = (word16)XSTRLEN(topic);
    pub.total_len = (word32)payload_len;
    pub.buffer = payload;
    pub.buffer_len = (word32)payload_len;
    FUZZ_PUMP(SN_Client_Publish(&g_client, &pub));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_unsubscribe(const byte* p, const byte* end)
{
    static SN_Unsubscribe unSub;
    char topic[FUZZ_STR_MAX];
    byte b;

    XMEMSET(&unSub, 0, sizeof(unSub));
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    unSub.qos = b;
    if (!fuzz_take(&p, end, &b, 1)) return 0;
    unSub.topic_type = b;
    if (!fuzz_take(&p, end, &unSub.packet_id, 2)) return 0;
    if (!fuzz_str(&p, end, topic)) return 0;
    unSub.topicNameId = topic;
    FUZZ_PUMP(SN_Client_Unsubscribe(&g_client, &unSub));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_ping(const byte* p, const byte* end)
{
    static SN_PingReq ping;
    char client_id[FUZZ_STR_MAX];
    int id_len = 0;

    XMEMSET(&ping, 0, sizeof(ping));
    if (!fuzz_take(&p, end, &id_len, 1)) return 0;
    if (id_len < 0) return 0;
    if (id_len > FUZZ_STR_MAX - 1 || end - p < id_len) return 0;
    if (id_len > 0) {
        XMEMCPY(client_id, p, id_len);
        client_id[id_len] = '\0';
        ping.clientId = client_id;
    }
    p += id_len;
    FUZZ_PUMP(SN_Client_Ping(&g_client, &ping));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_disconnect(const byte* p, const byte* end)
{
    static SN_Disconnect disc;
    XMEMSET(&disc, 0, sizeof(disc));
    if (!fuzz_take(&p, end, &disc.sleepTmr, 2)) return 0;
    FUZZ_PUMP(SN_Client_Disconnect_ex(&g_client, &disc));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_register(const byte* p, const byte* end)
{
    static SN_Register reg;
    char topic[FUZZ_STR_MAX];

    XMEMSET(&reg, 0, sizeof(reg));
    if (!fuzz_take(&p, end, &reg.packet_id, 2)) return 0;
    if (!fuzz_str(&p, end, topic)) return 0;
    reg.topicName = topic;
    FUZZ_PUMP(SN_Client_Register(&g_client, &reg));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_searchgw(const byte* p, const byte* end)
{
    static SN_SearchGw search;
    byte radius = 0;
    if (!fuzz_take(&p, end, &radius, 1)) return 0;
    XMEMSET(&search, 0, sizeof(search));
    search.radius = radius;
    FUZZ_PUMP(SN_Client_SearchGW(&g_client, &search));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_will_topic_upd(const byte* p, const byte* end)
{
    /* SN_Client_WillTopicUpdate takes a full SN_Will (it fills will->resp
     * with the gateway's WILLTOPICRESP). An empty topic (len 0) sends the
     * MQTT-SN 1.2 section 5.4.19 delete form (willTopic == NULL). */
    static SN_Will will;
    char topic[FUZZ_STR_MAX];
    byte qos = 0, retain = 0;
    int topic_len = 0;

    XMEMSET(&will, 0, sizeof(will));
    if (!fuzz_take(&p, end, &qos, 1)) return 0;
    if (!fuzz_take(&p, end, &retain, 1)) return 0;
    if (!fuzz_take(&p, end, &topic_len, 1)) return 0;
    if (topic_len < 0) return 0;
    if (topic_len > FUZZ_STR_MAX - 1 || end - p < topic_len) return 0;
    if (topic_len > 0) {
        XMEMCPY(topic, p, topic_len);
        topic[topic_len] = '\0';
        will.willTopic = topic;
    }
    p += topic_len;
    will.qos = qos;
    will.retain = retain;
    FUZZ_PUMP(SN_Client_WillTopicUpdate(&g_client, &will));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

static int fuzz_do_will_msg_upd(const byte* p, const byte* end)
{
    /* SN_Client_WillMsgUpdate takes a full SN_Will; willMsgLen must carry
     * the message length (the struct has no NUL-termination contract). */
    static SN_Will will;
    byte msg[FUZZ_PAYLOAD_MAX];
    int msg_len = 0;

    XMEMSET(&will, 0, sizeof(will));
    if (!fuzz_take(&p, end, &msg_len, 1)) return 0;
    if (msg_len < 0) return 0;
    if (msg_len > FUZZ_PAYLOAD_MAX || end - p < msg_len) return 0;
    if (msg_len > 0) XMEMCPY(msg, p, (size_t)msg_len);
    p += msg_len;
    will.willMsg = msg;
    will.willMsgLen = (word16)msg_len;
    FUZZ_PUMP(SN_Client_WillMsgUpdate(&g_client, &will));
    if (!fuzz_pump_completed) {
        return 1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const byte* p = data;
    const byte* end = data + size;
    int ops = 0;
    int rc;

    if (size < FUZZ_MIN_INPUT_SIZE) {
        return 0;
    }

    fuzz_net_init(&g_mock, &g_mqttNet);
    XMEMSET(&g_client, 0, sizeof(g_client));
    rc = MqttClient_Init(&g_client, &g_mqttNet, fuzz_publish_cb,
            g_tx, (int)sizeof(g_tx), g_rx, (int)sizeof(g_rx),
            100 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }
    /* MQTT-SN runs over datagrams; select the datagram framing in the SN
     * packet reader (no TLS is enabled, so this only affects read framing). */
    (void)MqttClient_Flags(&g_client, 0, MQTT_CLIENT_FLAG_IS_DTLS);

    while (p + 3 <= end && ops < FUZZ_MAX_OPS) {
        const byte sel = p[0];
        const byte* rec;
        const byte* rec_end;
        word16 len;

        /* consume the selector byte before reading the record length */
        if (!fuzz_take(&p, end, NULL, 1)) break;
        if (!fuzz_take(&p, end, &len, 2)) break;
        if (len == 0 || end - p < len) break;
        rec = p;
        rec_end = rec + len;
        p = rec_end;
        ops++;

        if (sel == FUZZ_REC_GATEWAY) {
            /* queue one gateway datagram */
            if (g_mock.in_count < FUZZ_MAX_FRAMES &&
                    len <= FUZZ_MAX_FRAME_LEN) {
                g_mock.in_frame[g_mock.in_count] = rec;
                g_mock.in_len[g_mock.in_count] = len;
                g_mock.in_count++;
            }
        }
        else if (sel == FUZZ_REC_CTRL && len == 2) {
            byte op = rec[0];
            byte arg = rec[1];
            switch (op) {
                case 0: g_mock.write_continue = arg; break;
                case 1: g_mock.write_fail_rc = MQTT_CODE_ERROR_NETWORK; break;
                case 2: g_mock.read_fail = MQTT_CODE_ERROR_NETWORK; break;
                case 3: g_mock.read_zero = arg; break;
                case 4: g_mock.write_chunk = arg; break;
                case 5: g_mock.continues_cfg = arg;
                        g_mock.continues = arg; break;
                default: break;
            }
        }
        else if (sel == FUZZ_REC_OP && len >= 1) {
            int exhausted;
            byte op = rec[0];
            const byte* ap = rec + 1;
            const byte* aend = rec_end;
            switch (op) {
                case 0:  exhausted = fuzz_do_connect(ap, aend); break;
                case 1:  exhausted = fuzz_do_subscribe(ap, aend); break;
                case 2:  exhausted = fuzz_do_publish(ap, aend); break;
                case 3:  exhausted = fuzz_do_unsubscribe(ap, aend); break;
                case 4:  exhausted = fuzz_do_ping(ap, aend); break;
                case 5:  exhausted = fuzz_do_disconnect(ap, aend); break;
                case 6:  exhausted = fuzz_do_register(ap, aend); break;
                case 7:  exhausted = fuzz_do_searchgw(ap, aend); break;
                case 8:  exhausted = fuzz_do_will_topic_upd(ap, aend); break;
                case 9:  exhausted = fuzz_do_will_msg_upd(ap, aend); break;
                case 10: (void)SN_Client_WaitMessage(&g_client, 0);
                         exhausted = 0; break;
                default: exhausted = 0; break;
            }
            if (exhausted) {
                /* Pump cap tripped with the operation still in progress:
                 * the client owns the next write and keeps a pointer into
                 * the (static) op storage. Stop the script instead of
                 * queueing work that would stall behind it; the storage
                 * stays alive for the client's unwind below. */
                break;
            }
        }
    }

    (void)MqttClient_NetDisconnect(&g_client);
    /* Balance MqttClient_Init: releases the client's contexts - in
     * multithreaded builds a re-init without DeInit would overwrite
     * initialized locks and leak the property-lock reference. */
    MqttClient_DeInit(&g_client);
    return 0;
}

#endif /* WOLFMQTT_SN */
