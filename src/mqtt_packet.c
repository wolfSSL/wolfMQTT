/* mqtt_packet.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfMQTT.
 *
 * wolfMQTT is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfMQTT is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* Include the autoconf generated config.h */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_packet.h"

#ifdef WOLFMQTT_V5
struct MqttPropMatrix {
    MqttPropertyType prop;
    MqttDataType data;
    word16 packet_type_mask; /* allowed packets */
};
/* Will Properties have their own allow-list [MQTT-3.1.3.2]. Packet type 0 is
 * reserved and never sent, so its bit marks the Will scope. */
#define MQTT_PROP_SCOPE_WILL MQTT_PACKET_TYPE_RESERVED
static const struct MqttPropMatrix gPropMatrix[] = {
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_PAYLOAD_FORMAT_IND,         MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PROP_SCOPE_WILL) |
        (1 << MQTT_PACKET_TYPE_PUBLISH) },
    { MQTT_PROP_MSG_EXPIRY_INTERVAL,        MQTT_DATA_TYPE_INT,
        (1 << MQTT_PROP_SCOPE_WILL) |
        (1 << MQTT_PACKET_TYPE_PUBLISH) },
    { MQTT_PROP_CONTENT_TYPE,               MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PROP_SCOPE_WILL) |
        (1 << MQTT_PACKET_TYPE_PUBLISH) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_RESP_TOPIC,                 MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PROP_SCOPE_WILL) |
        (1 << MQTT_PACKET_TYPE_PUBLISH) },
    { MQTT_PROP_CORRELATION_DATA,           MQTT_DATA_TYPE_BINARY,
        (1 << MQTT_PROP_SCOPE_WILL) |
        (1 << MQTT_PACKET_TYPE_PUBLISH) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_SUBSCRIPTION_ID,            MQTT_DATA_TYPE_VAR_INT,
        (1 << MQTT_PACKET_TYPE_PUBLISH) |
        (1 << MQTT_PACKET_TYPE_SUBSCRIBE) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_SESSION_EXPIRY_INTERVAL,    MQTT_DATA_TYPE_INT,
        (1 << MQTT_PACKET_TYPE_CONNECT) |
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) |
        (1 << MQTT_PACKET_TYPE_DISCONNECT) },
    { MQTT_PROP_ASSIGNED_CLIENT_ID,         MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_SERVER_KEEP_ALIVE,          MQTT_DATA_TYPE_SHORT,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_AUTH_METHOD,                MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PACKET_TYPE_CONNECT) |
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) |
        (1 << MQTT_PACKET_TYPE_AUTH) },
    { MQTT_PROP_AUTH_DATA,                  MQTT_DATA_TYPE_BINARY,
        (1 << MQTT_PACKET_TYPE_CONNECT) |
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) |
        (1 << MQTT_PACKET_TYPE_AUTH) },
    { MQTT_PROP_REQ_PROB_INFO,              MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT) },
    { MQTT_PROP_WILL_DELAY_INTERVAL,        MQTT_DATA_TYPE_INT,
        (1 << MQTT_PROP_SCOPE_WILL) },
    { MQTT_PROP_REQ_RESP_INFO,              MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT) },
    { MQTT_PROP_RESP_INFO,                  MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_SERVER_REF,                 MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) |
        (1 << MQTT_PACKET_TYPE_DISCONNECT) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_REASON_STR,                 MQTT_DATA_TYPE_STRING,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) |
        (1 << MQTT_PACKET_TYPE_PUBLISH_ACK) |
        (1 << MQTT_PACKET_TYPE_PUBLISH_REC) |
        (1 << MQTT_PACKET_TYPE_PUBLISH_REL) |
        (1 << MQTT_PACKET_TYPE_PUBLISH_COMP) |
        (1 << MQTT_PACKET_TYPE_SUBSCRIBE_ACK) |
        (1 << MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK) |
        (1 << MQTT_PACKET_TYPE_DISCONNECT) |
        (1 << MQTT_PACKET_TYPE_AUTH) },
    { MQTT_PROP_NONE, MQTT_DATA_TYPE_NONE, 0 },
    { MQTT_PROP_RECEIVE_MAX,                MQTT_DATA_TYPE_SHORT,
        (1 << MQTT_PACKET_TYPE_CONNECT) |
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_TOPIC_ALIAS_MAX,            MQTT_DATA_TYPE_SHORT,
        (1 << MQTT_PACKET_TYPE_CONNECT) |
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_TOPIC_ALIAS,                MQTT_DATA_TYPE_SHORT,
        (1 << MQTT_PACKET_TYPE_PUBLISH) },
    { MQTT_PROP_MAX_QOS,                    MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_RETAIN_AVAIL,               MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_USER_PROP,                  MQTT_DATA_TYPE_STRING_PAIR,
        0xFFFF /* ALL */ },
    { MQTT_PROP_MAX_PACKET_SZ,              MQTT_DATA_TYPE_INT,
        (1 << MQTT_PACKET_TYPE_CONNECT) |
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_WILDCARD_SUB_AVAIL,         MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_SUBSCRIPTION_ID_AVAIL,      MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_SHARED_SUBSCRIPTION_AVAIL, MQTT_DATA_TYPE_BYTE,
        (1 << MQTT_PACKET_TYPE_CONNECT_ACK) },
    { MQTT_PROP_TYPE_MAX, MQTT_DATA_TYPE_NONE, 0 }
};


/* WOLFMQTT_DYN_PROP allows property allocation using malloc */
#ifndef WOLFMQTT_DYN_PROP

/* Property structure allocation array. Property type equal
   to zero indicates unused element. */
static MqttProp clientPropStack[MQTT_MAX_PROPS];

#ifdef WOLFMQTT_MULTITHREAD
static volatile int clientPropStack_lockInit = 0;
static wm_Sem clientPropStack_lock;
#endif
#endif /* WOLFMQTT_DYN_PROP */
#endif /* WOLFMQTT_V5 */

/* Positive return value is header length, zero or negative indicates error */
static int MqttEncode_FixedHeader(byte *tx_buf, int tx_buf_len, int remain_len,
    byte type, byte retain, byte qos, byte duplicate)
{
    int header_len;
    MqttPacket* header = (MqttPacket*)tx_buf;

    /* make sure destination buffer has space for header */
    if (tx_buf_len < MQTT_PACKET_MAX_LEN_BYTES+1) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

    /* Encode fixed header */
    header->type_flags = MQTT_PACKET_TYPE_SET(type) | MQTT_PACKET_FLAGS_SET(0);
    if (retain) {
        header->type_flags |= MQTT_PACKET_FLAGS_SET(MQTT_PACKET_FLAG_RETAIN);
    }
    if (qos) {
        header->type_flags |= MQTT_PACKET_FLAGS_SET_QOS(qos);
    }
    if (duplicate) {
        header->type_flags |=
            MQTT_PACKET_FLAGS_SET(MQTT_PACKET_FLAG_DUPLICATE);
    }

    /* Encode the length remaining into the header */
    header_len = MqttEncode_Vbi(header->len, remain_len);
    if (header_len > 0) {
        header_len++; /* Add one for type and flags */
    }

    (void) tx_buf_len;

    return header_len;
}

/* [MQTT-2.2.2-2] Required fixed-header reserved-flag values per packet type.
 * PUBLISH (type 3) carries DUP/QoS/RETAIN and is validated separately. */
static int FixedHeaderFlagsExpected(byte type, byte *expected)
{
    switch (type) {
        case MQTT_PACKET_TYPE_CONNECT:
        case MQTT_PACKET_TYPE_CONNECT_ACK:
        case MQTT_PACKET_TYPE_PUBLISH_ACK:
        case MQTT_PACKET_TYPE_PUBLISH_REC:
        case MQTT_PACKET_TYPE_PUBLISH_COMP:
        case MQTT_PACKET_TYPE_SUBSCRIBE_ACK:
        case MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK:
        case MQTT_PACKET_TYPE_PING_REQ:
        case MQTT_PACKET_TYPE_PING_RESP:
        case MQTT_PACKET_TYPE_DISCONNECT:
        case MQTT_PACKET_TYPE_AUTH:
            *expected = 0x0;
            return 1;
        case MQTT_PACKET_TYPE_PUBLISH_REL:
        case MQTT_PACKET_TYPE_SUBSCRIBE:
        case MQTT_PACKET_TYPE_UNSUBSCRIBE:
            *expected = 0x2;
            return 1;
        default:
            return 0;
    }
}

/* [MQTT-3.9.3-2] Validate a SUBACK return code against the spec-allowed
 * set. v3.1.1 section 3.9.3 restricts the payload to exactly four values
 * {0x00, 0x01, 0x02, 0x80}. v5 section 3.9.3 broadens the set to include
 * additional Reason Codes (Implementation specific error, Not authorized,
 * Topic Filter invalid, Packet Identifier in use, Quota exceeded,
 * Shared Subscriptions not supported, Subscription Identifiers not
 * supported, Wildcard Subscriptions not supported). Anything outside
 * the level-appropriate set is reserved and MUST be treated as
 * malformed. protocol_level is taken as a byte (not enum) so callers
 * that don't compile WOLFMQTT_V5 can still pass 0 unambiguously. */
int MqttPacket_SubAckReturnCodeValid(byte code, byte protocol_level)
{
    if (code == MQTT_SUBSCRIBE_ACK_CODE_SUCCESS_MAX_QOS0 ||
        code == MQTT_SUBSCRIBE_ACK_CODE_SUCCESS_MAX_QOS1 ||
        code == MQTT_SUBSCRIBE_ACK_CODE_SUCCESS_MAX_QOS2 ||
        code == MQTT_SUBSCRIBE_ACK_CODE_FAILURE) {
        return 1;
    }
#ifdef WOLFMQTT_V5
    if (protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        switch (code) {
            case MQTT_REASON_IMPL_SPECIFIC_ERR:    /* 0x83 */
            case MQTT_REASON_NOT_AUTHORIZED:       /* 0x87 */
            case MQTT_REASON_TOPIC_FILTER_INVALID: /* 0x8F */
            case MQTT_REASON_PACKET_ID_IN_USE:     /* 0x91 */
            case MQTT_REASON_QUOTA_EXCEEDED:       /* 0x97 */
            case MQTT_REASON_SS_NOT_SUPPORTED:     /* 0x9E */
            case MQTT_REASON_SUB_ID_NOT_SUP:       /* 0xA1 */
            case MQTT_REASON_WILDCARD_SUB_NOT_SUP: /* 0xA2 */
                return 1;
            default:
                break;
        }
    }
#else
    (void)protocol_level;
#endif
    return 0;
}

#ifdef WOLFMQTT_V5
/* [MQTT-3.14.2-1] Validate a DISCONNECT Reason Code against Table 3-10. */
static int MqttPacket_DisconnectReasonCodeValid(byte code)
{
    switch (code) {
        case MQTT_REASON_SUCCESS:                 /* 0x00 */
        case MQTT_REASON_DISCONNECT_W_WILL_MSG:   /* 0x04 */
        case MQTT_REASON_UNSPECIFIED_ERR:         /* 0x80 */
        case MQTT_REASON_MALFORMED_PACKET:        /* 0x81 */
        case MQTT_REASON_PROTOCOL_ERR:            /* 0x82 */
        case MQTT_REASON_IMPL_SPECIFIC_ERR:       /* 0x83 */
        case MQTT_REASON_NOT_AUTHORIZED:          /* 0x87 */
        case MQTT_REASON_SERVER_BUSY:             /* 0x89 */
        case MQTT_REASON_SERVER_SHUTTING_DOWN:    /* 0x8B */
        case MQTT_REASON_KEEP_ALIVE_TIMEOUT:      /* 0x8D */
        case MQTT_REASON_SESSION_TAKEN_OVER:      /* 0x8E */
        case MQTT_REASON_TOPIC_FILTER_INVALID:    /* 0x8F */
        case MQTT_REASON_TOPIC_NAME_INVALID:      /* 0x90 */
        case MQTT_REASON_RX_MAX_EXCEEDED:         /* 0x93 */
        case MQTT_REASON_TOPIC_ALIAS_INVALID:     /* 0x94 */
        case MQTT_REASON_PACKET_TOO_LARGE:        /* 0x95 */
        case MQTT_REASON_MSG_RATE_TOO_HIGH:       /* 0x96 */
        case MQTT_REASON_QUOTA_EXCEEDED:          /* 0x97 */
        case MQTT_REASON_ADMIN_ACTION:            /* 0x98 */
        case MQTT_REASON_PAYLOAD_FORMAT_INVALID:  /* 0x99 */
        case MQTT_REASON_RETAIN_NOT_SUPPORTED:    /* 0x9A */
        case MQTT_REASON_QOS_NOT_SUPPORTED:       /* 0x9B */
        case MQTT_REASON_USE_ANOTHER_SERVER:      /* 0x9C */
        case MQTT_REASON_SERVER_MOVED:            /* 0x9D */
        case MQTT_REASON_SS_NOT_SUPPORTED:        /* 0x9E */
        case MQTT_REASON_CON_RATE_EXCEED:         /* 0x9F */
        case MQTT_REASON_MAX_CON_TIME:            /* 0xA0 */
        case MQTT_REASON_SUB_ID_NOT_SUP:           /* 0xA1 */
        case MQTT_REASON_WILDCARD_SUB_NOT_SUP:     /* 0xA2 */
            return 1;
        default:
            break;
    }
    return 0;
}

/* [MQTT-4.8.0-1] Validate a v5 UNSUBACK Reason Code against the fixed set in
 * MQTT 5.0 section 3.11.3. Returns 1 if allowed, 0 if reserved. */
static int MqttPacket_UnsubAckReasonCodeValid(byte code)
{
    switch (code) {
        case MQTT_REASON_SUCCESS:              /* 0x00 */
        case MQTT_REASON_NO_SUB_EXIST:         /* 0x11 */
        case MQTT_REASON_UNSPECIFIED_ERR:      /* 0x80 */
        case MQTT_REASON_IMPL_SPECIFIC_ERR:    /* 0x83 */
        case MQTT_REASON_NOT_AUTHORIZED:       /* 0x87 */
        case MQTT_REASON_TOPIC_FILTER_INVALID: /* 0x8F */
        case MQTT_REASON_PACKET_ID_IN_USE:     /* 0x91 */
            return 1;
        default:
            break;
    }
    return 0;
}

/* [MQTT-3.4.2.1/3.6.2.1/3.7.2.1] Reason Code allow-list per packet type. */
static int MqttPacket_PublishRespReasonCodeValid(byte type, byte code)
{
    if (type == MQTT_PACKET_TYPE_PUBLISH_REL ||
            type == MQTT_PACKET_TYPE_PUBLISH_COMP) {
        switch (code) {
            case MQTT_REASON_SUCCESS:            /* 0x00 */
            case MQTT_REASON_PACKET_ID_NOT_FOUND: /* 0x92 */
                return 1;
            default:
                break;
        }
        return 0;
    }

    /* PUBACK / PUBREC */
    switch (code) {
        case MQTT_REASON_SUCCESS:               /* 0x00 */
        case MQTT_REASON_NO_MATCH_SUB:          /* 0x10 */
        case MQTT_REASON_UNSPECIFIED_ERR:       /* 0x80 */
        case MQTT_REASON_IMPL_SPECIFIC_ERR:     /* 0x83 */
        case MQTT_REASON_NOT_AUTHORIZED:        /* 0x87 */
        case MQTT_REASON_TOPIC_NAME_INVALID:    /* 0x90 */
        case MQTT_REASON_PACKET_ID_IN_USE:      /* 0x91 */
        case MQTT_REASON_QUOTA_EXCEEDED:        /* 0x97 */
        case MQTT_REASON_PAYLOAD_FORMAT_INVALID: /* 0x99 */
            return 1;
        default:
            break;
    }
    return 0;
}
#endif

/* Validate an MQTT Topic Filter against the syntax rules from
 * [MQTT-4.7.3-1] (minimum length one character), [MQTT-4.7.1-2]
 * (multi-level wildcard '#' must be either the whole filter or directly
 * follow '/', and must be the final character), and [MQTT-4.7.1-3]
 * (single-level wildcard '+' must occupy an entire level). v5 section 4.7
 * carries the same rules. Returns 1 if the filter is well-formed, 0 if
 * it must be treated as malformed. The length is decoded by the caller
 * via MqttDecode_String so this helper takes (filter, len) rather than
 * a NUL-terminated string. */
int MqttPacket_TopicFilterValid_ex(const char* filter, word16 len,
    byte protocol_level)
{
    word16 i;
    word16 start = 0;

    if (filter == NULL || len == 0) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* MQTT v5 shared subscription: $share/{ShareName}/{filter} [MQTT-4.8.2].
     * The ShareName must be present and free of '/', '+' and '#', and a
     * non-empty filter must follow. The trailing filter is then validated by
     * the generic wildcard rules below. */
    if (protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 && len >= 7 &&
            XMEMCMP(filter, "$share/", 7) == 0) {
        word16 name_end = 7;
        while (name_end < len && filter[name_end] != '/') {
            if (filter[name_end] == '+' || filter[name_end] == '#') {
                return 0;
            }
            name_end++;
        }
        /* Reject an empty ShareName, a missing separator, or an empty filter. */
        if (name_end == 7 || name_end >= (word16)(len - 1)) {
            return 0;
        }
        start = (word16)(name_end + 1);
    }
#else
    (void)protocol_level;
#endif

    for (i = start; i < len; i++) {
        char c = filter[i];
        if (c == '#') {
            if (i != 0 && filter[i - 1] != '/') {
                return 0;
            }
            if (i != (word16)(len - 1)) {
                return 0;
            }
        }
        else if (c == '+') {
            if (i != 0 && filter[i - 1] != '/') {
                return 0;
            }
            if (i != (word16)(len - 1) && filter[i + 1] != '/') {
                return 0;
            }
        }
    }
    return 1;
}

int MqttPacket_TopicFilterValid(const char* filter, word16 len)
{
    /* Default to v3.1.1 semantics, where '$share/...' is an ordinary filter
     * with no shared-subscription constraints. */
    return MqttPacket_TopicFilterValid_ex(filter, len,
        MQTT_CONNECT_PROTOCOL_LEVEL_4);
}

#ifdef WOLFMQTT_V5
/* Return 1 if the Topic Filter is an MQTT v5 shared subscription, i.e. it
 * begins with the "$share/" prefix [MQTT-4.8.2]. Full ShareName validity is
 * enforced by MqttPacket_TopicFilterValid_ex; this only detects the form. */
static int MqttPacket_TopicFilterIsShared(const char* filter, word16 len)
{
    return (filter != NULL && len >= 7 &&
        XMEMCMP(filter, "$share/", 7) == 0);
}
#endif

/* Validate an MQTT PUBLISH Topic Name against [MQTT-3.3.2-2] /
 * [MQTT-4.7.1-1] (Topic Names MUST NOT contain wildcard characters '#'
 * or '+'; applies to both v3.1.1 and v5) and [MQTT-4.7.3-1] (minimum
 * length one character) - but the latter is gated to v3.1.1 because
 * v5 section 3.3.2.3.4 explicitly permits a zero-length Topic Name when
 * paired with a Topic Alias property. The pairing check (alias must
 * be present when the topic is empty) is left to the caller because
 * the property block hasn't been decoded yet at the wildcard-scan
 * point. NULL topic_name is malformed regardless of len; callers
 * representing a v5 Topic Alias placeholder must pass an empty
 * string. */
int MqttPacket_TopicNameValid(const char* topic_name, word16 len,
    byte protocol_level)
{
    word16 i;
    if (topic_name == NULL) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (topic_name[i] == '#' || topic_name[i] == '+') {
            return 0;
        }
    }
    if (len == 0 && protocol_level < MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        return 0;
    }
    return 1;
}

/* Return 1 if the Topic Filter contains a multi-level ('#') or
 * single-level ('+') wildcard, 0 otherwise. The decoder has already
 * validated wildcard *placement* via MqttPacket_TopicFilterValid, so a
 * matching byte here is necessarily a real wildcard rather than a
 * misplaced one. Centralizes wildcard detection so the broker's
 * wildcard-disabled policy doesn't have to duplicate the scan. */
int MqttPacket_TopicFilterIsWildcard(const char* filter, word16 len)
{
    word16 i;
    if (filter == NULL) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (filter[i] == '#' || filter[i] == '+') {
            return 1;
        }
    }
    return 0;
}

int MqttPacket_FixedHeaderFlagsValid(byte type_flags)
{
    byte type = (byte)MQTT_PACKET_TYPE_GET(type_flags);
    byte flags = (byte)MQTT_PACKET_FLAGS_GET(type_flags);
    byte expected;

    if (type == MQTT_PACKET_TYPE_PUBLISH) {
        byte qos = (byte)MQTT_PACKET_FLAGS_GET_QOS(type_flags);
        byte dup = (flags & MQTT_PACKET_FLAG_DUPLICATE) ? 1 : 0;
        if (qos > MQTT_QOS_2) {
            return 0;
        }
        if (qos == MQTT_QOS_0 && dup) {
            return 0;
        }
        return 1;
    }
    if (FixedHeaderFlagsExpected(type, &expected)) {
        return (flags == expected) ? 1 : 0;
    }
    /* Reserved (type 0) or otherwise unrecognized packet type - reject so
     * this helper is safe to use as a protocol-level malformed-packet
     * gate. The broker uses it pre-dispatch, so anything it accepts has
     * to be a known type. */
    return 0;
}

static int MqttDecode_FixedHeader(byte *rx_buf, int rx_buf_len, int *remain_len,
    byte type, MqttQoS *p_qos, byte *p_retain, byte *p_duplicate)
{
    int header_len;
    word32 remain_len_u32 = 0;
    MqttPacket* header = (MqttPacket*)rx_buf;

    /* Every MQTT packet is at least 2 bytes: the type/flags byte plus at
     * least one Remaining Length VBI byte. header->len points to rx_buf+1,
     * so the VBI decoder must be told it has at most rx_buf_len-1 bytes
     * available or it can read one byte past the end of the buffer when
     * the continuation bit is set on the last available length byte. */
    if (rx_buf_len < 2) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    header_len = MqttDecode_Vbi(header->len, &remain_len_u32,
        (word32)(rx_buf_len - 1));
    if (header_len < 0) {
        return header_len;
    }
    if (remain_len_u32 > MQTT_PACKET_MAX_REMAIN_LEN) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    *remain_len = (int)remain_len_u32;

    /* Validate packet type */
    if (MQTT_PACKET_TYPE_GET(header->type_flags) != type) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_TYPE);
    }

    /* [MQTT-2.2.2-2] Reject invalid fixed-header reserved flags. */
    if (!MqttPacket_FixedHeaderFlagsValid(header->type_flags)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    /* Extract header flags */
    if (p_qos) {
        *p_qos = (MqttQoS)MQTT_PACKET_FLAGS_GET_QOS(header->type_flags);
    }
    if (p_retain) {
        *p_retain = (MQTT_PACKET_FLAGS_GET(header->type_flags) &
            MQTT_PACKET_FLAG_RETAIN) ? 1 : 0;
    }
    if (p_duplicate) {
        *p_duplicate = (MQTT_PACKET_FLAGS_GET(header->type_flags) &
            MQTT_PACKET_FLAG_DUPLICATE) ? 1 : 0;
    }

    header_len += sizeof(header->type_flags); /* Add size of type and flags */

    (void)rx_buf_len;

    return header_len;
}

/* Returns positive number of buffer bytes decoded (max 4) or negative error.
 * "value" is the decoded variable byte integer
 * buf_len is the max number of bytes in buf */
int MqttDecode_Vbi(byte *buf, word32 *value, word32 buf_len)
{
    word32 rc = 0;
    word32 multiplier = 1;
    byte encodedByte;

    *value = 0;
    do {
        if (buf_len < rc + 1) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        if (rc >= 4) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }

        encodedByte = *(buf++);
        *value += (word32)(encodedByte & ~MQTT_PACKET_LEN_ENCODE_MASK) *
                           multiplier;
        multiplier *= MQTT_PACKET_LEN_ENCODE_MASK;
        rc++;
    } while ((encodedByte & MQTT_PACKET_LEN_ENCODE_MASK) != 0);

    /* [MQTT-1.5.5-1] Reject non-canonical overlong encodings */
    if (rc > 1 && encodedByte == 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    return (int)rc;
}

/* Encodes to buf a non-negative integer "x" in a Variable Byte Integer scheme.
   Returns the number of bytes encoded.
   If buf is NULL, return number of bytes that would be encoded. */
int MqttEncode_Vbi(byte *buf, word32 x)
{
    int rc = 0;
    byte encodedByte;

    /* [MQTT-2.2.3]: Max value is 268,435,455 (0x0FFFFFFF) */
    if (x > MQTT_PACKET_MAX_REMAIN_LEN) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    do {
        encodedByte = (x & ~MQTT_PACKET_LEN_ENCODE_MASK) & 0xFF;
        x >>= 7;
        /* if there are more data to encode, set the top bit of this byte */
        if (x > 0) {
            encodedByte |= MQTT_PACKET_LEN_ENCODE_MASK;
        }
        if (buf != NULL) {
            *(buf++) = encodedByte;
        }
        rc++;
    } while (x > 0 && rc < 4);

    return rc;
}

/* Returns number of buffer bytes decoded */
int MqttDecode_Num(byte* buf, word16 *len, word32 buf_len)
{
    if (buf_len < MQTT_DATA_LEN_SIZE) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    if (len) {
        *len =  (word32)buf[0] << 8;
        *len += buf[1];
    }
    return MQTT_DATA_LEN_SIZE;
}

/* Returns number of buffer bytes encoded
   If buf is NULL, return number of bytes that would be encoded. */
int MqttEncode_Num(byte *buf, word16 len)
{
    if (buf != NULL) {
        buf[0] = len >> 8;
        buf[1] = len & 0xFF;
    }
    return MQTT_DATA_LEN_SIZE;
}

/* Returns number of buffer bytes decoded */
int MqttDecode_Int(byte* buf, word32* len, word32 buf_len)
{
    if (buf_len < MQTT_DATA_INT_SIZE) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    if (len) {
        *len =  (word32)buf[0] << 24;
        *len += (word32)buf[1] << 16;
        *len += (word32)buf[2] << 8;
        *len += buf[3];
    }
    return MQTT_DATA_INT_SIZE;
}

/* Returns number of buffer bytes encoded
   If buf is NULL, return number of bytes that would be encoded. */
int MqttEncode_Int(byte* buf, word32 len)
{
    if (buf != NULL) {
        buf[0] = len >> 24;
        buf[1] = (len >> 16) & 0xFF;
        buf[2] = (len >> 8) & 0xFF;
        buf[3] = len & 0xFF;
    }
    return MQTT_DATA_INT_SIZE;
}

/* MQTT 3.1.1 section 1.5.3 / v5 section 1.5.4: validate that the given byte sequence
 * is a well-formed MQTT UTF-8 encoded string. This combines:
 *   [MQTT-1.5.3-1] RFC 3629 well-formedness (no overlongs, no surrogate
 *                  code points U+D800..U+DFFF, no codepoints above
 *                  U+10FFFF, no lone continuation, no truncated multi-
 *                  byte sequences).
 *   [MQTT-1.5.3-2] U+0000 (the NUL character) MUST NOT be included in
 *                  any MQTT UTF-8 encoded string.
 * Returns 1 if valid, 0 if malformed.
 *
 * RFC 3629 byte-pattern table:
 *   1-byte: 01..7F                             -> U+0001..U+007F
 *   2-byte: C2..DF 80..BF                      -> U+0080..U+07FF
 *   3-byte: E0    A0..BF 80..BF                -> U+0800..U+0FFF
 *           E1..EC 80..BF 80..BF               -> U+1000..U+CFFF
 *           ED    80..9F 80..BF                -> U+D000..U+D7FF
 *           EE..EF 80..BF 80..BF               -> U+E000..U+FFFF
 *   4-byte: F0    90..BF 80..BF 80..BF         -> U+10000..U+3FFFF
 *           F1..F3 80..BF 80..BF 80..BF        -> U+40000..U+FFFFF
 *           F4    80..8F 80..BF 80..BF         -> U+100000..U+10FFFF
 * Note: 0x00 (U+0000) is excluded from the 1-byte range above per
 * [MQTT-1.5.3-2]. */
static int Utf8WellFormed(const byte* s, word16 len)
{
    word16 i = 0;
    while (i < len) {
        byte b0 = s[i];
        byte b1, b2, b3;

        if (b0 == 0x00) {
            /* [MQTT-1.5.3-2] U+0000 forbidden in MQTT UTF-8 strings. */
            return 0;
        }
        if (b0 < 0x80) {
            i++;
            continue;
        }
        if (b0 < 0xC2 || b0 > 0xF4) {
            /* C0/C1 are overlong-only; F5..FF exceed U+10FFFF or are not
             * UTF-8 leading bytes. */
            return 0;
        }
        if (b0 < 0xE0) {
            /* 2-byte */
            if ((word32)i + 1 >= (word32)len) return 0;
            b1 = s[i+1];
            if ((b1 & 0xC0) != 0x80) return 0;
            i += 2;
        }
        else if (b0 < 0xF0) {
            /* 3-byte */
            if ((word32)i + 2 >= (word32)len) return 0;
            b1 = s[i+1];
            b2 = s[i+2];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return 0;
            if (b0 == 0xE0 && b1 < 0xA0) return 0;          /* overlong */
            if (b0 == 0xED && b1 >= 0xA0) return 0;         /* surrogate */
            i += 3;
        }
        else {
            /* 4-byte (b0 in F0..F4) */
            if ((word32)i + 3 >= (word32)len) return 0;
            b1 = s[i+1];
            b2 = s[i+2];
            b3 = s[i+3];
            if ((b1 & 0xC0) != 0x80 ||
                (b2 & 0xC0) != 0x80 ||
                (b3 & 0xC0) != 0x80) return 0;
            if (b0 == 0xF0 && b1 < 0x90) return 0;          /* overlong */
            if (b0 == 0xF4 && b1 >= 0x90) return 0;         /* > U+10FFFF */
            i += 4;
        }
    }
    return 1;
}

/* [MQTT-1.5.3-1] Returns 1 if an MQTT UTF-8 string field is well-formed
 * (RFC 3629) and therefore safe for the encoder to emit, 0 otherwise. Empty
 * strings are well-formed. Encoders call this in their length-computation pass
 * so ill-formed input is rejected with a clean local error before any bytes
 * are written, symmetric with MqttDecode_String on the receive side. */
static int MqttEncode_Utf8Ok(const char* str, size_t len)
{
    return (len == 0) ||
           ((str != NULL) && Utf8WellFormed((const byte*)str, (word16)len));
}

/* Returns pointer to string (which is not guaranteed to be null terminated).
 * [MQTT-1.5.3-1] Rejects ill-formed UTF-8 with MQTT_CODE_ERROR_MALFORMED_DATA;
 * receivers MUST close the network connection on malformed packets, which the
 * existing decode-error propagation in the broker handles. */
int MqttDecode_String(byte *buf, const char **pstr, word16 *pstr_len, word32 buf_len)
{
    int len;
    word16 str_len;
    len = MqttDecode_Num(buf, &str_len, buf_len);
    if (len < 0) {
        return len;
    }
    if ((word32)str_len > buf_len - (word32)len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    buf += len;
    if (str_len > 0) {
        /* [MQTT-1.5.3-1] Reject ill-formed UTF-8; mandatory, not gate-able. */
        if (!Utf8WellFormed(buf, str_len)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        /* [MQTT-1.5.3-2] / [MQTT-1.5.4-2]: an MQTT UTF-8 encoded string
         * MUST NOT include the null character (U+0000). Although U+0000
         * is well-formed UTF-8, it is forbidden in MQTT string fields -
         * downstream C-string handling would otherwise be tricked by an
         * embedded NUL truncating the value (e.g., a topic "se\0cret"
         * would route to subscribers of "se"). The CONNECT Password
         * field is Binary Data per [MQTT-3.1.3.5] and bypasses this
         * helper; binary fields tolerate embedded NULs. */
        if (XMEMCHR(buf, 0x00, str_len) != NULL) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    if (pstr_len) {
        *pstr_len = str_len;
    }
    if (pstr) {
        *pstr = (char*)buf;
    }
    return len + str_len;
}

/* Returns number of buffer bytes encoded
   If buf is NULL, return number of bytes that would be encoded. */
int MqttEncode_String(byte *buf, const char *str)
{
    size_t str_len = XSTRLEN(str);
    int len;

    /* MQTT UTF-8 strings are limited to 65535 bytes [MQTT-1.5.3]. Callers
     * validate UTF-8 well-formedness in their length-computation pass (where
     * the error propagates), mirroring the wildcard/length checks; the
     * CONNECT Password is Binary Data [MQTT-3.1.3.5] and uses MqttEncode_Data
     * so it is deliberately excluded from that check. Keep the length in
     * size_t and reject oversize values before narrowing so a very large
     * string cannot truncate to a small or negative int and reach XMEMCPY. */
    if (str_len > (size_t)0xFFFF) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }
    len = MqttEncode_Num(buf, (word16)str_len);

    if (buf != NULL) {
        buf += len;
        XMEMCPY(buf, str, str_len);
    }
    return len + (int)str_len;
}

/* Returns number of buffer bytes encoded
   If buf is NULL, return number of bytes that would be encoded. */
int MqttEncode_Data(byte *buf, const byte *data, word16 data_len)
{
    int len = MqttEncode_Num(buf, data_len);

    if (buf != NULL) {
        buf += len;
        if (data != NULL) {
            XMEMCPY(buf, data, data_len);
        }
        else {
            /* never emit stale tx_buf for a declared-length field */
            XMEMSET(buf, 0, data_len);
        }
    }
    return len + data_len;
}


#ifdef WOLFMQTT_V5
/* Returns the (positive) number of bytes encoded, or a (negative) error code.
   If pointer to buf is NULL, then only calculate the length of properties. */
int MqttEncode_Props(MqttPacketType packet, MqttProp* props, byte* buf)
{
    int rc = 0, tmp;
    int prop_count = 0;
    word32 seen_lo = 0, seen_hi = 0;
    MqttProp* cur_prop = props;

    /* loop through the list properties */
    while ((cur_prop != NULL) && (rc >= 0))
    {
        /* Guard against a corrupted or circular property list */
        if (++prop_count > MQTT_MAX_PROPS) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
            break;
        }
        if (cur_prop->type >= sizeof(gPropMatrix) / sizeof(gPropMatrix[0])) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
            break;
        }

        /* Validate property type is allowed for this packet type */
        if (!(gPropMatrix[cur_prop->type].packet_type_mask & (1 << packet))) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY_MISMATCH);
            break;
        }

        /* MQTT 5.0 section 2.2.2.2 limits repeated properties. */
        if (cur_prop->type != MQTT_PROP_USER_PROP &&
                !(cur_prop->type == MQTT_PROP_SUBSCRIPTION_ID &&
                  packet == MQTT_PACKET_TYPE_PUBLISH)) {
            word32 bit;
            if (cur_prop->type < 32) {
                bit = (word32)1 << cur_prop->type;
                if (seen_lo & bit) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                    break;
                }
                seen_lo |= bit;
            }
            else {
                bit = (word32)1 << (cur_prop->type - 32);
                if (seen_hi & bit) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                    break;
                }
                seen_hi |= bit;
            }
        }

        /* Encode the Identifier */
        tmp = MqttEncode_Vbi(buf, (word32)cur_prop->type);
        if (tmp < 0) {
            return tmp;
        }
        rc += tmp;
        if (buf != NULL) {
            buf += tmp;
        }

        switch (gPropMatrix[cur_prop->type].data)
        {
            case MQTT_DATA_TYPE_BYTE:
            {
                /* Every MQTT 5 Byte property is Boolean-valued (0 or 1);
                 * Maximum QoS shares the same {0,1} domain. Reject any other
                 * value so the encoder never emits a Protocol Error. */
                if (cur_prop->data_byte > 1) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                if (buf != NULL) {
                    *(buf++) = cur_prop->data_byte;
                }
                rc++;
                break;
            }
            case MQTT_DATA_TYPE_SHORT:
            {
                /* [MQTT-3.3.2-7] A Topic Alias of 0 is a Protocol Error.
                 * MQTT 5.0 sections 3.1.2.11.3 and 3.2.2.3.3: so is a
                 * Receive Maximum of 0. */
                if ((cur_prop->type == MQTT_PROP_TOPIC_ALIAS ||
                        cur_prop->type == MQTT_PROP_RECEIVE_MAX) &&
                        cur_prop->data_short == 0) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                tmp = MqttEncode_Num(buf, cur_prop->data_short);
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }
                break;
            }
            case MQTT_DATA_TYPE_INT:
            {
                /* [MQTT-3.1.2.11.4] Maximum Packet Size 0 is a Protocol Error. */
                if (cur_prop->type == MQTT_PROP_MAX_PACKET_SZ &&
                        cur_prop->data_int == 0) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                tmp = MqttEncode_Int(buf, cur_prop->data_int);
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }
                break;
            }
            case MQTT_DATA_TYPE_STRING:
            {
                /* [MQTT-3.3.2-14] A Response Topic is a Topic Name and MUST NOT
                 * contain wildcards. Reject here so the encoder never emits a
                 * property block its own decoder (or a peer) treats as
                 * malformed. */
                if (cur_prop->type == MQTT_PROP_RESP_TOPIC &&
                        (cur_prop->data_str.len == 0 ||
                         !MqttPacket_TopicNameValid(cur_prop->data_str.str,
                            cur_prop->data_str.len,
                            MQTT_CONNECT_PROTOCOL_LEVEL_5))) {
                    /* [MQTT-4.7.3-1] nor be empty: the empty-name Topic
                     * Alias allowance is for PUBLISH Topic Names only. */
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                /* [MQTT-1.5.3-1] The property value is an MQTT UTF-8 string;
                 * reject ill-formed UTF-8 before emitting so it round-trips
                 * through MqttDecode_Props. */
                if (!MqttEncode_Utf8Ok(cur_prop->data_str.str,
                        cur_prop->data_str.len)) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                tmp = MqttEncode_Data(buf,
                        (const byte*)cur_prop->data_str.str,
                        cur_prop->data_str.len);
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }
                break;
            }
            case MQTT_DATA_TYPE_VAR_INT:
            {
                /* [MQTT-3.8.2.1.2] A Subscription Identifier of 0 is a
                 * Protocol Error. */
                if (cur_prop->type == MQTT_PROP_SUBSCRIPTION_ID &&
                        cur_prop->data_int == 0) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                tmp = MqttEncode_Vbi(buf, cur_prop->data_int);
                if (tmp < 0) {
                    return tmp;
                }
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }
                break;
            }
            case MQTT_DATA_TYPE_BINARY:
            {
                tmp = MqttEncode_Data(buf, (const byte*)cur_prop->data_bin.data,
                        cur_prop->data_bin.len);
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }
                break;
            }
            case MQTT_DATA_TYPE_STRING_PAIR:
            {
                /* String is prefixed with a Two Byte Integer length field that
                   gives the number of bytes */
                /* [MQTT-1.5.3-1] Both the name and value of a User Property are
                 * MQTT UTF-8 strings; reject ill-formed UTF-8 before emitting. */
                if (!MqttEncode_Utf8Ok(cur_prop->data_str.str,
                        cur_prop->data_str.len) ||
                    !MqttEncode_Utf8Ok(cur_prop->data_str2.str,
                        cur_prop->data_str2.len)) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                tmp = MqttEncode_Data(buf,
                        (const byte*)cur_prop->data_str.str,
                        cur_prop->data_str.len);
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }

                tmp = MqttEncode_Data(buf,
                        (const byte*)cur_prop->data_str2.str,
                        cur_prop->data_str2.len);
                rc += tmp;
                if (buf != NULL) {
                    buf += tmp;
                }
                break;
            }
            case MQTT_DATA_TYPE_NONE:
            default:
            {
                /* Invalid property data type */
                rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                break;
            }
        }

        /* Check cumulative size against MQTT v5 max remaining length */
        if (rc > (int)MQTT_PACKET_MAX_REMAIN_LEN) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            break;
        }

        cur_prop = cur_prop->next;
    }

    return rc;
}

/* Returns the (positive) number of bytes decoded, or a (negative) error code.
   Allocates MqttProp structures for all properties.
   Head of list is stored in props. */
int MqttDecode_Props(MqttPacketType packet, MqttProp** props, byte* pbuf,
        word32 buf_len, word32 prop_len)
{
    int rc = 0;
    int total, tmp;
    int prop_count = 0;
    int saw_auth_method = 0, saw_auth_data = 0;
    word32 seen_lo = 0, seen_hi = 0; /* singleton-property duplicate guard */
    word32 prop_type;
    MqttProp* cur_prop;
    byte* buf = pbuf;

    total = 0;

    while (((int)prop_len > 0) && (rc >= 0))
    {
        /* Bound the number of properties a single message may carry so a peer
         * cannot saturate the shared property pool. */
        if (++prop_count > MQTT_MAX_PROPS) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
            break;
        }
        /* Allocate a structure and append it, keeping wire order. */
        cur_prop = MqttProps_Add(props);
        if (cur_prop == NULL) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MEMORY);
            break;
        }

        /* Check boundary before VBI decoding */
        if ((buf - pbuf) > (int)buf_len) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            break;
        }
        /* Decode the Identifier */
        prop_type = 0;
        rc = MqttDecode_Vbi(buf, &prop_type,
                (word32)(buf_len - (buf - pbuf)));
        if (rc < 0) {
            break;
        }
        tmp = rc;
        /* The Identifier must fit in the remaining Property Length */
        if ((word32)tmp > prop_len) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            break;
        }
        buf += tmp;
        total += tmp;
        prop_len -= tmp;

        /* Validate before storing: the node is already linked into *props
         * and, in the static pool, type MQTT_PROP_NONE marks a free slot that
         * another thread's MqttProps_Add could claim. */
        if (prop_type >= sizeof(gPropMatrix) / sizeof(gPropMatrix[0])) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
            break;
        }
        if (prop_type == (word32)MQTT_PROP_NONE) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY_MISMATCH);
            break;
        }
        cur_prop->type = (MqttPropertyType)prop_type;

        /* Validate property type is allowed for packet type */
        if (!(gPropMatrix[cur_prop->type].packet_type_mask & (1 << packet))) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY_MISMATCH);
            break;
        }

        /* [MQTT-2.2.2.2] Duplicate is a Protocol Error, except User Property
         * and Subscription Identifier in PUBLISH [MQTT-3.3.2.3.8]. */
        if (cur_prop->type != MQTT_PROP_USER_PROP &&
                !(cur_prop->type == MQTT_PROP_SUBSCRIPTION_ID &&
                  packet == MQTT_PACKET_TYPE_PUBLISH)) {
            word32 bit;
            if (cur_prop->type < 32) {
                bit = (word32)1 << cur_prop->type;
                if (seen_lo & bit) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                    break;
                }
                seen_lo |= bit;
            }
            else {
                bit = (word32)1 << (cur_prop->type - 32);
                if (seen_hi & bit) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                    break;
                }
                seen_hi |= bit;
            }
        }

        /* Tracked for the Auth Data/Method cross-check below the loop. */
        if (cur_prop->type == MQTT_PROP_AUTH_METHOD) {
            saw_auth_method = 1;
        }
        else if (cur_prop->type == MQTT_PROP_AUTH_DATA) {
            saw_auth_data = 1;
        }

        switch (gPropMatrix[cur_prop->type].data)
        {
            case MQTT_DATA_TYPE_BYTE:
            {
                if ((buf - pbuf) >= (int)buf_len || prop_len < 1) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                    break;
                }
                cur_prop->data_byte = *buf++;
                total++;
                prop_len--;
                /* Every MQTT 5 Byte property is Boolean-valued (0 or 1), and
                 * Maximum QoS shares the same {0,1} domain; any other value is
                 * a Protocol Error. Mirrors MqttEncode_Props so a decoded
                 * property always re-encodes. */
                if (cur_prop->data_byte > 1) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                break;
            }
            case MQTT_DATA_TYPE_SHORT:
            {
                if ((buf - pbuf) > (int)buf_len) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                    break;
                }
                tmp = MqttDecode_Num(buf, &cur_prop->data_short,
                        (word32)(buf_len - (buf - pbuf)));
                if (tmp < 0) {
                    rc = tmp;
                    break;
                }
                if ((word32)tmp > prop_len) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
                buf += tmp;
                total += tmp;
                prop_len -= (word32)tmp;
                /* [MQTT-3.3.2-7] A Topic Alias of 0 is a Protocol Error. */
                if (cur_prop->type == MQTT_PROP_TOPIC_ALIAS &&
                        cur_prop->data_short == 0) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                break;
            }
            case MQTT_DATA_TYPE_INT:
            {
                if ((buf - pbuf) > (int)buf_len ||
                     prop_len < MQTT_DATA_INT_SIZE) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                    break;
                }
                tmp = MqttDecode_Int(buf, &cur_prop->data_int,
                        (word32)(buf_len - (buf - pbuf)));
                if (tmp < 0) {
                    rc = tmp;
                    break;
                }
                buf += tmp;
                total += tmp;
                prop_len -= tmp;
                /* [MQTT-3.1.2.11.4] Maximum Packet Size 0 is a Protocol Error. */
                if (cur_prop->type == MQTT_PROP_MAX_PACKET_SZ &&
                        cur_prop->data_int == 0) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                break;
            }
            case MQTT_DATA_TYPE_STRING:
            {
                if ((buf - pbuf) > (int)buf_len) {
                    /* Should already be caught earlier, but safe to recheck */
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                    break;
                }
                tmp = MqttDecode_String(buf,
                        (const char**)&cur_prop->data_str.str,
                        &cur_prop->data_str.len,
                        (word32)(buf_len - (buf - pbuf)));
                if (tmp < 0) {
                    /* Preserve specific error (e.g., MALFORMED_DATA from
                     * UTF-8 check) instead of masking as PROPERTY. */
                    rc = tmp;
                }
                else if ((word32)tmp <= (buf_len - (buf - pbuf))) {
                    if ((word32)tmp > prop_len) {
                        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                        break;
                    }
                    buf += tmp;
                    total += tmp;
                    prop_len -= (word32)tmp;
                    /* [MQTT-3.3.2-14] A Response Topic is a Topic Name and
                     * MUST NOT contain wildcard characters. */
                    if (cur_prop->type == MQTT_PROP_RESP_TOPIC &&
                            (cur_prop->data_str.len == 0 ||
                             !MqttPacket_TopicNameValid(
                                cur_prop->data_str.str,
                                cur_prop->data_str.len,
                                MQTT_CONNECT_PROTOCOL_LEVEL_5))) {
                        /* [MQTT-4.7.3-1] nor be empty (the Topic Alias
                         * allowance is for PUBLISH Topic Names only). */
                        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    }
                }
                else {
                    /* Invalid length */
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                break;
            }
            case MQTT_DATA_TYPE_VAR_INT:
            {
                if (buf_len < (word32)(buf - pbuf)) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                    break;
                }
                tmp = MqttDecode_Vbi(buf, &cur_prop->data_int,
                        (word32)(buf_len - (buf - pbuf)));
                if (tmp < 0) {
                    rc = tmp;
                    break;
                }
                if ((word32)tmp > prop_len) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
                buf += tmp;
                total += tmp;
                prop_len -= (word32)tmp;
                /* [MQTT-3.8.2.1.2] A Subscription Identifier of 0 is
                 * reserved and a Protocol Error. */
                if (cur_prop->type == MQTT_PROP_SUBSCRIPTION_ID &&
                        cur_prop->data_int == 0) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                break;
            }
            case MQTT_DATA_TYPE_BINARY:
            {
                /* Binary type is a two byte integer "length"
                   followed by that number of bytes */
                tmp = MqttDecode_Num(buf, &cur_prop->data_bin.len,
                        (word32)(buf_len - (buf - pbuf)));
                if (tmp < 0) {
                    rc = tmp;
                    break;
                }
                if ((word32)tmp > prop_len) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
                buf += tmp;
                total += tmp;
                prop_len -= tmp;

                if (cur_prop->data_bin.len <= (buf_len - (buf - pbuf))) {
                    if (cur_prop->data_bin.len > prop_len) {
                        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                        break;
                    }
                    cur_prop->data_bin.data = buf;
                    buf += cur_prop->data_bin.len;
                    total += (int)cur_prop->data_bin.len;
                    prop_len -= cur_prop->data_bin.len;
                }
                else {
                    /* Invalid length */
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                break;
            }
            case MQTT_DATA_TYPE_STRING_PAIR:
            {
                /* String is prefixed with a Two Byte Integer length
                   field that gives the number of bytes */
                tmp = MqttDecode_String(buf,
                        (const char**)&cur_prop->data_str.str,
                        &cur_prop->data_str.len,
                        (word32)(buf_len - (buf - pbuf)));
                if (tmp < 0) {
                    rc = tmp;
                }
                else if ((word32)tmp <= (buf_len - (buf - pbuf))) {
                    if ((word32)tmp > prop_len) {
                        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                        break;
                    }
                    buf += tmp;
                    total += tmp;
                    prop_len -= (word32)tmp;
                    if ((buf_len - (buf - pbuf)) > 0) {
                        tmp = MqttDecode_String(buf,
                                (const char**)&cur_prop->data_str2.str,
                                &cur_prop->data_str2.len,
                                (word32)(buf_len - (buf - pbuf)));
                        if (tmp < 0) {
                            rc = tmp;
                        }
                        else if ((word32)tmp <=
                                 (buf_len - (buf - pbuf))) {
                            if ((word32)tmp > prop_len) {
                                rc = MQTT_TRACE_ERROR(
                                        MQTT_CODE_ERROR_MALFORMED_DATA);
                                break;
                            }
                            buf += tmp;
                            total += tmp;
                            prop_len -= (word32)tmp;
                        }
                        else {
                            /* Invalid length */
                            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                        }
                    }
                    else {
                        /* Invalid length */
                        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                    }
                }
                else {
                    /* Invalid length */
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                break;
            }
            case MQTT_DATA_TYPE_NONE:
            default:
            {
                /* Invalid property data type */
                rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                break;
            }
        }
    };

    /* [MQTT-3.1.2.11.9/10] Auth Data requires Auth Method. */
    if (rc >= 0 && saw_auth_data && !saw_auth_method) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }

    if (rc < 0) {
        /* Free the property */
        MqttProps_Free(*props);
        *props = NULL;
    }
    else {
        rc = total;
    }

    return rc;
}
#endif

#ifdef WOLFMQTT_V5
/* [MQTT-3.1.3.2] Will Properties allow-list, tighter than CONNECT's. */
static int MqttWillProps_ValidateType(MqttPropertyType type)
{
    return (type == MQTT_PROP_WILL_DELAY_INTERVAL) ||
           (type == MQTT_PROP_PAYLOAD_FORMAT_IND) ||
           (type == MQTT_PROP_MSG_EXPIRY_INTERVAL) ||
           (type == MQTT_PROP_CONTENT_TYPE) ||
           (type == MQTT_PROP_RESP_TOPIC) ||
           (type == MQTT_PROP_CORRELATION_DATA) ||
           (type == MQTT_PROP_USER_PROP);
}
#endif /* WOLFMQTT_V5 */

/* Packet Type Encoders/Decoders */
int MqttEncode_Connect(byte *tx_buf, int tx_buf_len, MqttConnect *mc_connect)
{
    int header_len, remain_len;
#ifdef WOLFMQTT_V5
    int props_len = 0, lwt_props_len = 0;
#endif
    MqttConnectPacket packet = MQTT_CONNECT_INIT;
    byte *tx_payload;
    word16 password_len = 0;

    /* Validate required arguments */
    if (tx_buf == NULL || mc_connect == NULL || mc_connect->client_id == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* 0 means use build default; normalize so wire level and v5 prop gating agree */
    if (mc_connect->protocol_level == 0) {
        mc_connect->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
    }

    /* Reject protocol levels this build cannot encode. */
#ifdef WOLFMQTT_V5
    if (mc_connect->protocol_level != MQTT_CONNECT_PROTOCOL_LEVEL_4 &&
            mc_connect->protocol_level != MQTT_CONNECT_PROTOCOL_LEVEL_5) {
#else
    if (mc_connect->protocol_level != MQTT_CONNECT_PROTOCOL_LEVEL_4) {
#endif
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-3.1.2-22]: MQTT v3.1.1 requires User Name when Password is set.
     * MQTT v5 section 3.1.2.9 permits Password without User Name. */
    if (mc_connect->protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_4 &&
            mc_connect->password != NULL && mc_connect->username == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Determine packet length */
    /* MQTT Version 4/5 header is 10 bytes */
    remain_len = sizeof(MqttConnectPacket);

#ifdef WOLFMQTT_V5
    if (mc_connect->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Determine length of properties */
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT,
                mc_connect->props, NULL);
        if (props_len >= 0) {
            int tmp_len = MqttEncode_Vbi(NULL, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            remain_len += props_len;

            /* Determine the length of the "property length" */
            remain_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif

    /* MQTT UTF-8 strings are limited to 65535 bytes [MQTT-1.5.3]. Check here
     * (before writing the fixed header) so a later MqttEncode_String failure
     * cannot corrupt tx_payload via `tx_payload += -1`. */
    {
        size_t str_len = XSTRLEN(mc_connect->client_id);
        if (str_len > (size_t)0xFFFF) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        /* [MQTT-1.5.3-1] Client Identifier is an MQTT UTF-8 string. */
        if (!MqttEncode_Utf8Ok(mc_connect->client_id, str_len)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        /* [MQTT-3.1.3-7] A Client that supplies a zero-byte ClientId MUST
         * also set CleanSession to 1. There is no ClientId for a Server to
         * key a persistent session on, so [MQTT-3.1.3-8] requires a
         * conforming Server to answer the pairing with Identifier Rejected.
         * Refuse to put the packet on the wire instead. MQTT 5.0 section
         * 3.1.3.1 drops the coupling - a zero-length ClientId asks the
         * Server to assign one - so the combination stays legal there. */
        if (str_len == 0 && mc_connect->clean_session == 0 &&
                mc_connect->protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_4) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        remain_len += (int)str_len + MQTT_DATA_LEN_SIZE;
    }
    if (mc_connect->enable_lwt) {
        size_t str_len;
        /* Verify all required fields are present */
        if (mc_connect->lwt_msg == NULL ||
            mc_connect->lwt_msg->topic_name == NULL ||
            (mc_connect->lwt_msg->buffer == NULL &&
             mc_connect->lwt_msg->total_len != 0))
        {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        str_len = XSTRLEN(mc_connect->lwt_msg->topic_name);
        if (str_len > (size_t)0xFFFF) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        /* [MQTT-4.7.3-1] The Will Topic is at least one character long at
         * every protocol level; the empty-topic Topic Alias exception in
         * MqttPacket_TopicNameValid is for PUBLISH only. */
        if (str_len == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        /* [MQTT-3.1.3.3] Will Topic is a Topic Name: no wildcards */
        if (!MqttPacket_TopicNameValid(mc_connect->lwt_msg->topic_name,
                (word16)str_len, mc_connect->protocol_level)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        /* [MQTT-1.5.3-1] Will Topic is an MQTT UTF-8 string. */
        if (!MqttEncode_Utf8Ok(mc_connect->lwt_msg->topic_name, str_len)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        if (mc_connect->lwt_msg->qos > MQTT_QOS_2) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }

        remain_len += (int)str_len;
        remain_len += MQTT_DATA_LEN_SIZE;
        /* LWT payload uses word16 length prefix, validate it fits */
        if (mc_connect->lwt_msg->total_len > (word32)0xFFFF) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        remain_len += mc_connect->lwt_msg->total_len;
        remain_len += MQTT_DATA_LEN_SIZE;
#ifdef WOLFMQTT_V5
    if (mc_connect->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        MqttProp* will_prop;
        int will_prop_count = 0;

        /* CONNECT and Will Properties have distinct allow-lists. Validate the
         * Will context before the generic CONNECT property encoder writes. */
        for (will_prop = mc_connect->lwt_msg->props; will_prop != NULL;
                will_prop = will_prop->next) {
            if (++will_prop_count > MQTT_MAX_PROPS ||
                    !MqttWillProps_ValidateType(will_prop->type)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
            }
        }

        /* Determine length of properties */
        lwt_props_len = MqttEncode_Props(
                (MqttPacketType)MQTT_PROP_SCOPE_WILL,
                mc_connect->lwt_msg->props, NULL);
        if (lwt_props_len >= 0) {
            int tmp_len = MqttEncode_Vbi(NULL, lwt_props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            remain_len += lwt_props_len;

            /* Determine the length of the "lwt property length" */
            remain_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif
    }
    if (mc_connect->username) {
        size_t str_len = XSTRLEN(mc_connect->username);
        if (str_len > (size_t)0xFFFF) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        /* [MQTT-1.5.3-1] User Name is an MQTT UTF-8 string. */
        if (!MqttEncode_Utf8Ok(mc_connect->username, str_len)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        remain_len += (int)str_len + MQTT_DATA_LEN_SIZE;
    }
    if (mc_connect->password) {
        /* [MQTT-3.1.3.5] Password is Binary Data. An explicit password_len
         * carries bytes that XSTRLEN would truncate at an embedded 0x00; 0
         * keeps the original NUL-terminated behaviour. Computed once here and
         * reused by the payload pass below, which must agree with what
         * remain_len reserved. */
        size_t str_len = (mc_connect->password_len > 0) ?
            (size_t)mc_connect->password_len :
            XSTRLEN(mc_connect->password);
        if (str_len > (size_t)0xFFFF) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        password_len = (word16)str_len;
        remain_len += (int)str_len + MQTT_DATA_LEN_SIZE;
    }

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_CONNECT, 0, 0, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header */
    /* Protocol version (a zero level was normalized to the default above) */
    packet.protocol_level = mc_connect->protocol_level;

    /* Set connection flags */
    if (mc_connect->clean_session) {
        packet.flags |= MQTT_CONNECT_FLAG_CLEAN_SESSION;
    }
    if (mc_connect->enable_lwt) {
        packet.flags |= MQTT_CONNECT_FLAG_WILL_FLAG;

        if (mc_connect->lwt_msg->qos) {
            packet.flags |= MQTT_CONNECT_FLAG_SET_QOS(mc_connect->lwt_msg->qos);
        }
        if (mc_connect->lwt_msg->retain) {
            packet.flags |= MQTT_CONNECT_FLAG_WILL_RETAIN;
        }
    }
    if (mc_connect->username) {
        packet.flags |= MQTT_CONNECT_FLAG_USERNAME;
    }
    if (mc_connect->password) {
        packet.flags |= MQTT_CONNECT_FLAG_PASSWORD;
    }
    MqttEncode_Num((byte*)&packet.keep_alive, mc_connect->keep_alive_sec);
    XMEMCPY(tx_payload, &packet, sizeof(MqttConnectPacket));
    tx_payload += sizeof(MqttConnectPacket);

#ifdef WOLFMQTT_V5
    if (mc_connect->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        /* Encode the property length */
        tx_payload += tmp_len;

        tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT,
             mc_connect->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        /* Encode properties */
        tx_payload += tmp_len;
    }
#endif

    /* Encode payload */
    tx_payload += MqttEncode_String(tx_payload, mc_connect->client_id);
    if (mc_connect->enable_lwt) {
#ifdef WOLFMQTT_V5
    if (mc_connect->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        int tmp_len = MqttEncode_Vbi(tx_payload, lwt_props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        /* Encode the lwt property length */
        tx_payload += tmp_len;

        tmp_len = MqttEncode_Props((MqttPacketType)MQTT_PROP_SCOPE_WILL,
            mc_connect->lwt_msg->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        /* Encode lwt properties */
        tx_payload += tmp_len;
    }
#endif
        tx_payload += MqttEncode_String(tx_payload,
            mc_connect->lwt_msg->topic_name);
        tx_payload += MqttEncode_Data(tx_payload,
            mc_connect->lwt_msg->buffer, (word16)mc_connect->lwt_msg->total_len);
    }
    if (mc_connect->username) {
        tx_payload += MqttEncode_String(tx_payload, mc_connect->username);
    }
    if (mc_connect->password) {
        /* [MQTT-3.1.3.5] The Password is Binary Data, not a UTF-8 string, so
         * encode it as binary (byte-identical wire format) instead of via
         * MqttEncode_String. This keeps it out of encode-side UTF-8 validation
         * and matches the decode path, which reads it as raw bytes. The length
         * bound was already enforced above. */
        tx_payload += MqttEncode_Data(tx_payload,
            (const byte*)mc_connect->password, password_len);
    }
    (void)tx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

#ifdef WOLFMQTT_BROKER
int MqttDecode_Connect(byte *rx_buf, int rx_buf_len, MqttConnect *mc_connect)
{
    int header_len, remain_len;
    byte *rx_payload;
    MqttConnectPacket packet;
    word16 protocol_len = 0;
    int tmp;
    int rc;
#ifdef WOLFMQTT_V5
    word32 props_len = 0;
#endif

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0 || mc_connect == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_CONNECT, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }
    if (rx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    rx_payload = &rx_buf[header_len];

    if ((int)sizeof(MqttConnectPacket) > remain_len ||
        (rx_buf_len < header_len + (int)sizeof(MqttConnectPacket))) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

    /* Decode variable header */
    XMEMCPY(&packet, rx_payload, sizeof(MqttConnectPacket));
    rx_payload += sizeof(MqttConnectPacket);

    tmp = MqttDecode_Num(packet.protocol_len, &protocol_len,
        MQTT_DATA_LEN_SIZE);
    if (tmp < 0) {
        return tmp;
    }
    if ((protocol_len != MQTT_CONNECT_PROTOCOL_NAME_LEN) ||
        (XMEMCMP(packet.protocol_name, MQTT_CONNECT_PROTOCOL_NAME,
            MQTT_CONNECT_PROTOCOL_NAME_LEN) != 0)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    /* Initialize props pointers up front so the cleanup path can free them
     * on any subsequent error return without inspecting partially-populated
     * state. lwt_msg->props is initialized here as well (when applicable)
     * because cleanup touches it on every goto-cleanup path between this
     * point and the LWT decode, not only the ones inside the enable_lwt
     * branch. The caller is not required to zero lwt_msg, so leaving the
     * field uninitialized would let cleanup read garbage and free a wild
     * pointer. */
    mc_connect->protocol_level = packet.protocol_level;
    mc_connect->clean_session =
        (packet.flags & MQTT_CONNECT_FLAG_CLEAN_SESSION) ? 1 : 0;
    mc_connect->enable_lwt =
        (packet.flags & MQTT_CONNECT_FLAG_WILL_FLAG) ? 1 : 0;
    mc_connect->username = NULL;
    mc_connect->password = NULL;
    mc_connect->password_len = 0;
#ifdef WOLFMQTT_V5
    mc_connect->props = NULL;
    if (mc_connect->enable_lwt && mc_connect->lwt_msg != NULL) {
        mc_connect->lwt_msg->props = NULL;
    }
#endif

    /* [MQTT-3.1.2-3] CONNECT flags bit 0 is reserved and MUST be 0.
     * Applies to both v3.1.1 and v5. */
    if (packet.flags & MQTT_CONNECT_FLAG_RESERVED) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        goto cleanup;
    }

    /* [MQTT-3.1.2-13] / [MQTT-3.1.2-15] If the Will Flag is 0, Will QoS
     * MUST be 0 and Will Retain MUST be 0. Applies to both v3.1.1 and v5
     * (v5 section 3.1.2.6 / 3.1.2.5 carry the same constraint). */
    if (!(packet.flags & MQTT_CONNECT_FLAG_WILL_FLAG) &&
        (packet.flags & (MQTT_CONNECT_FLAG_WILL_QOS_MASK |
                         MQTT_CONNECT_FLAG_WILL_RETAIN))) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        goto cleanup;
    }

    /* [MQTT-3.1.2-14] Will QoS = 3 is reserved and MUST NOT be used.
     * Only meaningful when Will Flag = 1; the Will-Flag-0 check above
     * already rejects nonzero QoS bits in that case. */
    if ((packet.flags & MQTT_CONNECT_FLAG_WILL_FLAG) &&
        MQTT_CONNECT_FLAG_GET_QOS(packet.flags) == MQTT_QOS_3) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        goto cleanup;
    }

    /* [MQTT-3.1.2-22] (v3.1.1 only) If the User Name Flag is 0, the
     * Password Flag MUST be 0. MQTT v5 section 3.1.2.9 explicitly relaxes
     * this - "This version of the protocol allows the sending of a
     * Password with no User Name, where MQTT v3.1.1 did not." - so the
     * check is gated on the protocol level. mc_connect->protocol_level was
     * just populated above. */
    if (mc_connect->protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_4 &&
        (packet.flags & MQTT_CONNECT_FLAG_PASSWORD) &&
        !(packet.flags & MQTT_CONNECT_FLAG_USERNAME)) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        goto cleanup;
    }

    tmp = MqttDecode_Num((byte*)&packet.keep_alive, &mc_connect->keep_alive_sec,
        MQTT_DATA_LEN_SIZE);
    if (tmp < 0) {
        rc = tmp;
        goto cleanup;
    }

#ifdef WOLFMQTT_V5
    /* Only decode v5 properties when the level is exactly 5. Treating any
     * level >= 5 as v5 incorrectly consumes a properties-length byte for
     * unsupported levels (e.g., 6) - the broker's [MQTT-3.1.2-2] rejection
     * runs after this function, so we must let the wire decode under the
     * level the spec actually defines for it (here: nothing, fall through
     * to the v3.1.1-shape payload).
     *
     * Corner case: a peer claiming level 6 but sending a v5-shape wire
     * (extra properties-length VBI present) will misparse on the v3.1.1
     * path and the strict tail-consumption check below returns
     * MALFORMED_DATA. protocol_level is already recorded at that point, so
     * the broker still answers any unsupported level with CONNACK 0x01
     * [MQTT-3.1.2-2], whether or not the body decodes. */
    if (mc_connect->protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Decode Length of Properties */
        if (rx_buf_len < (rx_payload - rx_buf)) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            goto cleanup;
        }
        tmp = MqttDecode_Vbi(rx_payload, &props_len,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            rc = tmp;
            goto cleanup;
        }
        rx_payload += tmp;
        if (props_len > 0) {
            /* Decode the Properties */
            tmp = MqttDecode_Props(MQTT_PACKET_TYPE_CONNECT,
                    &mc_connect->props, rx_payload,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)), props_len);
            if (tmp < 0) {
                rc = tmp;
                goto cleanup;
            }
            rx_payload += tmp;
        }
    }
#endif

    /* Decode payload */
    tmp = MqttDecode_String(rx_payload, &mc_connect->client_id, NULL,
            (word32)(rx_buf_len - (rx_payload - rx_buf)));
    if (tmp < 0) {
        rc = tmp;
        goto cleanup;
    }
    if ((rx_payload - rx_buf) + tmp > header_len + remain_len) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        goto cleanup;
    }
    rx_payload += tmp;

    if (mc_connect->enable_lwt) {
        if (mc_connect->lwt_msg == NULL) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
            goto cleanup;
        }

        mc_connect->lwt_msg->qos =
            (MqttQoS)MQTT_CONNECT_FLAG_GET_QOS(packet.flags);
        mc_connect->lwt_msg->retain =
            (packet.flags & MQTT_CONNECT_FLAG_WILL_RETAIN) ? 1 : 0;

#ifdef WOLFMQTT_V5
        /* See note above: only level 5 carries v5 LWT properties on the wire. */
        if (mc_connect->protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            word32 lwt_props_len = 0;
            int lwt_tmp;
            MqttProp* will_prop;
            /* Decode Length of LWT Properties */
            if (rx_buf_len < (rx_payload - rx_buf)) {
                rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                goto cleanup;
            }
            lwt_tmp = MqttDecode_Vbi(rx_payload, &lwt_props_len,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)));
            if (lwt_tmp < 0) {
                rc = lwt_tmp;
                goto cleanup;
            }
            rx_payload += lwt_tmp;
            if (lwt_props_len > 0) {
                /* Decode, then enforce the tighter Will allow-list below. */
                lwt_tmp = MqttDecode_Props(
                        (MqttPacketType)MQTT_PROP_SCOPE_WILL,
                        &mc_connect->lwt_msg->props, rx_payload,
                        (word32)(rx_buf_len - (rx_payload - rx_buf)),
                        lwt_props_len);
                /* Report a non-Will property as the encoder does */
                if (lwt_tmp == MQTT_CODE_ERROR_PROPERTY_MISMATCH) {
                    lwt_tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                }
                if (lwt_tmp < 0) {
                    rc = lwt_tmp;
                    goto cleanup;
                }
                rx_payload += lwt_tmp;

                /* [MQTT-3.1.3.2] Reject CONNECT-only properties in Will. */
                for (will_prop = mc_connect->lwt_msg->props;
                        will_prop != NULL; will_prop = will_prop->next) {
                    if (!MqttWillProps_ValidateType(will_prop->type)) {
                        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
                        goto cleanup;
                    }
                }
            }
        }
#endif

        tmp = MqttDecode_String(rx_payload, &mc_connect->lwt_msg->topic_name,
                &mc_connect->lwt_msg->topic_name_len,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            rc = tmp;
            goto cleanup;
        }
        if ((rx_payload - rx_buf) + tmp > header_len + remain_len) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            goto cleanup;
        }
        /* [MQTT-3.1.3.3] Will Topic is a non-empty Topic Name. */
        if (mc_connect->lwt_msg->topic_name_len == 0 ||
                !MqttPacket_TopicNameValid(
                    mc_connect->lwt_msg->topic_name,
                    mc_connect->lwt_msg->topic_name_len,
                    mc_connect->protocol_level)) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            goto cleanup;
        }
        rx_payload += tmp;

        {
            word16 lwt_len = 0;
            tmp = MqttDecode_Num(rx_payload, &lwt_len,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)));
            if (tmp < 0) {
                rc = tmp;
                goto cleanup;
            }
            mc_connect->lwt_msg->total_len = lwt_len;
        }
        rx_payload += tmp;
        if ((rx_payload - rx_buf) +
            (int)mc_connect->lwt_msg->total_len > header_len + remain_len) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            goto cleanup;
        }
        mc_connect->lwt_msg->buffer = rx_payload;
        mc_connect->lwt_msg->buffer_len = mc_connect->lwt_msg->total_len;
        mc_connect->lwt_msg->buffer_pos = 0;
        rx_payload += mc_connect->lwt_msg->total_len;
    }

    if (packet.flags & MQTT_CONNECT_FLAG_USERNAME) {
        tmp = MqttDecode_String(rx_payload, &mc_connect->username, NULL,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            rc = tmp;
            goto cleanup;
        }
        if ((rx_payload - rx_buf) + tmp > header_len + remain_len) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            goto cleanup;
        }
        rx_payload += tmp;
    }

    if (packet.flags & MQTT_CONNECT_FLAG_PASSWORD) {
        /* Password is binary data, not a UTF-8 string ([MQTT-3.1.3.5]). Decode
         * the length prefix directly so MqttDecode_String's UTF-8 validation
         * does not reject non-UTF-8 password bytes. */
        word16 plen = 0;
        tmp = MqttDecode_Num(rx_payload, &plen,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            rc = tmp;
            goto cleanup;
        }
        if ((word32)plen >
            (word32)(rx_buf_len - (rx_payload - rx_buf) - tmp)) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            goto cleanup;
        }
        if ((rx_payload - rx_buf) + tmp + (int)plen >
            header_len + remain_len) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            goto cleanup;
        }
        mc_connect->password = (char*)(rx_payload + tmp);
        /* [MQTT-3.1.3.5] The Password is Binary Data and the decoded pointer
         * is into rx_buf, which is not NUL terminated. Report the wire length
         * so a caller re-encoding this CONNECT does not fall back to XSTRLEN
         * and truncate at an embedded 0x00 or read past the buffer. */
        mc_connect->password_len = plen;
        rx_payload += tmp + plen;
    }

    /* [MQTT-3.1.2-20] / [MQTT-3.1.2-22] and the payload-shape rules in
     * 3.1.3: only fields whose CONNECT flags are set may appear in the
     * payload. After decoding every flag-gated field the consumed length
     * must equal Remaining Length exactly. Trailing bytes mean the wire
     * carries fields the flags say are absent (e.g. Password Flag=0 with
     * a password-shaped suffix), which the receiver must reject as
     * malformed instead of silently dropping. */
    if ((rx_payload - rx_buf) != header_len + remain_len) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        goto cleanup;
    }

    /* Total length of packet */
    rc = header_len + remain_len;

cleanup:
#ifdef WOLFMQTT_V5
    /* On error, free any v5 property lists already populated by
     * MqttDecode_Props above and null the pointers so a defensive caller
     * that also frees on error sees a no-op. The success path skips the
     * free; the caller owns the lists from then on. */
    if (rc < 0) {
        if (mc_connect->props != NULL) {
            (void)MqttProps_Free(mc_connect->props);
            mc_connect->props = NULL;
        }
        if (mc_connect->enable_lwt && mc_connect->lwt_msg != NULL &&
                mc_connect->lwt_msg->props != NULL) {
            (void)MqttProps_Free(mc_connect->lwt_msg->props);
            mc_connect->lwt_msg->props = NULL;
        }
    }
#endif
    return rc;
}
#endif /* WOLFMQTT_BROKER */

/* Validate against MQTT v3.1.1 section 3.2.2.3 or the MQTT 5.0 CONNACK
 * Reason Code table in section 3.2.2.2. Used by the decoder and, in broker
 * builds, the encoder. */
static int MqttPacket_ConnectAckReturnCodeValid(byte code,
    byte protocol_level)
{
#ifdef WOLFMQTT_V5
    if (protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        switch (code) {
            case MQTT_REASON_SUCCESS:
            case MQTT_REASON_UNSPECIFIED_ERR:
            case MQTT_REASON_MALFORMED_PACKET:
            case MQTT_REASON_PROTOCOL_ERR:
            case MQTT_REASON_IMPL_SPECIFIC_ERR:
            case MQTT_REASON_UNSUP_PROTO_VER:
            case MQTT_REASON_CLIENT_ID_NOT_VALID:
            case MQTT_REASON_BAD_USER_OR_PASS:
            case MQTT_REASON_NOT_AUTHORIZED:
            case MQTT_REASON_SERVER_UNAVAILABLE:
            case MQTT_REASON_SERVER_BUSY:
            case MQTT_REASON_BANNED:
            case MQTT_REASON_BAD_AUTH_METHOD:
            case MQTT_REASON_TOPIC_NAME_INVALID:
            case MQTT_REASON_PACKET_TOO_LARGE:
            case MQTT_REASON_QUOTA_EXCEEDED:
            case MQTT_REASON_PAYLOAD_FORMAT_INVALID:
            case MQTT_REASON_RETAIN_NOT_SUPPORTED:
            case MQTT_REASON_QOS_NOT_SUPPORTED:
            case MQTT_REASON_USE_ANOTHER_SERVER:
            case MQTT_REASON_SERVER_MOVED:
            case MQTT_REASON_CON_RATE_EXCEED:
                return 1;
            default:
                return 0;
        }
    }
#else
    (void)protocol_level;
#endif

    return code <= MQTT_CONNECT_ACK_CODE_REFUSED_NOT_AUTH;
}

int MqttDecode_ConnectAck(byte *rx_buf, int rx_buf_len,
    MqttConnectAck *connect_ack)
{
    int header_len, remain_len;
    byte *rx_payload;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_CONNECT_ACK, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }

    /* Validate remain_len. MQTT 3.1.1 section 3.2.1 fixes the CONNACK
     * Remaining Length at 2 - the Connect Acknowledge Flags and the Connect
     * Return Code - and section 3.2.3 states the packet has no payload, so a
     * larger value is a protocol violation the receiver must reject. MQTT 5.0
     * section 3.2.2.1 appends a Properties block, so the longer form is only
     * valid once the caller has identified the connection as v5. A NULL
     * connect_ack takes the strict path: with no struct to carry properties,
     * anything past the two fixed bytes cannot be consumed. */
#ifdef WOLFMQTT_V5
    if (connect_ack != NULL &&
        connect_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        if (remain_len < 2) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    else
#endif
    {
        if (remain_len != 2) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    if (rx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

    rx_payload = &rx_buf[header_len];

    /* Decode variable header */
    if (connect_ack) {
        connect_ack->flags = *rx_payload++;
        connect_ack->return_code = *rx_payload++;

    #ifdef WOLFMQTT_V5
        /* [MQTT-3.1.2-2] A v3.1.1-only server refuses a level 5 CONNECT with
         * the two-byte v3.1.1 CONNACK carrying return code 0x01. Report that
         * refusal as is (return_code 0x01, no properties) so the caller can
         * retry at level 4; any other two-byte form stays malformed. */
        if (connect_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
                remain_len == 2 && connect_ack->flags == 0 &&
                connect_ack->return_code ==
                    MQTT_CONNECT_ACK_CODE_REFUSED_PROTO) {
            connect_ack->props = NULL;
            return header_len + remain_len;
        }
    #endif

        /* A code outside the table for this protocol version is a protocol
         * violation, not an ordinary refusal. */
    #ifdef WOLFMQTT_V5
        if (!MqttPacket_ConnectAckReturnCodeValid(connect_ack->return_code,
                connect_ack->protocol_level)) {
    #else
        if (!MqttPacket_ConnectAckReturnCodeValid(connect_ack->return_code,
                MQTT_CONNECT_PROTOCOL_LEVEL_4)) {
    #endif
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }

        /* [MQTT-3.2.2-1] Bits 7-1 of the Connect Acknowledge Flags byte are
         * reserved and MUST be 0. Any other value is a protocol violation;
         * [MQTT-4.8.0-1] requires the receiver to close the connection. */
        if ((connect_ack->flags &
             (byte)~MQTT_CONNECT_ACK_FLAG_SESSION_PRESENT) != 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        /* [MQTT-3.2.2-4] If the CONNACK return code is non-zero (CONNECT
         * refused), Session Present MUST be 0. A refused CONNACK that
         * claims an existing session is malformed. */
        if (connect_ack->return_code != MQTT_CONNECT_ACK_CODE_ACCEPTED &&
            (connect_ack->flags & MQTT_CONNECT_ACK_FLAG_SESSION_PRESENT)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }

#ifdef WOLFMQTT_V5
        connect_ack->props = NULL;
        if (connect_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            byte* packet_end = &rx_buf[header_len + remain_len];
            word32 props_len = 0;
            int props_tmp;

            /* Decode Length of Properties */
            props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                    (word32)(packet_end - rx_payload));
            if (props_tmp < 0) {
                return props_tmp;
            }
            rx_payload += props_tmp;
            if (props_len > (word32)(packet_end - rx_payload)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            if (props_len > 0) {
                /* Decode the Properties */
                props_tmp = MqttDecode_Props(MQTT_PACKET_TYPE_CONNECT_ACK,
                               &connect_ack->props, rx_payload,
                               (word32)(packet_end - rx_payload),
                               props_len);
                if (props_tmp < 0) {
                    return props_tmp;
                }
                rx_payload += props_tmp;
            }
            /* MQTT 5.0 section 3.2.2: the property block must consume the
             * complete CONNACK variable header. */
            if (rx_payload != packet_end) {
                if (connect_ack->props != NULL) {
                    (void)MqttProps_Free(connect_ack->props);
                    connect_ack->props = NULL;
                }
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
        }
#endif
    }

    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

#ifdef WOLFMQTT_BROKER
int MqttEncode_ConnectAck(byte *tx_buf, int tx_buf_len,
    MqttConnectAck *connect_ack)
{
    int header_len, remain_len;
    byte *tx_payload;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL || connect_ack == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-3.2.2-1] Connect Acknowledge Flags bits 1-7 are reserved (0) */
    if (connect_ack->flags & 0xFE) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

#ifdef WOLFMQTT_V5
    if (!MqttPacket_ConnectAckReturnCodeValid(connect_ack->return_code,
            connect_ack->protocol_level)) {
#else
    if (!MqttPacket_ConnectAckReturnCodeValid(connect_ack->return_code,
            MQTT_CONNECT_PROTOCOL_LEVEL_4)) {
#endif
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* MQTT v3.1.1 [MQTT-3.2.2-4] and MQTT v5 [MQTT-3.2.2-6]:
     * Session Present must be zero when the connection is refused. */
    if ((connect_ack->flags & 0x01) != 0 &&
            connect_ack->return_code != MQTT_CONNECT_ACK_CODE_ACCEPTED) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Determine packet length */
    remain_len = 2; /* flags + return code */
#ifdef WOLFMQTT_V5
    if (connect_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Determine length of properties */
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK,
                        connect_ack->props, NULL);
        if (props_len >= 0) {
            /* Determine the length of the "property length" */
            int tmp_len = MqttEncode_Vbi(NULL, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            remain_len += props_len;
            remain_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_CONNECT_ACK, 0, 0, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header */
    *tx_payload++ = connect_ack->flags;
    *tx_payload++ = connect_ack->return_code;

#ifdef WOLFMQTT_V5
    if (connect_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Encode the property length */
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode properties */
        tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK,
                        connect_ack->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;
    }
#endif

    (void)tx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}
#endif /* WOLFMQTT_BROKER */

int MqttEncode_Publish(byte *tx_buf, int tx_buf_len, MqttPublish *publish,
                        byte use_cb)
{
    int header_len, variable_len, payload_len = 0;
    byte *tx_payload;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL || publish == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }
    if (publish->qos > MQTT_QOS_2) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }
    /* MQTT UTF-8 strings are limited to 65535 bytes [MQTT-1.5.3]. Check here
     * before writing the fixed header so a later MqttEncode_String failure
     * cannot corrupt tx_payload via `tx_payload += -1`. NULL topic_name
     * is API misuse (BAD_ARG); callers using v5 Topic Alias must pass
     * an empty string "" rather than NULL. */
    {
        size_t str_len;
        byte level = 0;
    #ifdef WOLFMQTT_V5
        MqttProp* prop_iter;
        int has_topic_alias = 0;
    #endif
        if (publish->topic_name == NULL) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        str_len = XSTRLEN(publish->topic_name);
        if (str_len > (size_t)0xFFFF) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
    #ifdef WOLFMQTT_V5
        level = publish->protocol_level;
    #endif
        /* [MQTT-3.3.2-2] / [MQTT-4.7.1-1] wildcards always forbidden in
         * Topic Names. [MQTT-4.7.3-1] empty Topic Names rejected for
         * v3.1.1; allowed for v5 with caller-managed Topic Alias. */
        if (!MqttPacket_TopicNameValid(publish->topic_name,
                                       (word16)str_len, level)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        /* [MQTT-1.5.3-1] PUBLISH Topic Name is an MQTT UTF-8 string. */
        if (!MqttEncode_Utf8Ok(publish->topic_name, str_len)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    #ifdef WOLFMQTT_V5
        /* [MQTT-3.3.2-8] An empty v5 Topic Name requires a Topic Alias so the
         * decoder (and any conformant broker) can resolve the topic. */
        if (level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 && str_len == 0) {
            for (prop_iter = publish->props; prop_iter != NULL;
                    prop_iter = prop_iter->next) {
                if (prop_iter->type == MQTT_PROP_TOPIC_ALIAS) {
                    has_topic_alias = 1;
                    break;
                }
            }
            if (!has_topic_alias) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
            }
        }
    #endif

        /* Determine packet length */
        variable_len = (int)str_len + MQTT_DATA_LEN_SIZE;
    }
    if (publish->qos > MQTT_QOS_0) {
        if (publish->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }
        variable_len += MQTT_DATA_LEN_SIZE; /* For packet_id */
    }
    else if (publish->duplicate) {
        /* [MQTT-3.3.1-2] DUP MUST be 0 for all QoS 0 PUBLISH messages.
         * The decoder rejects this combination via MqttPacket_FixedHeader
         * FlagsValid; mirror the constraint at the encoder boundary so the
         * library never produces a forbidden wire packet for a caller. */
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

#ifdef WOLFMQTT_V5
    if (publish->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Determine length of properties */
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH,
                          publish->props, NULL);
        if (props_len >= 0) {
            /* Determine the length of the "property length" */
            int tmp_len = MqttEncode_Vbi(NULL, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            variable_len += props_len;
            variable_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif

    /* Reject inconsistent length fields: a non-empty payload buffer paired
     * with a zero total_len would silently emit an empty PUBLISH (which on a
     * retained topic deletes the stored message). An intentional empty
     * publish leaves buffer NULL or buffer_len 0. */
    if ((publish->buffer != NULL) && (publish->buffer_len > 0) &&
        (publish->total_len == 0)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    if (((publish->buffer != NULL) || (use_cb == 1)) &&
        (publish->total_len > 0)) {
        /* MQTT 3.1.1 section 2.2.3 / MQTT 5.0 section 1.5.5: check the
         * Remaining Length in word32 before narrowing to int, so a huge
         * total_len cannot wrap negative and slip past the limit. */
        if (variable_len < 0 || publish->total_len >
                MQTT_PACKET_MAX_REMAIN_LEN - (word32)variable_len) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        payload_len = (int)publish->total_len;
    }

    /* Encode fixed header */
    publish->type = MQTT_PACKET_TYPE_PUBLISH;
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len,
        variable_len + payload_len, publish->type,
        publish->retain, publish->qos, publish->duplicate);
    if (header_len < 0) {
        return header_len;
    }

    tx_payload = &tx_buf[header_len];

    if (use_cb == 1) {
        /* The callback will encode the payload */
        payload_len = 0;
    }

    /* Check for buffer room */
    if (tx_buf_len < header_len + variable_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

    /* Encode variable header */
    tx_payload += MqttEncode_String(tx_payload, publish->topic_name);
    if (publish->qos > MQTT_QOS_0) {
        tx_payload += MqttEncode_Num(tx_payload, publish->packet_id);
    }

#ifdef WOLFMQTT_V5
    if (publish->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Encode the property length */
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode properties */
        tmp_len = MqttEncode_Props((MqttPacketType)publish->type,
            publish->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;
    }
#endif

    /* Encode payload */
    if (payload_len > 0) {
        /* Check for buffer room */
        if (tx_buf_len < header_len + variable_len) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        /* Determine max size to copy into tx_payload */
        if (payload_len > (tx_buf_len - (header_len + variable_len))) {
            payload_len = (tx_buf_len - (header_len + variable_len));
        }
        /* Never copy more than the bytes actually present in publish->buffer.
         * total_len carries the wire-declared size, which can exceed the
         * decoded buffer_len; clamping here prevents an OOB read past the
         * source buffer during fan-out. */
        if (publish->buffer_len > 0 &&
                publish->buffer_len < (word32)payload_len) {
            payload_len = (int)publish->buffer_len;
        }
        if (tx_payload != NULL) {
            XMEMCPY(tx_payload, publish->buffer, payload_len);
        }
        /* mark how much data was sent */
        publish->buffer_pos = payload_len;

        /* Backwards compatibility for chunk transfers */
        if (publish->buffer_len == 0) {
            publish->buffer_len = publish->total_len;
        }
    }
    publish->intBuf_pos = 0;
    publish->intBuf_len = payload_len;

    /* Return length of packet placed into tx_buf */
    return header_len + variable_len + payload_len;
}

int MqttDecode_Publish(byte *rx_buf, int rx_buf_len, MqttPublish *publish)
{
    int header_len, remain_len, variable_len, payload_len;
    byte *rx_payload;
    byte level = 0;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0 || publish == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    publish->type = MQTT_PACKET_TYPE_PUBLISH;
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len,
        &remain_len, publish->type, &publish->qos,
        &publish->retain, &publish->duplicate);
    if (header_len < 0) {
        return header_len;
    }
    rx_payload = &rx_buf[header_len];

    /* Decode variable header */
    variable_len = MqttDecode_String(rx_payload, &publish->topic_name,
        &publish->topic_name_len, (word32)(rx_buf_len - (rx_payload - rx_buf)));
    if (variable_len < 0) {
        /* Preserve specific error (e.g., MALFORMED_DATA from UTF-8 check). */
        return variable_len;
    }
    if (variable_len + header_len > rx_buf_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    /* [MQTT-3.3.2-2] / [MQTT-4.7.1-1] Reject Topic Names containing
     * wildcards (both versions). [MQTT-4.7.3-1] Reject empty Topic
     * Names for v3.1.1; v5 section 3.3.2.3.4 permits a zero-length Topic Name
     * paired with a Topic Alias property - the alias-empty pairing is
     * left to the caller because the property block is decoded later
     * in this function. */
#ifdef WOLFMQTT_V5
    level = publish->protocol_level;
#endif
    if (!MqttPacket_TopicNameValid(publish->topic_name,
                                   publish->topic_name_len, level)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    rx_payload += variable_len;

    /* If QoS > 0 then get packet Id */
    if (publish->qos > MQTT_QOS_0) {
        int tmp;
        if (rx_payload - rx_buf + MQTT_DATA_LEN_SIZE > rx_buf_len) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        tmp = MqttDecode_Num(rx_payload, &publish->packet_id,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            return tmp;
        }
        /* [MQTT-2.3.1-1] PUBLISH packets with QoS > 0 must carry a non-zero
         * Packet Identifier. */
        if (publish->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }
        variable_len += tmp;
        if (variable_len + header_len <= rx_buf_len) {
            rx_payload += MQTT_DATA_LEN_SIZE;
        }
        else {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
    }

#ifdef WOLFMQTT_V5
    publish->props = NULL;
    if (publish->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        word32 props_len = 0;
        int tmp;
        MqttProp* prop_iter;
        byte has_topic_alias = 0;

        /* Decode Length of Properties */
        if (rx_buf_len < (rx_payload - rx_buf)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        tmp = MqttDecode_Vbi(rx_payload, &props_len,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0)
            return tmp;
        variable_len += tmp + props_len;
        if (variable_len + header_len <= rx_buf_len) {
            rx_payload += tmp;
            if (props_len > 0) {
                /* Decode the Properties */
                tmp = MqttDecode_Props((MqttPacketType)publish->type,
                    &publish->props, rx_payload,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)), props_len);
                if (tmp < 0)
                    return tmp;
                rx_payload += tmp;
            }
        }
        else {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }

        /* [MQTT-3.3.2-8] v5 section 3.3.2.3.4: a zero-length Topic Name is
         * only valid when a Topic Alias property supplies the topic. */
        if (publish->topic_name_len == 0) {
            for (prop_iter = publish->props; prop_iter != NULL;
                    prop_iter = prop_iter->next) {
                if (prop_iter->type == MQTT_PROP_TOPIC_ALIAS) {
                    has_topic_alias = 1;
                    break;
                }
            }
            if (!has_topic_alias) {
                MqttProps_Free(publish->props);
                publish->props = NULL;
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
        }
    }
#endif

    /* Decode Payload */
    if (variable_len > remain_len) {
    #ifdef WOLFMQTT_V5
        /* Free any v5 properties decoded above so this late error return does
         * not leak the property list; the caller only frees props on the
         * success path. */
        MqttProps_Free(publish->props);
        publish->props = NULL;
    #endif
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    payload_len = remain_len - variable_len;
    publish->buffer = rx_payload;
    publish->buffer_new = 1;
    publish->buffer_pos = 0;
    publish->buffer_len = payload_len;
    publish->total_len = payload_len;

    /* Only return the length provided in rx_buf_len */
    if ((int)publish->buffer_len >
        (rx_buf_len - (header_len + variable_len)))
    {
        publish->buffer_len = (rx_buf_len - (header_len + variable_len));
    }

    return header_len + variable_len + payload_len;
}

int MqttEncode_PublishResp(byte* tx_buf, int tx_buf_len, byte type,
    MqttPublishResp *publish_resp)
{
    int header_len, remain_len;
    byte *tx_payload;
    MqttQoS qos;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL || publish_resp == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-2.3.1-1] PUBACK/PUBREC/PUBREL/PUBCOMP require a non-zero packet id */
    if (publish_resp->packet_id == 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
    }

    /* Determine packet length */
    remain_len = MQTT_DATA_LEN_SIZE; /* For packet_id */

#ifdef WOLFMQTT_V5
    if (publish_resp->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5)
    {
        /* [MQTT-3.4.2.1/3.6.2.1/3.7.2.1] Reject an out-of-table Reason Code. */
        if (!MqttPacket_PublishRespReasonCodeValid(type,
                publish_resp->reason_code)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
        }
        if (publish_resp->props != NULL) {
            /* Determine length of properties */
            props_len = MqttEncode_Props((MqttPacketType)type,
                            publish_resp->props, NULL);
            if (props_len >= 0) {
                /* Determine the length of the "property length" */
                int tmp_len = MqttEncode_Vbi(NULL, props_len);
                if (tmp_len < 0) {
                    return tmp_len;
                }
                remain_len += props_len;
                remain_len += tmp_len;
            }
            else
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
        }
        if (publish_resp->reason_code != MQTT_REASON_SUCCESS ||
            publish_resp->props != NULL) {
            /* Reason Code */
            remain_len++;
        }
    }
#endif

    /* Determine Qos value */
    qos = (type == MQTT_PACKET_TYPE_PUBLISH_REL) ? MQTT_QOS_1 : MQTT_QOS_0;

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        type, 0, qos, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header */
    tx_payload += MqttEncode_Num(&tx_buf[header_len], publish_resp->packet_id);

#ifdef WOLFMQTT_V5
    if (publish_resp->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5)
    {
        if (publish_resp->reason_code != MQTT_REASON_SUCCESS ||
            publish_resp->props != NULL) {
            /* Encode the Reason Code */
            *tx_payload++ = publish_resp->reason_code;
        }
        if (publish_resp->props != NULL) {
            /* Encode the property length */
            int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            tx_payload += tmp_len;

            /* Encode properties */
            tmp_len = MqttEncode_Props((MqttPacketType)type,
                            publish_resp->props, tx_payload);
            if (tmp_len < 0) {
                return tmp_len;
            }
            tx_payload += tmp_len;
        }
    }
#endif

    (void)tx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

int MqttDecode_PublishResp(byte* rx_buf, int rx_buf_len, byte type,
    MqttPublishResp *publish_resp)
{
    int header_len, remain_len;
    byte *rx_payload;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        type, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }

    /* MQTT 3.1.1 sections 3.4-3.7: PUBACK/PUBREC/PUBREL/PUBCOMP variable header is
     * exactly the two-byte Packet Identifier and there is no payload -
     * Remaining Length is fixed at 2. v5 sections 3.4-3.7 relaxes this to allow
     * an optional Reason Code and Properties block, so the longer form is
     * only valid when the caller has identified the connection as v5.
     * (publish_resp == NULL takes the strict path: with no struct to
     * carry reason_code/props, anything beyond the Packet Identifier
     * cannot be consumed and is therefore extra payload.) */
#ifdef WOLFMQTT_V5
    if (publish_resp != NULL &&
        publish_resp->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        if (remain_len < MQTT_DATA_LEN_SIZE) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    else
#endif
    {
        if (remain_len != MQTT_DATA_LEN_SIZE) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }

    rx_payload = &rx_buf[header_len];

    /* Decode variable header */
    if (publish_resp) {
        int tmp;
        tmp = MqttDecode_Num(rx_payload, &publish_resp->packet_id,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            return tmp;
        }
        rx_payload += tmp;

        /* A publish response echoes the Packet Identifier of the PUBLISH it
         * acknowledges, and [MQTT-2.3.1-1] requires that identifier to be
         * non-zero. Zero can never name an in-flight exchange, so treat it as
         * the protocol violation it is and let the caller close the Network
         * Connection per [MQTT-4.8.0-1], rather than silently discarding the
         * packet as spurious. */
        if (publish_resp->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }

#ifdef WOLFMQTT_V5
        publish_resp->props = NULL;
        if (publish_resp->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            byte* packet_end;

            /* remain_len is attacker-controlled; the whole packet must be
             * present before any field is bounded by its end */
            if (rx_buf_len < header_len + remain_len) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            packet_end = &rx_buf[header_len + remain_len];

            if (remain_len > MQTT_DATA_LEN_SIZE) {
                /* Decode the Reason Code */
                publish_resp->reason_code = *rx_payload++;
                /* MQTT 5.0 sections 3.4.2.1 to 3.7.2.1: only the codes
                 * listed for this packet type are defined. */
                if (!MqttPacket_PublishRespReasonCodeValid(type,
                        publish_resp->reason_code)) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
            }
            else {
                publish_resp->reason_code = MQTT_REASON_SUCCESS;
            }

            if (remain_len > MQTT_DATA_LEN_SIZE+1) {
                word32 props_len = 0;
                int props_tmp;

                /* Decode Length of Properties */
                props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                        (word32)(packet_end - rx_payload));
                if (props_tmp < 0)
                    return props_tmp;
                rx_payload += props_tmp;
                if (props_len > (word32)(packet_end - rx_payload)) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                }
                if (props_len > 0) {
                    /* Decode the Properties */
                    props_tmp = MqttDecode_Props((MqttPacketType)type,
                            &publish_resp->props, rx_payload,
                            (word32)(packet_end - rx_payload), props_len);
                    if (props_tmp < 0)
                        return props_tmp;
                    rx_payload += props_tmp;
                }
            }
            /* MQTT 5.0 sections 3.4.2 to 3.7.2: no payload follows the
             * Properties. */
            if (rx_payload != packet_end) {
                if (publish_resp->props != NULL) {
                    (void)MqttProps_Free(publish_resp->props);
                    publish_resp->props = NULL;
                }
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
        }
#endif
    }

    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

int MqttEncode_Subscribe(byte *tx_buf, int tx_buf_len,
    MqttSubscribe *subscribe)
{
    int header_len, remain_len, i;
    byte *tx_payload;
    MqttTopic *topic;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL || subscribe == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-2.3.1-1] SUBSCRIBE packets require a non-zero packet identifier */
    if (subscribe->packet_id == 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
    }

    /* [MQTT-3.8.3-3] SUBSCRIBE must carry at least one topic filter */
    if (subscribe->topic_count <= 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Determine packet length */
    remain_len = MQTT_DATA_LEN_SIZE; /* For packet_id */
    for (i = 0; i < subscribe->topic_count; i++) {
        topic = &subscribe->topics[i];
        if ((topic != NULL) && (topic->topic_filter != NULL)) {
            /* MQTT UTF-8 strings are limited to 65535 bytes [MQTT-1.5.3] */
            size_t str_len = XSTRLEN(topic->topic_filter);
            if (str_len > (size_t)0xFFFF) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
            }
            if (topic->qos > MQTT_QOS_2) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
            }
            /* Reject filters the decoder would treat as malformed so the
             * encoder cannot emit an undecodable SUBSCRIBE [MQTT-4.7]. */
        #ifdef WOLFMQTT_V5
            if (!MqttPacket_TopicFilterValid_ex(topic->topic_filter,
                    (word16)str_len, subscribe->protocol_level)) {
        #else
            if (!MqttPacket_TopicFilterValid(topic->topic_filter,
                    (word16)str_len)) {
        #endif
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
            /* [MQTT-1.5.3-1] Topic Filter is an MQTT UTF-8 string. */
            if (!MqttEncode_Utf8Ok(topic->topic_filter, str_len)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
            /* MQTT 3.1.1 section 2.2.3 / MQTT 5.0 section 2.1.4: keep the
             * sum within the Remaining Length limit so it cannot overflow */
            if ((word32)remain_len > MQTT_PACKET_MAX_REMAIN_LEN -
                    ((word32)str_len + MQTT_DATA_LEN_SIZE + 1)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            remain_len += (int)str_len + MQTT_DATA_LEN_SIZE;
            remain_len++; /* For QoS */
        }
        else {
            /* Topic count is invalid */
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
    }
#ifdef WOLFMQTT_V5
    if (subscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Determine length of properties */
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_SUBSCRIBE,
                                    subscribe->props, NULL);
        if (props_len >= 0) {
            /* Determine the length of the "property length" */
            int tmp_len = MqttEncode_Vbi(NULL, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            remain_len += props_len;
            remain_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif


    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_SUBSCRIBE, 0, MQTT_QOS_1, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header */
    tx_payload += MqttEncode_Num(&tx_buf[header_len], subscribe->packet_id);

#ifdef WOLFMQTT_V5
    if (subscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Encode the property length */
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode properties */
        tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_SUBSCRIBE,
                        subscribe->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;
    }
#endif

    /* Encode payload */
    for (i = 0; i < subscribe->topic_count; i++) {
        byte options;
        topic = &subscribe->topics[i];
        tx_payload += MqttEncode_String(tx_payload, topic->topic_filter);
        options = (byte)topic->qos;
    #ifdef WOLFMQTT_V5
        /* [MQTT v5 3.8.3.1] merge No Local, Retain As Published and Retain
         * Handling (bits 2-5). These bits are reserved (MUST be 0) in
         * v3.1.1, so only fold them in for a v5 SUBSCRIBE. */
        if (subscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            /* Reject options the decoder would treat as malformed: bits
             * outside 2-5 must be 0 and Retain Handling (bits 4-5) = 3 is
             * reserved, so the encoder cannot emit an undecodable SUBSCRIBE. */
            if ((topic->sub_options & ~MQTT_SUBSCRIBE_OPTIONS_MASK) != 0 ||
                ((topic->sub_options >> 4) & 0x03) == 0x03) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
            /* [MQTT-3.8.3-4] No Local MUST NOT be set on a Shared
             * Subscription. */
            if ((topic->sub_options & MQTT_SUBSCRIBE_NO_LOCAL) != 0 &&
                    MqttPacket_TopicFilterIsShared(topic->topic_filter,
                        (word16)XSTRLEN(topic->topic_filter))) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
            options |= (byte)(topic->sub_options & MQTT_SUBSCRIBE_OPTIONS_MASK);
        }
    #endif
        /* Sanity check for compilers */
        if (tx_payload != NULL) {
            *tx_payload = options;
        }
        tx_payload++;
    }

    /* Return total length of packet */
    return header_len + remain_len;
}

#ifdef WOLFMQTT_BROKER
int MqttDecode_Subscribe(byte *rx_buf, int rx_buf_len, MqttSubscribe *subscribe)
{
    int header_len, remain_len;
    byte *rx_payload;
    byte *rx_end;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0 || subscribe == NULL ||
            subscribe->topics == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_SUBSCRIBE, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }
    if (rx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    rx_payload = &rx_buf[header_len];
    rx_end = rx_payload + remain_len;

    /* Decode variable header */
    if (subscribe) {
        int tmp;
        tmp = MqttDecode_Num(rx_payload, &subscribe->packet_id,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            return tmp;
        }
        /* [MQTT-2.3.1-1] SUBSCRIBE packets must carry a non-zero
         * Packet Identifier. */
        if (subscribe->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }
        rx_payload += tmp;

#ifdef WOLFMQTT_V5
        subscribe->props = NULL;
        if (subscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            word32 props_len = 0;
            int props_tmp;

            /* Decode Length of Properties */
            if (rx_buf_len < (rx_payload - rx_buf)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)));
            if (props_tmp < 0) {
                return props_tmp;
            }
            rx_payload += props_tmp;
            if (props_len > 0) {
                /* Decode the Properties */
                props_tmp = MqttDecode_Props(MQTT_PACKET_TYPE_SUBSCRIBE,
                        &subscribe->props, rx_payload,
                        (word32)(rx_buf_len - (rx_payload - rx_buf)),
                        props_len);
                if (props_tmp < 0) {
                    return props_tmp;
                }
                rx_payload += props_tmp;
            }
        }
#endif

        subscribe->topic_count = 0;

        while (rx_payload < rx_end) {
            MqttTopic *topic;
            byte options;
            word16 filter_len = 0;
            if (subscribe->topic_count >= MAX_MQTT_TOPICS) {
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                break;
            }
            topic = &subscribe->topics[subscribe->topic_count];
            tmp = MqttDecode_String(rx_payload, &topic->topic_filter,
                    &filter_len, (word32)(rx_end - rx_payload));
            if (tmp < 0) {
                break;
            }
            if (rx_payload + tmp > rx_end) {
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                break;
            }
            /* [MQTT-4.7.3-1] / [MQTT-4.7.1-2] / [MQTT-4.7.1-3] Reject
             * empty filters and malformed wildcard placement. */
        #ifdef WOLFMQTT_V5
            if (!MqttPacket_TopicFilterValid_ex(topic->topic_filter,
                                             filter_len,
                                             subscribe->protocol_level)) {
        #else
            if (!MqttPacket_TopicFilterValid(topic->topic_filter,
                                             filter_len)) {
        #endif
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                break;
            }
            rx_payload += tmp;
            if (rx_payload >= rx_end) {
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                break;
            }
            options = *rx_payload++;
            /* MQTT 3.1.1 section 3.8.3.1: bits 2-7 of the SUBSCRIBE options byte
             * are reserved and MUST be 0; Requested QoS (bits 0-1) MUST
             * be 0, 1, or 2. v5 section 3.8.3.1 redefines bits 2-5 as No Local,
             * Retain As Published, and Retain Handling - bits 6-7 stay
             * reserved, Retain Handling = 3 is also reserved, and QoS = 3
             * remains invalid. The fixed-header [MQTT-3.8.1-1] reserved-
             * flag check has already run by this point; this check covers
             * the per-topic options byte the broker would otherwise be
             * forced to silently normalize. */
        #ifdef WOLFMQTT_V5
            if (subscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                if ((options & 0xC0) != 0 ||
                    (options & 0x03) > MQTT_QOS_2 ||
                    ((options >> 4) & 0x03) == 0x03) {
                    tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
                /* [MQTT-3.8.3-4] No Local MUST NOT be set on a Shared
                 * Subscription; treat as a Protocol Error. */
                if ((options & MQTT_SUBSCRIBE_NO_LOCAL) != 0 &&
                        MqttPacket_TopicFilterIsShared(topic->topic_filter,
                            filter_len)) {
                    tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
            }
            else
        #endif
            {
                if ((options & 0xFC) != 0 ||
                    (options & 0x03) > MQTT_QOS_2) {
                    tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
            }
            topic->qos = (MqttQoS)(options & 0x03);
        #ifdef WOLFMQTT_V5
            /* Preserve v5 No Local / Retain As Published / Retain Handling
             * (bits 2-5) so the full options byte round-trips. Reserved and
             * QoS bits were validated above; for a valid v3.1.1 packet these
             * bits are 0. The broker applies Retain Handling when it sends
             * retained messages for a new subscription and keeps No Local
             * and Retain As Published with the subscription for fan-out. */
            topic->sub_options = (byte)(options & MQTT_SUBSCRIBE_OPTIONS_MASK);
        #endif
            subscribe->topic_count++;
        }

        /* [MQTT-3.8.3-3] The payload of a SUBSCRIBE packet MUST contain at
         * least one Topic Filter / QoS pair. v5 section 3.8.3 carries the same
         * minimum-cardinality requirement. */
        if (tmp >= 0 && subscribe->topic_count == 0) {
            tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        if (tmp < 0) {
        #ifdef WOLFMQTT_V5
            /* Free any v5 properties decoded above so a malformed topic
             * filter cannot leak the property list; the broker caller only
             * frees props on the success path. */
            MqttProps_Free(subscribe->props);
            subscribe->props = NULL;
        #endif
            return tmp;
        }
    }

    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}
#endif /* WOLFMQTT_BROKER */

int MqttDecode_SubscribeAck(byte* rx_buf, int rx_buf_len,
    MqttSubscribeAck *subscribe_ack)
{
    int header_len, remain_len;
    byte *rx_payload;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0 || subscribe_ack == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_SUBSCRIBE_ACK, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }

    /* Validate remain_len (need at least packet_id) */
    if (remain_len < MQTT_DATA_LEN_SIZE) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
#ifdef WOLFMQTT_V5
    /* MQTT 5.0 section 3.9.2: a v5 SUBACK always carries a Property Length
     * after the Packet Identifier, even when it is zero. */
    if (subscribe_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            remain_len <= MQTT_DATA_LEN_SIZE) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
#endif

    rx_payload = &rx_buf[header_len];

    /* Decode variable header */
    if (subscribe_ack) {
        int tmp;
        tmp = MqttDecode_Num(rx_payload, &subscribe_ack->packet_id,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            return tmp;
        }
        rx_payload += tmp;
        /* [MQTT-2.3.1-1] The acknowledged request's identifier is
         * non-zero; reject 0 before any properties are decoded. */
        if (subscribe_ack->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }

#ifdef WOLFMQTT_V5
        subscribe_ack->props = NULL;
        if ((subscribe_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) &&
            (remain_len > MQTT_DATA_LEN_SIZE)) {
            word32 props_len = 0;
            int props_tmp;

            /* Decode Length of Properties */
            if (rx_buf_len < (rx_payload - rx_buf)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)));
            if (props_tmp < 0)
                return props_tmp;

            if (props_len <= (word32)(rx_buf_len - (rx_payload - rx_buf))) {
                rx_payload += props_tmp;
                if (props_len > 0) {
                    /* Decode the Properties */
                    props_tmp = MqttDecode_Props(MQTT_PACKET_TYPE_SUBSCRIBE_ACK,
                                &subscribe_ack->props, rx_payload,
                                (word32)(rx_buf_len - (rx_payload - rx_buf)),
                                props_len);
                    if (props_tmp < 0)
                        return props_tmp;
                    rx_payload += props_tmp;
                }
            }
            else {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
        }
#endif

        /* payload is list of return codes (MqttSubscribeAckReturnCodes) */
        {
            int payload_len = remain_len -
                    (int)(rx_payload - &rx_buf[header_len]);
            int buf_remain = rx_buf_len - (int)(rx_payload - rx_buf);
            byte level = 0;
            int i;
            if (payload_len < 0 || buf_remain < 0) {
            #ifdef WOLFMQTT_V5
                if (subscribe_ack->props != NULL) {
                    (void)MqttProps_Free(subscribe_ack->props);
                    subscribe_ack->props = NULL;
                }
            #endif
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            if (payload_len > buf_remain) {
            #ifdef WOLFMQTT_V5
                if (subscribe_ack->props != NULL) {
                    (void)MqttProps_Free(subscribe_ack->props);
                    subscribe_ack->props = NULL;
                }
            #endif
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            /* [MQTT-3.9.3-1] One return code per Topic Filter, and the ack
             * stores MAX_MQTT_TOPICS of them: more cannot be represented or
             * checked, so refuse the SUBACK rather than truncate it (as
             * MqttDecode_UnsubscribeAck does). */
            if (payload_len > MAX_MQTT_TOPICS) {
            #ifdef WOLFMQTT_V5
                if (subscribe_ack->props != NULL) {
                    (void)MqttProps_Free(subscribe_ack->props);
                    subscribe_ack->props = NULL;
                }
            #endif
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            subscribe_ack->return_code_count = (word16)payload_len;
        #ifdef WOLFMQTT_V5
            level = subscribe_ack->protocol_level;
        #endif
            /* [MQTT-3.9.3-2] Reject reserved SUBACK return codes before
             * the bytes are copied into the caller's struct so a
             * malformed broker response never surfaces to upper-layer
             * subscription handling. Under v5 the property block has
             * already been allocated above; free it before returning so
             * a malformed-broker stream doesn't leak per-SUBACK. */
            for (i = 0; i < payload_len; i++) {
                if (!MqttPacket_SubAckReturnCodeValid(rx_payload[i], level)) {
                #ifdef WOLFMQTT_V5
                    if (subscribe_ack->props != NULL) {
                        (void)MqttProps_Free(subscribe_ack->props);
                        subscribe_ack->props = NULL;
                    }
                #endif
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
            }
            XMEMSET(subscribe_ack->return_codes, 0, MAX_MQTT_TOPICS);
            XMEMCPY(subscribe_ack->return_codes, rx_payload, payload_len);
        }
    }

    /* Return total length of packet */
    return header_len + remain_len;
}

int MqttEncode_Unsubscribe(byte *tx_buf, int tx_buf_len,
    MqttUnsubscribe *unsubscribe)
{
    int header_len, remain_len, i;
    byte *tx_payload;
    MqttTopic *topic;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL || unsubscribe == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-2.3.1-1] UNSUBSCRIBE packets require a non-zero packet identifier */
    if (unsubscribe->packet_id == 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
    }

    /* [MQTT-3.10.3-2] UNSUBSCRIBE must carry at least one topic filter */
    if (unsubscribe->topic_count <= 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Determine packet length */
    remain_len = MQTT_DATA_LEN_SIZE; /* For packet_id */
    for (i = 0; i < unsubscribe->topic_count; i++) {
        topic = &unsubscribe->topics[i];
        if ((topic != NULL) && (topic->topic_filter != NULL)) {
            /* MQTT UTF-8 strings are limited to 65535 bytes [MQTT-1.5.3] */
            size_t str_len = XSTRLEN(topic->topic_filter);
            if (str_len > (size_t)0xFFFF) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
            }
            /* Reject filters the decoder would treat as malformed so the
             * encoder cannot emit an undecodable UNSUBSCRIBE [MQTT-4.7]. */
        #ifdef WOLFMQTT_V5
            if (!MqttPacket_TopicFilterValid_ex(topic->topic_filter,
                    (word16)str_len, unsubscribe->protocol_level)) {
        #else
            if (!MqttPacket_TopicFilterValid(topic->topic_filter,
                    (word16)str_len)) {
        #endif
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
            /* [MQTT-1.5.3-1] Topic Filter is an MQTT UTF-8 string. */
            if (!MqttEncode_Utf8Ok(topic->topic_filter, str_len)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
            /* MQTT 3.1.1 section 2.2.3 / MQTT 5.0 section 2.1.4: keep the
             * sum within the Remaining Length limit so it cannot overflow */
            if ((word32)remain_len > MQTT_PACKET_MAX_REMAIN_LEN -
                    ((word32)str_len + MQTT_DATA_LEN_SIZE)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            remain_len += (int)str_len + MQTT_DATA_LEN_SIZE;
        }
        else {
            /* Topic count is invalid */
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
    }
#ifdef WOLFMQTT_V5
    if (unsubscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Determine length of properties */
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_UNSUBSCRIBE,
                                            unsubscribe->props, NULL);
        if (props_len >= 0) {
            /* Determine the length of the "property length" */
            int tmp_len = MqttEncode_Vbi(NULL, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            remain_len += props_len;
            remain_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_UNSUBSCRIBE, 0, MQTT_QOS_1, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header */
    tx_payload += MqttEncode_Num(&tx_buf[header_len], unsubscribe->packet_id);
#ifdef WOLFMQTT_V5
    if (unsubscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Encode the property length */
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode properties */
        tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_UNSUBSCRIBE,
                        unsubscribe->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;
    }
#endif


    /* Encode payload */
    for (i = 0; i < unsubscribe->topic_count; i++) {
        topic = &unsubscribe->topics[i];
        tx_payload += MqttEncode_String(tx_payload, topic->topic_filter);
    }

    /* Return total length of packet */
    return header_len + remain_len;
}

#ifdef WOLFMQTT_BROKER
int MqttDecode_Unsubscribe(byte *rx_buf, int rx_buf_len, MqttUnsubscribe *unsubscribe)
{
    int header_len, remain_len;
    byte *rx_payload;
    byte *rx_end;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0 || unsubscribe == NULL ||
            unsubscribe->topics == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_UNSUBSCRIBE, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }
    if (rx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    rx_payload = &rx_buf[header_len];
    rx_end = rx_payload + remain_len;

    /* Decode variable header */
    if (unsubscribe) {
        int tmp;
        tmp = MqttDecode_Num(rx_payload, &unsubscribe->packet_id,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            return tmp;
        }
        /* [MQTT-2.3.1-1] UNSUBSCRIBE packets must carry a non-zero
         * Packet Identifier. */
        if (unsubscribe->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }
        rx_payload += tmp;

#ifdef WOLFMQTT_V5
        unsubscribe->props = NULL;
        if (unsubscribe->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            word32 props_len = 0;
            int props_tmp;

            /* Decode Length of Properties */
            if (rx_buf_len < (rx_payload - rx_buf)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                    (word32)(rx_buf_len - (rx_payload - rx_buf)));
            if (props_tmp < 0) {
                return props_tmp;
            }
            rx_payload += props_tmp;
            if (props_len > 0) {
                /* Decode the Properties */
                props_tmp = MqttDecode_Props(MQTT_PACKET_TYPE_UNSUBSCRIBE,
                        &unsubscribe->props, rx_payload,
                        (word32)(rx_buf_len - (rx_payload - rx_buf)),
                        props_len);
                if (props_tmp < 0) {
                    return props_tmp;
                }
                rx_payload += props_tmp;
            }
        }
#endif

        unsubscribe->topic_count = 0;

        while (rx_payload < rx_end) {
            MqttTopic *topic;
            word16 filter_len = 0;
            if (unsubscribe->topic_count >= MAX_MQTT_TOPICS) {
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                break;
            }
            topic = &unsubscribe->topics[unsubscribe->topic_count];
            tmp = MqttDecode_String(rx_payload, &topic->topic_filter,
                    &filter_len, (word32)(rx_end - rx_payload));
            if (tmp < 0) {
                break;
            }
            if (rx_payload + tmp > rx_end) {
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                break;
            }
            /* [MQTT-4.7.3-1] / [MQTT-4.7.1-2] / [MQTT-4.7.1-3]: an
             * UNSUBSCRIBE Topic Filter must obey the same syntax rules
             * as a SUBSCRIBE Topic Filter. */
        #ifdef WOLFMQTT_V5
            if (!MqttPacket_TopicFilterValid_ex(topic->topic_filter,
                                             filter_len,
                                             unsubscribe->protocol_level)) {
        #else
            if (!MqttPacket_TopicFilterValid(topic->topic_filter,
                                             filter_len)) {
        #endif
                tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                break;
            }
            rx_payload += tmp;
            unsubscribe->topic_count++;
        }

        /* [MQTT-3.10.3-2] The Payload of an UNSUBSCRIBE packet MUST
         * contain at least one Topic Filter. v5 section 3.10.3 carries the same
         * minimum-cardinality requirement. */
        if (tmp >= 0 && unsubscribe->topic_count == 0) {
            tmp = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        if (tmp < 0) {
        #ifdef WOLFMQTT_V5
            /* Free any v5 properties decoded above so a malformed topic
             * filter cannot leak the property list; the broker caller only
             * frees props on the success path. */
            MqttProps_Free(unsubscribe->props);
            unsubscribe->props = NULL;
        #endif
            return tmp;
        }
    }

    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}
#endif /* WOLFMQTT_BROKER */

int MqttDecode_UnsubscribeAck(byte *rx_buf, int rx_buf_len,
    MqttUnsubscribeAck *unsubscribe_ack)
{
    int header_len, remain_len;
    byte *rx_payload;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0 || unsubscribe_ack == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }

    /* Reject a truncated read: a broker advertising a Remaining Length larger
     * than the bytes actually received would otherwise make reason_code_count
     * (derived from remain_len) point past the buffer, so the caller's
     * rejection scan reads out of bounds. */
    if (rx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

    /* MQTT 3.1.1 section 3.11.1: the variable header is exactly the two-byte
     * Packet Identifier and there is no payload, so Remaining Length is fixed
     * at 2. v5 section 3.11.2 appends a Property Length, which is present
     * even when zero, so a v5 packet holding only the Packet Identifier is
     * malformed. */
#ifdef WOLFMQTT_V5
    if (unsubscribe_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        if (remain_len <= MQTT_DATA_LEN_SIZE) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    else
#endif
    {
        if (remain_len != MQTT_DATA_LEN_SIZE) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }

    rx_payload = &rx_buf[header_len];

    /* Decode variable header */
    if (unsubscribe_ack) {
        int tmp;
        tmp = MqttDecode_Num(rx_payload, &unsubscribe_ack->packet_id,
                (word32)(rx_buf_len - (rx_payload - rx_buf)));
        if (tmp < 0) {
            return tmp;
        }
        rx_payload += tmp;
        /* [MQTT-2.3.1-1] The acknowledged request's identifier is
         * non-zero; reject 0 before any properties are decoded. */
        if (unsubscribe_ack->packet_id == 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
        }
#ifdef WOLFMQTT_V5
        unsubscribe_ack->props = NULL;
        if (unsubscribe_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            /* Bound properties by the packet end, not rx_buf_len: a caller
             * buffer may hold bytes from the next packet, and consuming them
             * here would push rx_payload past this packet and underflow
             * reason_code_count to a huge word16. */
            byte* packet_end = &rx_buf[header_len + remain_len];
            word32 rc_idx;
            word32 rc_len;

            if (remain_len > MQTT_DATA_LEN_SIZE) {
                word32 props_len = 0;
                int props_tmp;

                /* Decode Length of Properties */
                props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                        (word32)(packet_end - rx_payload));
                if (props_tmp < 0)
                    return props_tmp;

                if (props_len <= (word32)(packet_end - (rx_payload + props_tmp))) {
                    rx_payload += props_tmp;
                    if (props_len > 0) {
                        /* Decode the Properties */
                        props_tmp = MqttDecode_Props(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK,
                                &unsubscribe_ack->props, rx_payload,
                                (word32)(packet_end - rx_payload),
                                props_len);
                        if (props_tmp < 0)
                            return props_tmp;
                        rx_payload += props_tmp;
                    }
                }
                else {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                }
            }

            /* Reason codes are stored in the payload, one per topic filter */
            if (rx_payload > packet_end) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            /* Count the codes at full width; narrowing first would wrap a
             * count of 65536 or more and skip the checks below. */
            rc_len = (word32)(packet_end - rx_payload);

            /* [MQTT-4.8.0-1] Reject reserved UNSUBACK reason codes, mirroring
             * the SUBACK path; free any decoded v5 props before returning. */
            for (rc_idx = 0; rc_idx < rc_len; rc_idx++) {
                if (!MqttPacket_UnsubAckReasonCodeValid(rx_payload[rc_idx])) {
                    if (unsubscribe_ack->props != NULL) {
                        (void)MqttProps_Free(unsubscribe_ack->props);
                        unsubscribe_ack->props = NULL;
                    }
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
            }
            /* Copy into the ack, as the SUBACK return codes are: in
             * multithread builds the receive buffer is reused by another
             * reader before the waiting thread looks at the codes. The ack
             * holds MAX_MQTT_TOPICS codes, so more cannot be represented and
             * reason_code_count must never exceed what is stored. */
            if (rc_len > MAX_MQTT_TOPICS) {
                if (unsubscribe_ack->props != NULL) {
                    (void)MqttProps_Free(unsubscribe_ack->props);
                    unsubscribe_ack->props = NULL;
                }
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            unsubscribe_ack->reason_code_count = (word16)rc_len;
            XMEMSET(unsubscribe_ack->reason_codes_buf, 0,
                sizeof(unsubscribe_ack->reason_codes_buf));
            XMEMCPY(unsubscribe_ack->reason_codes_buf, rx_payload,
                unsubscribe_ack->reason_code_count);
            unsubscribe_ack->reason_codes = unsubscribe_ack->reason_codes_buf;
        }
#endif
    }
    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

#ifdef WOLFMQTT_BROKER
int MqttEncode_UnsubscribeAck(byte *tx_buf, int tx_buf_len, MqttUnsubscribeAck *unsubscribe_ack)
{
    int header_len, remain_len;
    byte *tx_payload;
#ifdef WOLFMQTT_V5
    int props_len = 0;
    int reason_code_count = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL || unsubscribe_ack == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-2.3.1-1] UNSUBACK requires a non-zero Packet Identifier. */
    if (unsubscribe_ack->packet_id == 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PACKET_ID);
    }

    /* Determine packet length */
    remain_len = MQTT_DATA_LEN_SIZE; /* For packet_id */
#ifdef WOLFMQTT_V5
    if (unsubscribe_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Determine length of properties */
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK,
                        unsubscribe_ack->props, NULL);
        if (props_len >= 0) {
            /* Determine the length of the "property length" */
            int tmp_len = MqttEncode_Vbi(NULL, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            remain_len += props_len;
            remain_len += tmp_len;
        }
        else
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);

        if (unsubscribe_ack->reason_codes != NULL &&
            unsubscribe_ack->reason_code_count > 0) {
            int i;

            /* [MQTT-3.11.3-2] Do not serialize a reserved Reason Code. */
            for (i = 0; i < unsubscribe_ack->reason_code_count; i++) {
                if (!MqttPacket_UnsubAckReasonCodeValid(
                        unsubscribe_ack->reason_codes[i])) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
                }
            }
            reason_code_count = unsubscribe_ack->reason_code_count;
            remain_len += reason_code_count;
        }
    }
#endif

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK, 0, 0, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header */
    tx_payload += MqttEncode_Num(&tx_buf[header_len], unsubscribe_ack->packet_id);

#ifdef WOLFMQTT_V5
    if (unsubscribe_ack->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Encode the property length */
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode properties */
        tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK,
                        unsubscribe_ack->props, tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode reason codes (one per topic) */
        if (reason_code_count > 0) {
            int i;
            for (i = 0; i < reason_code_count; i++) {
                *tx_payload++ = unsubscribe_ack->reason_codes[i];
            }
        }
    }
#endif

    (void)tx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}
#endif /* WOLFMQTT_BROKER */

int MqttEncode_Ping(byte *tx_buf, int tx_buf_len, MqttPing* ping)
{
    int header_len, remain_len = 0;

    /* Validate required arguments */
    if (tx_buf == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_PING_REQ, 0, 0, 0);
    if (header_len < 0) {
        return header_len;
    }

    if (ping) {
        /* nothing to encode */
    }

    /* Return total length of packet */
    return header_len + remain_len;
}

int MqttDecode_Ping(byte *rx_buf, int rx_buf_len, MqttPing* ping)
{
    int header_len, remain_len;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_PING_RESP, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }

    /* MQTT 3.1.1 section 3.13 / v5 section 3.13: PINGRESP has no variable header and no
     * payload, so Remaining Length MUST be 0. */
    if (remain_len != 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    if (ping) {
        /* nothing to decode */
    }

    /* Return total length of packet */
    return header_len + remain_len;
}

int MqttEncode_Disconnect(byte *tx_buf, int tx_buf_len,
        MqttDisconnect* disconnect)
{
    int header_len;
    int remain_len = 0;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#endif

    /* Validate required arguments */
    if (tx_buf == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

#ifdef WOLFMQTT_V5
    if ((disconnect != NULL) &&
        (disconnect->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5)) {

        if (!MqttPacket_DisconnectReasonCodeValid(disconnect->reason_code)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
        if (disconnect->props != NULL) {
            /* Determine length of properties */
            props_len = MqttEncode_Props(MQTT_PACKET_TYPE_DISCONNECT,
                                        disconnect->props, NULL);
            if (props_len >= 0) {
                /* Determine the length of the "property length" */
                int tmp_len = MqttEncode_Vbi(NULL, props_len);
                if (tmp_len < 0) {
                    return tmp_len;
                }
                remain_len += props_len;
                remain_len += tmp_len;
            }
            else
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
        }
        if ((remain_len != 0) ||
            (disconnect->reason_code != MQTT_REASON_SUCCESS)) {
            /* Length of Reason Code */
            remain_len++;
        }
    }
#endif

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
        MQTT_PACKET_TYPE_DISCONNECT, 0, 0, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

#ifdef WOLFMQTT_V5
    if ((disconnect != NULL) &&
        (disconnect->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5)) {
        byte* tx_payload = &tx_buf[header_len];
        if ((remain_len != 0) ||
            (disconnect->reason_code != MQTT_REASON_SUCCESS)) {
            /* Encode the Reason Code */
            *tx_payload++ = disconnect->reason_code;
        }

        if (disconnect->props != NULL) {
            /* Encode the property length */
            int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
            if (tmp_len < 0) {
                return tmp_len;
            }
            tx_payload += tmp_len;

            /* Encode properties */
            tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_DISCONNECT,
                            disconnect->props, tx_payload);
            if (tmp_len < 0) {
                return tmp_len;
            }
            tx_payload += tmp_len;
        }
        (void)tx_payload;
    }
#else
    (void)disconnect;
#endif

    /* Return total length of packet */
    return header_len + remain_len;
}

#if defined(WOLFMQTT_BROKER) && !defined(WOLFMQTT_V5)
int MqttDecode_Disconnect(byte *rx_buf, int rx_buf_len, MqttDisconnect* disc)
{
    int header_len, remain_len;

    /* Validate required arguments */
    if (rx_buf == NULL || rx_buf_len <= 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_DISCONNECT, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }

    /* MQTT 3.1.1 section 3.14: DISCONNECT has no variable header and no payload,
     * so Remaining Length MUST be 0. The WOLFMQTT_V5 decoder below
     * legitimately accepts remain_len > 0 for the Reason Code and
     * Properties. */
    if (remain_len != 0) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    if (disc) {
        /* nothing to decode for v3.1.1 */
    }

    /* Return total length of packet */
    return header_len + remain_len;
}
#endif /* WOLFMQTT_BROKER && !WOLFMQTT_V5 */


#ifdef WOLFMQTT_V5
int MqttDecode_Disconnect(byte *rx_buf, int rx_buf_len, MqttDisconnect *disc)
{
    int header_len, remain_len;
    byte *rx_payload;
    word32 props_len = 0;

    /* Validate required arguments */
    if ((rx_buf == NULL) || (rx_buf_len <= 0) || (disc == NULL)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
        MQTT_PACKET_TYPE_DISCONNECT, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }
    rx_payload = &rx_buf[header_len];

    disc->props = NULL;
    if (remain_len > 0) {
        byte* packet_end;

        /* remain_len is attacker-controlled; the whole packet must be
         * present before any field is bounded by its end */
        if (rx_buf_len < header_len + remain_len) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        packet_end = &rx_buf[header_len + remain_len];

        /* Decode variable header */
        disc->reason_code = *rx_payload++;
        /* [MQTT-3.14.2-1] The Reason Code must be one of Table 3-10 */
        if (!MqttPacket_DisconnectReasonCodeValid(disc->reason_code)) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }

        if (remain_len > 1) {
            int props_tmp;
            /* Decode Length of Properties */
            props_tmp = MqttDecode_Vbi(rx_payload, &props_len,
                    (word32)(packet_end - rx_payload));
            if (props_tmp < 0)
                return props_tmp;
            rx_payload += props_tmp;
            if (props_len > (word32)(packet_end - rx_payload)) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            if (props_len > 0) {
                /* Decode the Properties */
                props_tmp = MqttDecode_Props(MQTT_PACKET_TYPE_DISCONNECT,
                        &disc->props, rx_payload,
                        (word32)(packet_end - rx_payload), props_len);
                if (props_tmp < 0)
                    return props_tmp;
                rx_payload += props_tmp;
            }
        }
        /* MQTT 5.0 section 3.14.3: DISCONNECT has no payload. */
        if (rx_payload != packet_end) {
            if (disc->props != NULL) {
                (void)MqttProps_Free(disc->props);
                disc->props = NULL;
            }
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    else {
        /* [MQTT-3.14.2.1] Remaining Length < 1 means Normal Disconnection */
        disc->reason_code = MQTT_REASON_SUCCESS;
    }

    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

int MqttEncode_Auth(byte *tx_buf, int tx_buf_len, MqttAuth *auth)
{
    int header_len, remain_len = 0;
    byte* tx_payload;
    int props_len = 0;
    MqttProp* auth_prop;

    /* Validate required arguments */
    if ((tx_buf == NULL) || (tx_buf_len <= 0) || (auth == NULL)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* [MQTT-4.12] AUTH (REAUTH/CONT_AUTH) must carry an Authentication Method
     * property; reject if the list is empty or lacks it. A Success AUTH may
     * omit Properties entirely (MQTT 5.0 section 3.15.2.1), but once it has
     * any, the Authentication Method is required too (section 3.15.2.2.2). */
    if ((auth->reason_code == MQTT_REASON_CONT_AUTH) ||
        (auth->reason_code == MQTT_REASON_REAUTH) ||
        ((auth->reason_code == MQTT_REASON_SUCCESS) &&
         (auth->props != NULL))) {
        auth_prop = auth->props;
        while (auth_prop != NULL && auth_prop->type != MQTT_PROP_AUTH_METHOD) {
            auth_prop = auth_prop->next;
        }
        if (auth_prop == NULL) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
        }
    }

    /* Length of Reason Code */
    remain_len++;

    /* Determine length of properties */
    props_len = MqttEncode_Props(MQTT_PACKET_TYPE_AUTH,
                                auth->props, NULL);
    if (props_len >= 0) {
        /* Determine the length of the "property length" */
        int tmp_len = MqttEncode_Vbi(NULL, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        remain_len += props_len;
        remain_len += tmp_len;
    }
    else
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);

    /* [MQTT-3.15.2.2] A Success AUTH with no Properties is encoded with a
     * Remaining Length of 0 (the Reason Code and Property Length are omitted).
     * Emit that canonical short form so MqttDecode_Auth round-trips it instead
     * of rejecting the 2-byte body as malformed. */
    if ((auth->reason_code == MQTT_REASON_SUCCESS) && (props_len == 0)) {
        remain_len = 0;
    }

    /* Encode fixed header */
    header_len = MqttEncode_FixedHeader(tx_buf, tx_buf_len, remain_len,
                  MQTT_PACKET_TYPE_AUTH, 0, 0, 0);
    if (header_len < 0) {
        return header_len;
    }
    /* Check for buffer room */
    if (tx_buf_len < header_len + remain_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    tx_payload = &tx_buf[header_len];

    /* Encode variable header. [MQTT-3.15.2.1] Success (0x00) is valid too and
     * is accepted by MqttDecode_Auth, so encode it to keep the roundtrip. A
     * Success AUTH with no Properties uses the Remaining Length 0 short form
     * (selected above) and has no variable header to emit. */
    if (remain_len == 0) {
        /* Success short form: nothing further to encode. */
    }
    else if ((auth->reason_code == MQTT_REASON_SUCCESS) ||
        (auth->reason_code == MQTT_REASON_CONT_AUTH) ||
        (auth->reason_code == MQTT_REASON_REAUTH)) {

        *tx_payload++ = auth->reason_code;

        /* Encode the property length */
        int tmp_len = MqttEncode_Vbi(tx_payload, props_len);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;

        /* Encode properties */
        tmp_len = MqttEncode_Props(MQTT_PACKET_TYPE_AUTH, auth->props,
                        tx_payload);
        if (tmp_len < 0) {
            return tmp_len;
        }
        tx_payload += tmp_len;
    }
    else {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }

    (void)tx_payload;

    /* Return total length of packet */
    return header_len + remain_len;

}

int MqttDecode_Auth(byte *rx_buf, int rx_buf_len, MqttAuth *auth)
{
    int header_len, remain_len, tmp;
    byte *rx_payload;
    word32 props_len = 0;
    MqttProp* auth_prop;


    /* Validate required arguments */
    if ((rx_buf == NULL) || (rx_buf_len <= 0) || (auth == NULL)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    /* Decode fixed header */
    header_len = MqttDecode_FixedHeader(rx_buf, rx_buf_len, &remain_len,
                  MQTT_PACKET_TYPE_AUTH, NULL, NULL, NULL);
    if (header_len < 0) {
        return header_len;
    }
    rx_payload = &rx_buf[header_len];

    auth->props = NULL;
    if (remain_len > 0) {
        byte* packet_end;

        /* remain_len is attacker-controlled; the whole packet must be
         * present before any field is bounded by its end */
        if (rx_buf_len < header_len + remain_len) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        packet_end = &rx_buf[header_len + remain_len];

        /* Decode variable header */
        auth->reason_code = *rx_payload++;
        if ((auth->reason_code == MQTT_REASON_SUCCESS) ||
            (auth->reason_code == MQTT_REASON_CONT_AUTH) ||
            (auth->reason_code == MQTT_REASON_REAUTH))
        {
            /* Decode Length of Properties */
            tmp = MqttDecode_Vbi(rx_payload, &props_len,
                    (word32)(packet_end - rx_payload));
            if (tmp < 0)
                return tmp;

            if (props_len <= (word32)(packet_end - rx_payload - tmp)) {
                rx_payload += tmp;
                if (props_len > 0) {
                    /* Decode the Properties */
                    tmp = MqttDecode_Props(MQTT_PACKET_TYPE_AUTH,
                            &auth->props, rx_payload,
                            (word32)(packet_end - rx_payload), props_len);
                    if (tmp < 0)
                        return tmp;
                    rx_payload += tmp;
                }
                /* MQTT 5.0 section 3.15.3: AUTH has no payload. */
                if (rx_payload != packet_end) {
                    if (auth->props != NULL) {
                        (void)MqttProps_Free(auth->props);
                        auth->props = NULL;
                    }
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                if (auth->props == NULL) {
                    /* An AUTH that carries a reason code must also carry
                       properties (at minimum the Authentication Method). The
                       short form (reason 0x00 Success, no properties) has a
                       Remaining Length of 0 and never reaches this branch. */
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                /* MQTT 5.0 section 3.15.2.2.2: omitting the Authentication
                 * Method is a Protocol Error. */
                auth_prop = auth->props;
                while (auth_prop != NULL &&
                        auth_prop->type != MQTT_PROP_AUTH_METHOD) {
                    auth_prop = auth_prop->next;
                }
                if (auth_prop == NULL) {
                    (void)MqttProps_Free(auth->props);
                    auth->props = NULL;
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
            }
            else {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            }
        }
        else {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    else {
        /* Per MQTT 5.0 section 3.15.2: Remaining Length of 0 implies
           Reason Code of 0x00 (Success) with no Properties */
        auth->reason_code = MQTT_REASON_SUCCESS;
    }

    (void)rx_payload;

    /* Return total length of packet */
    return header_len + remain_len;
}

/* Reference counted: each call must be paired with one MqttProps_ShutDown
 * call. Calls must not run concurrently with each other. */
int MqttProps_Init(void)
{
    int ret = MQTT_CODE_SUCCESS;
#if !defined(WOLFMQTT_DYN_PROP) && defined(WOLFMQTT_MULTITHREAD)
    if (clientPropStack_lockInit == 0) {
        ret = wm_SemInit(&clientPropStack_lock);
    }
    if (ret == MQTT_CODE_SUCCESS) {
        clientPropStack_lockInit++;
    }
#endif
    return  ret;
}

/* Releases one MqttProps_Init reference and frees the shared property lock
 * when the last one is released. Calls must not run concurrently with each
 * other. */
int MqttProps_ShutDown(void)
{
    int ret = MQTT_CODE_SUCCESS;
#if !defined(WOLFMQTT_DYN_PROP) && defined(WOLFMQTT_MULTITHREAD)
    if (clientPropStack_lockInit > 1) {
        clientPropStack_lockInit--;
    }
    else if (clientPropStack_lockInit == 1) {
        ret = wm_SemFree(&clientPropStack_lock);
        if (ret == MQTT_CODE_SUCCESS) {
            clientPropStack_lockInit = 0;
        }
    }
#endif
    return ret;
}

/* Add property */
MqttProp* MqttProps_Add(MqttProp **head)
{
    MqttProp *new_prop = NULL, *prev = NULL, *cur;
#ifndef WOLFMQTT_DYN_PROP
    int i;
#endif

    if (head == NULL) {
        return NULL;
    }

#if !defined(WOLFMQTT_DYN_PROP) && defined(WOLFMQTT_MULTITHREAD)
    if (wm_SemLock(&clientPropStack_lock) != 0) {
        return NULL;
    }
#endif

    cur = *head;

    /* Find the end of the parameter list */
    while (cur != NULL) {
        prev = cur;
        cur = cur->next;
    };

#ifndef WOLFMQTT_DYN_PROP
    /* Find a free element */
    for (i = 0; i < MQTT_MAX_PROPS; i++) {
        if (clientPropStack[i].type == MQTT_PROP_NONE) {
            /* Found one */
            new_prop = &clientPropStack[i];
            XMEMSET(new_prop, 0, sizeof(MqttProp));
            break;
        }
    }
#else
    /* Allocate a new prop */
    new_prop = WOLFMQTT_MALLOC(sizeof(MqttProp));
    if (new_prop != NULL) {
        XMEMSET(new_prop, 0, sizeof(MqttProp));
    }
#endif

    if (new_prop != NULL) {
        /* set placeholder until caller sets it to a real type */
        new_prop->type = MQTT_PROP_TYPE_MAX;
        if (prev == NULL) {
            /* Start a new list */
            *head = new_prop;
        }
        else {
            /* Add to the existing list */
            prev->next = new_prop;
        }
    }
    else {
        /* Could not allocate property */
        (void)MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }

#if !defined(WOLFMQTT_DYN_PROP) && defined(WOLFMQTT_MULTITHREAD)
    (void)wm_SemUnlock(&clientPropStack_lock);
#endif

    return new_prop;
}

/* Free properties */
int MqttProps_Free(MqttProp *head)
{
    int ret = MQTT_CODE_SUCCESS;
#if !defined(WOLFMQTT_DYN_PROP) && defined(WOLFMQTT_MULTITHREAD)
    if ((ret = wm_SemLock(&clientPropStack_lock)) != 0) {
        return ret;
    }
#endif
    while (head != NULL) {
        MqttProp *tmp;

        tmp = head->next;
        /* Wipe the whole record so no pointer, length or value of the
         * released property (e.g. v5 Authentication Data) is left behind.
         * In the static pool this also marks the slot available, since
         * MQTT_PROP_NONE is zero. */
        CLIENT_FORCE_ZERO(head, sizeof(MqttProp));
#ifdef WOLFMQTT_DYN_PROP
        WOLFMQTT_FREE(head);
#endif
        head = tmp;
    }
#if !defined(WOLFMQTT_DYN_PROP) && defined(WOLFMQTT_MULTITHREAD)
    (void)wm_SemUnlock(&clientPropStack_lock);
#endif
    return ret;
}

/* Find the first property of a specific type. Returns NULL if none */
MqttProp* MqttProps_FindType(MqttProp *head, MqttPropertyType type)
{
    while (head != NULL) {
        if (head->type == type) {
            break;
        }
        head = head->next;
    }

    return head;
}

#endif /* WOLFMQTT_V5 */

int MqttPacket_HandleNetError(MqttClient *client, int rc)
{
    (void)client;
#ifdef WOLFMQTT_DISCONNECT_CB
    if (rc < 0 &&
        rc != MQTT_CODE_CONTINUE &&
        rc != MQTT_CODE_STDIN_WAKE)
    {
        /* don't use return code for now - future use */
        if (client->disconnect_cb)
            client->disconnect_cb(client, rc, client->disconnect_ctx);
    }
#endif
    return rc;
}

int MqttPacket_Write(MqttClient *client, byte* tx_buf, int tx_buf_len)
{
    int rc;
#ifdef WOLFMQTT_V5
    /* Compare unsigned: packet_sz_max is word32 and a malicious CONNACK can
     * set it above INT_MAX, where the old (int) cast turned it negative and
     * wedged every write. */
    if ((client->packet_sz_max > 0) && (tx_buf_len > 0) &&
        ((word32)tx_buf_len > client->packet_sz_max))
    {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_SERVER_PROP);
    }
    else
#endif
    {
        rc = MqttSocket_Write(client, tx_buf, tx_buf_len,
                client->cmd_timeout_ms);
    }

    rc = MqttPacket_HandleNetError(client, rc);
#ifndef WOLFMQTT_NO_TIME
    /* Record each fully written buffer (a whole packet, or one segment of a
     * streamed PUBLISH payload) so the keep-alive scheduler can measure how
     * long the outbound link has been idle. Only needed while auto-ping is
     * armed; skip the clock read otherwise. */
    if (rc == tx_buf_len && client->keep_alive_sec != 0) {
        client->last_tx_time = WOLFMQTT_GET_TIME_S();
    }
#endif
    return rc;
}

/* Read return code is length when > 0 */
int MqttPacket_Read(MqttClient *client, byte* rx_buf, int rx_buf_len,
    int timeout_ms)
{
    int rc, len, remain_read = 0, header_len = 0;
    word32 read_len;
    MqttPacket* header;

    if (client == NULL || rx_buf == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }
    if (rx_buf_len < MQTT_PACKET_MAX_LEN_BYTES + 1) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    header = (MqttPacket*)rx_buf;

    switch (client->packet.stat)
    {
        case MQTT_PK_BEGIN:
        {
            client->packet.header_len = MQTT_PACKET_HEADER_MIN_SIZE;
            client->packet.remain_len = 0;

            /* Read fix header portion */
            rc = MqttSocket_Read(client, rx_buf, client->packet.header_len,
                    timeout_ms);
            if (rc < 0) {
                return MqttPacket_HandleNetError(client, rc);
            }
            else if (rc != client->packet.header_len) {
                return MqttPacket_HandleNetError(client,
                         MQTT_TRACE_ERROR(MQTT_CODE_ERROR_NETWORK));
            }
        }
        FALL_THROUGH;

        case MQTT_PK_READ_HEAD:
        {
            int i;
            word32 remain_len_u32 = 0;
            client->packet.stat = MQTT_PK_READ_HEAD;

            for (i = (client->packet.header_len - MQTT_PACKET_HEADER_MIN_SIZE);
                 i < MQTT_PACKET_MAX_LEN_BYTES;
                 i++) {
                /* Check if another byte is needed */
                if ((header->len[i] & MQTT_PACKET_LEN_ENCODE_MASK) == 0) {
                    /* Variable byte length can be determined */
                    break;
                }

                /* [MQTT-1.5.5-1] A VBI is at most 4 bytes: if the last allowed
                 * byte still has the continuation bit set, reject without
                 * reading a spurious 5th byte from the socket. */
                if (i == MQTT_PACKET_MAX_LEN_BYTES - 1) {
                    return MqttPacket_HandleNetError(client,
                            MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA));
                }

                /* Read next byte and try decode again */
                if (client->packet.header_len >= rx_buf_len) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                }
                len = 1;
                rc = MqttSocket_Read(client, &rx_buf[client->packet.header_len],
                        len, timeout_ms);
                if (rc < 0) {
                    return MqttPacket_HandleNetError(client, rc);
                }
                else if (rc != len) {
                    return MqttPacket_HandleNetError(client,
                             MQTT_TRACE_ERROR(MQTT_CODE_ERROR_NETWORK));
                }
                client->packet.header_len += len;
            }

            /* No post-loop over-length check is needed: the in-loop guard above
             * (i == MQTT_PACKET_MAX_LEN_BYTES - 1) is the sole exit for a VBI
             * whose last allowed byte still sets the continuation bit, so i can
             * never reach MQTT_PACKET_MAX_LEN_BYTES at this point. */

            /* Try and decode remaining length. header->len starts after the
             * one type/flags byte, and the entry check guarantees rx_buf_len
             * covers a full fixed header, so the bound is rx_buf_len - 1 (as
             * in MqttDecode_FixedHeader). */
            rc = MqttDecode_Vbi(header->len,
                    &remain_len_u32, (word32)(rx_buf_len - 1));
            if (rc < 0) { /* Indicates error */
                return MqttPacket_HandleNetError(client, rc);
            }
            /* Indicates decode success and rc is len of header */
            else {
                if (remain_len_u32 > MQTT_PACKET_MAX_REMAIN_LEN) {
                    return MqttPacket_HandleNetError(client,
                        MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA));
                }
                client->packet.remain_len = (int)remain_len_u32;
                /* Add size of type and flags */
                rc += sizeof(header->type_flags);
                client->packet.header_len = rc;
            }
        }
        FALL_THROUGH;

        case MQTT_PK_READ:
        {
            /* read remainder of packet; use locals the socket read cannot
             * modify */
            remain_read = client->packet.remain_len;
            header_len = client->packet.header_len;
            client->packet.stat = MQTT_PK_READ;

            /* Make sure it does not overflow rx_buf */
            if (header_len < 0 || header_len > rx_buf_len) {
                return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            if (remain_read < 0) {
                return MqttPacket_HandleNetError(client,
                    MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA));
            }
            if (remain_read > rx_buf_len - header_len) {
                remain_read = rx_buf_len - header_len;
            }

            /* Read remaining */
            if (client->packet.remain_len > 0) {
                rc = MqttSocket_Read(client, &rx_buf[header_len],
                    remain_read, timeout_ms);
                if (rc == 0) {
                    /* A zero-byte read cannot resume the body, as while
                     * reading the header (MQTT 3.1.1 section 2.2.3). */
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_NETWORK);
                }
                if (rc <= 0) {
                    return MqttPacket_HandleNetError(client, rc);
                }
                /* Socket read must not return more than requested */
                if (rc > remain_read) {
                    return MqttPacket_HandleNetError(client,
                        MQTT_TRACE_ERROR(MQTT_CODE_ERROR_NETWORK));
                }
                remain_read = rc;
            }
            break;
        }
    } /* switch (client->packet.stat) */

    /* reset state */
    client->packet.stat = MQTT_PK_BEGIN;

    /* Return read length. Both terms are non-negative ints, so the unsigned
     * sum cannot wrap; the clamp is defensive. */
    read_len = (word32)header_len + (word32)remain_read;
    if (read_len > (word32)rx_buf_len) {
        read_len = (word32)rx_buf_len;
    }
    return (int)read_len;
}

#ifndef WOLFMQTT_NO_ERROR_STRINGS
const char* MqttPacket_TypeDesc(MqttPacketType packet_type)
{
    switch (packet_type) {
        case MQTT_PACKET_TYPE_CONNECT:
            return "Connect";
        case MQTT_PACKET_TYPE_CONNECT_ACK:
            return "Connect Ack";
        case MQTT_PACKET_TYPE_PUBLISH:
            return "Publish";
        case MQTT_PACKET_TYPE_PUBLISH_ACK:
            return "Publish Ack";
        case MQTT_PACKET_TYPE_PUBLISH_REC:
            return "Publish Received";
        case MQTT_PACKET_TYPE_PUBLISH_REL:
            return "Publish Release";
        case MQTT_PACKET_TYPE_PUBLISH_COMP:
            return "Publish Complete";
        case MQTT_PACKET_TYPE_SUBSCRIBE:
            return "Subscribe";
        case MQTT_PACKET_TYPE_SUBSCRIBE_ACK:
            return "Subscribe Ack";
        case MQTT_PACKET_TYPE_UNSUBSCRIBE:
            return "Unsubscribe";
        case MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK:
            return "Unsubscribe Ack";
        case MQTT_PACKET_TYPE_PING_REQ:
            return "Ping Req";
        case MQTT_PACKET_TYPE_PING_RESP:
            return "Ping Resp";
        case MQTT_PACKET_TYPE_DISCONNECT:
            return "Disconnect";
        case MQTT_PACKET_TYPE_AUTH:
            return "Auth";
        case MQTT_PACKET_TYPE_RESERVED:
            return "Reserved";
        case MQTT_PACKET_TYPE_ANY:
            return "Any";
        default:
            break;
    }
    return "Unknown";
}

#endif
