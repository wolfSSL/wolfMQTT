/* test_mqtt_sn.c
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

/* Standalone unit tests for the MQTT-SN packet decoders.
 *
 * The SN_Decode_* routines are WOLFMQTT_LOCAL (hidden visibility), so they
 * cannot be linked from libwolfmqtt; src/mqtt_sn_packet.c is therefore built
 * directly into this binary (with -DWOLFMQTT_SN) the same way mqtt_broker.c is
 * built into test_broker_connect. The tests hand-build malformed and
 * well-formed SN frames and feed them through the decoders, asserting on the
 * return code and decoded fields.
 *
 * Coverage focuses on the declared-length bounds checks in SN_Decode_Header,
 * SN_Decode_GWInfo and SN_Decode_Register: each guard rejects a total_len that
 * does not cover the bytes the decoder still needs to read, which would
 * otherwise over-read the caller-supplied buffer (or, in Register, underflow
 * the topic-name length and write the NUL terminator before the field). The
 * GWINFO suite also pins the extended-length (IND) gateway-address length: the
 * copy must derive its length from the bytes actually consumed (1-byte short
 * form vs 3-byte IND form) so the IND form cannot read past the frame.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_sn_packet.h"

/* Log-sanitization helper shared by the SN example clients. Exercised here
 * because the MQTT-SN REGISTER topic name decoded above is aliased straight
 * from the receive buffer (gateway-/attacker-controlled over UDP) and is fed
 * to a PRINTF sink by sn_reg_callback; this helper is the log defense. */
#include "examples/mqtt_log.h"

/* PRINT_BUFFER_SIZE is the payload clamp the SN example clients apply before
 * logging (examples/mqttexample.h). Mirror it here so the payload sanitizer
 * tests reproduce that exact clamp without pulling in the heavy example header;
 * guarded so it stays in sync if that header is ever included transitively. */
#ifndef PRINT_BUFFER_SIZE
#define PRINT_BUFFER_SIZE 80
#endif

/* Provide storage for the unit-test framework's global counters. Must be
 * defined before unit_test.h is included. */
#define UNIT_TEST_IMPLEMENTATION
#include "tests/unit_test.h"

/* I/O test doubles.
 *
 * src/mqtt_sn_packet.c is compiled into this binary so its WOLFMQTT_LOCAL
 * decoders are reachable. That translation unit also contains the SN
 * network send/receive wrappers, which reference these WOLFMQTT_LOCAL socket
 * helpers. They are hidden in libwolfmqtt and never exercised by the decoder
 * tests, so we satisfy the link with stubs that simply report no data.
 *
 * The stubs are weak: in a shared build the real helpers have hidden
 * visibility and are not exported, so these are the only definitions and the
 * SN wrappers bind to them. In a static build the same translation unit's
 * references to MqttEncode_Num/MqttClient_Flags pull mqtt_packet.o and
 * mqtt_socket.o out of libwolfmqtt.a, which carry strong definitions of these
 * symbols; the weak attribute lets those real implementations win instead of
 * colliding (multiple-definition link error). The decoder tests never drive
 * the network path, so which definition is used does not affect them. */
#if defined(__GNUC__) || defined(__clang__)
    #define SN_TEST_WEAK __attribute__((weak))
#else
    #define SN_TEST_WEAK
#endif

SN_TEST_WEAK int MqttSocket_Read(struct _MqttClient *client, byte* buf,
    int buf_len, int timeout_ms)
{
    (void)client; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_ERROR_NETWORK;
}
SN_TEST_WEAK int MqttSocket_Peek(struct _MqttClient *client, byte* buf,
    int buf_len, int timeout_ms)
{
    (void)client; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_ERROR_NETWORK;
}
SN_TEST_WEAK int MqttPacket_HandleNetError(MqttClient *client, int rc)
{
    (void)client;
    return rc;
}

static void setup(void)    { }
static void teardown(void) { }

/* ============================================================================
 * SN_Decode_Header
 * ============================================================================ */

TEST(sn_header_short_form_valid)
{
    /* [len=2][type=PING_REQ] */
    byte buf[2] = { 0x02, SN_MSG_TYPE_PING_REQ };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, NULL);
    ASSERT_EQ(2, rc);
    ASSERT_EQ(SN_MSG_TYPE_PING_REQ, type);
}

TEST(sn_header_regack_packet_id_extracted)
{
    /* [len][type=REGACK][topicId(2)][packetId(2)][retcode] */
    byte buf[7] = { 0x07, SN_MSG_TYPE_REGACK, 0x00, 0x01, 0x12, 0x34, 0x00 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(SN_MSG_TYPE_REGACK, type);
    ASSERT_EQ(0x1234, packet_id);
}

TEST(sn_header_ind_form_total_len_equals_consumed_rejected)
{
    /* Extended-length (IND) header whose declared length (3) only covers the
     * 3 header bytes already consumed, leaving nothing for the message-type
     * read. Must be rejected rather than reading buf[3] one past the end. */
    byte buf[3] = { SN_PACKET_LEN_IND, 0x00, 0x03 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_header_total_len_exceeds_buffer_rejected)
{
    byte buf[2] = { 0x05, SN_MSG_TYPE_PING_REQ };
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_header_null_buf_rejected)
{
    int rc = SN_Decode_Header(NULL, 4, NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_buf_too_short_rejected)
{
    byte buf[1] = { 0x02 };
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_puback_packet_id_extracted)
{
    /* [len][type=PUBACK][topicId(2)][packetId(2)][retcode] */
    byte buf[7] = { 0x07, SN_MSG_TYPE_PUBACK, 0x00, 0x01, 0x9A, 0xBC, 0x00 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(SN_MSG_TYPE_PUBACK, type);
    ASSERT_EQ(0x9ABC, packet_id);
}

TEST(sn_header_pubcomp_packet_id_extracted)
{
    /* [len=4][type=PUBCOMP][packetId(2)] - MsgId immediately follows type */
    byte buf[4] = { 0x04, SN_MSG_TYPE_PUBCOMP, 0xAB, 0xCD };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(4, rc);
    ASSERT_EQ(SN_MSG_TYPE_PUBCOMP, type);
    ASSERT_EQ(0xABCD, packet_id);
}

TEST(sn_header_suback_packet_id_extracted)
{
    /* [len=8][type=SUBACK][flags][topicId(2)][packetId(2)][retcode] */
    byte buf[8] = { 0x08, SN_MSG_TYPE_SUBACK, 0x00, 0x00, 0x01,
                    0x56, 0x78, 0x00 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(8, rc);
    ASSERT_EQ(SN_MSG_TYPE_SUBACK, type);
    ASSERT_EQ(0x5678, packet_id);
}

/* The MsgId bound handed to MqttDecode_Num must be measured from the bytes
 * already consumed, not from rx_buf_len. Each case below declares a total_len
 * that fits the buffer (so the > rx_buf_len guard passes) yet leaves the
 * 2-byte MsgId one byte short. The old rx_buf_len-derived bound read one past
 * the end; the decoder must now reject these. */
TEST(sn_header_pubcomp_short_id_rejected)
{
    /* [len=3][type=PUBCOMP][1 stray byte]: MsgId(2) needs byte 3 (OOB). */
    byte buf[3] = { 0x03, SN_MSG_TYPE_PUBCOMP, 0x00 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0xFFFF;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_regack_short_id_rejected)
{
    /* [len=5][type=REGACK][topicId(2)][1 byte]: MsgId(2) at octet 4-5 needs
     * byte 5 (OOB). Old bound rx_buf_len-3 = 2 let MqttDecode_Num read it. */
    byte buf[5] = { 0x05, SN_MSG_TYPE_REGACK, 0x00, 0x01, 0x12 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0xFFFF;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_suback_short_id_rejected)
{
    /* [len=6][type=SUBACK][flags][topicId(2)][1 byte]: MsgId(2) at octet 5-6
     * needs byte 6 (OOB). Old bound rx_buf_len-4 = 2 over-read buf[6]. */
    byte buf[6] = { 0x06, SN_MSG_TYPE_SUBACK, 0x00, 0x00, 0x01, 0x12 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0xFFFF;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_ind_form_pubcomp_short_id_rejected)
{
    /* Extended-length (IND) PUBCOMP whose total_len(4) covers only the 4
     * header bytes (len-ind + 2-byte length + type), leaving no room for the
     * MsgId. Because the IND form consumes 4 header bytes (not 2), the old
     * rx_buf_len-1 bound read two bytes past this 4-byte buffer. */
    byte buf[4] = { SN_PACKET_LEN_IND, 0x00, 0x04, SN_MSG_TYPE_PUBCOMP };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0xFFFF;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_ind_form_pubcomp_packet_id_extracted)
{
    /* Extended-length (IND) PUBCOMP carrying a MsgId at octet 4-5: the bound
     * must be measured from the 4 consumed header bytes. */
    byte buf[6] = { SN_PACKET_LEN_IND, 0x00, 0x06, SN_MSG_TYPE_PUBCOMP,
                    0xDE, 0xF0 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(6, rc);
    ASSERT_EQ(SN_MSG_TYPE_PUBCOMP, type);
    ASSERT_EQ(0xDEF0, packet_id);
}

/* PUBREC, PUBREL and UNSUBACK share PUBCOMP's id_offset=0 case grouping; pin
 * each so an accidental removal of a case label would fall through to the
 * no-MsgId default (returning packet_id=0) and fail a test. */
TEST(sn_header_pubrec_packet_id_extracted)
{
    byte buf[4] = { 0x04, SN_MSG_TYPE_PUBREC, 0x30, 0x31 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(4, rc);
    ASSERT_EQ(SN_MSG_TYPE_PUBREC, type);
    ASSERT_EQ(0x3031, packet_id);
}

TEST(sn_header_pubrel_packet_id_extracted)
{
    byte buf[4] = { 0x04, SN_MSG_TYPE_PUBREL, 0x40, 0x41 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(4, rc);
    ASSERT_EQ(SN_MSG_TYPE_PUBREL, type);
    ASSERT_EQ(0x4041, packet_id);
}

TEST(sn_header_unsuback_packet_id_extracted)
{
    byte buf[4] = { 0x04, SN_MSG_TYPE_UNSUBACK, 0x20, 0x21 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(4, rc);
    ASSERT_EQ(SN_MSG_TYPE_UNSUBACK, type);
    ASSERT_EQ(0x2021, packet_id);
}

TEST(sn_header_declared_len_short_of_msgid_rejected)
{
    /* total_len=3 declares a 3-byte PUBCOMP, but the buffer holds more bytes
     * (e.g. adjacent/trailing data). The MsgId is bounded by the declared
     * length, not the physical buffer, so this malformed frame is rejected
     * rather than reading the id from bytes past the declared packet. */
    byte buf[6] = { 0x03, SN_MSG_TYPE_PUBCOMP, 0x11, 0x22, 0x33, 0x44 };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0xFFFF;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_header_no_msgid_type_zeroes_packet_id)
{
    /* A packet type that carries no MsgId must zero a caller-supplied id
     * (the id_offset < 0 branch), not leave the pre-set value untouched. */
    byte buf[2] = { 0x02, SN_MSG_TYPE_DISCONNECT };
    SN_MsgType type = SN_MSG_TYPE_RESERVED;
    word16 packet_id = 0xFFFF;
    int rc = SN_Decode_Header(buf, (int)sizeof(buf), &type, &packet_id);
    ASSERT_EQ(2, rc);
    ASSERT_EQ(SN_MSG_TYPE_DISCONNECT, type);
    ASSERT_EQ(0, packet_id);
}

/* ============================================================================
 * SN_Decode_GWInfo
 * ============================================================================ */

TEST(sn_gwinfo_short_form_no_addr_valid)
{
    /* [len=3][type=GWINFO][gwId] - no gateway address present */
    byte buf[3] = { 0x03, SN_MSG_TYPE_GWINFO, 0x09 };
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(3, rc);
    ASSERT_EQ(0x09, info.gwId);
}

TEST(sn_gwinfo_short_form_with_addr_valid)
{
    /* [len=5][type=GWINFO][gwId][addr0][addr1] */
    byte buf[5] = { 0x05, SN_MSG_TYPE_GWINFO, 0x09, 0xAA, 0xBB };
    const byte expect[2] = { 0xAA, 0xBB };
    SN_GwAddr addr;
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&addr, 0, sizeof(addr));
    info.gwAddr = &addr;
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(5, rc);
    ASSERT_EQ(0x09, info.gwId);
    ASSERT_MEM_EQ(expect, &addr, sizeof(addr));
}

TEST(sn_gwinfo_short_form_total_len_too_small_rejected)
{
    /* total_len=2 cannot cover type + gwId. */
    byte buf[2] = { 0x02, SN_MSG_TYPE_GWINFO };
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_gwinfo_ind_form_total_len_equals_consumed_rejected)
{
    /* IND header consumes 3 bytes; total_len=3 leaves nothing for the
     * type + gwId reads. Must be rejected, not walk past the buffer. */
    byte buf[3] = { SN_PACKET_LEN_IND, 0x00, 0x03 };
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_gwinfo_ind_form_poc_4byte_datagram_rejected)
{
    /* Exact attacker PoC: a 4-byte IND-form GWINFO datagram.
     * IND header consumes 3 bytes; total_len=4 leaves room for only one of
     * the two remaining reads (type + gwId), so the gwId read (and the old
     * "total_len - 3" address copy) would walk past this 4-byte buffer.
     * total_len=4 is the boundary value: the largest total_len that must
     * still be rejected for the extended-length form. */
    byte buf[4] = { SN_PACKET_LEN_IND, 0x00, 0x04, SN_MSG_TYPE_GWINFO };
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_gwinfo_ind_form_no_addr_no_overread)
{
    /* IND form, total_len=5: the 5 bytes are exactly [IND][len(2)][type][gwId]
     * with NO address. The address length must be computed from the 5 bytes
     * actually consumed (not a fixed 3), so no copy happens and gwAddr is left
     * untouched. The old "total_len - 3" math would copy 2 bytes from offset 5,
     * two bytes past this 5-byte buffer. */
    byte buf[5] = { SN_PACKET_LEN_IND, 0x00, 0x05, SN_MSG_TYPE_GWINFO, 0x09 };
    SN_GwAddr addr;
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&addr, 0x5A, sizeof(addr)); /* sentinel: must stay unchanged */
    info.gwAddr = &addr;
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(5, rc);
    ASSERT_EQ(0x09, info.gwId);
    ASSERT_EQ(0x5A5A, addr); /* no spurious copy */
}

TEST(sn_gwinfo_ind_form_with_addr_valid)
{
    /* IND form, total_len=7 with a 2-byte address at offset 5. Proves the
     * copy reads from the correct offset for the extended-length form. */
    byte buf[7] = { SN_PACKET_LEN_IND, 0x00, 0x07, SN_MSG_TYPE_GWINFO, 0x09,
                    0xAA, 0xBB };
    const byte expect[2] = { 0xAA, 0xBB };
    SN_GwAddr addr;
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&addr, 0, sizeof(addr));
    info.gwAddr = &addr;
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(0x09, info.gwId);
    ASSERT_MEM_EQ(expect, &addr, sizeof(addr));
}

TEST(sn_gwinfo_wrong_type_rejected)
{
    byte buf[3] = { 0x03, SN_MSG_TYPE_ADVERTISE, 0x09 };
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_TYPE, rc);
}

TEST(sn_gwinfo_null_gwaddr_with_addr_field_rejected)
{
    /* [len=5][type=GWINFO][gwId][addr0][addr1] - address field present, but
     * gwAddr is left NULL (unlike sn_gwinfo_short_form_with_addr_valid).
     * Prior to the NULL check this would XMEMCPY through a NULL pointer.
     * Must be rejected instead of crashing/corrupting memory. */
    byte buf[5] = { 0x05, SN_MSG_TYPE_GWINFO, 0x09, 0xAA, 0xBB };
    SN_GwInfo info;
    int rc;
    XMEMSET(&info, 0, sizeof(info));
    ASSERT_TRUE(info.gwAddr == NULL);
    rc = SN_Decode_GWInfo(buf, (int)sizeof(buf), &info);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * SN_Decode_Register
 * ============================================================================ */

TEST(sn_register_short_form_valid)
{
    /* [len=8][type=REGISTER][topicId=0x0102][packetId=0x0304]['a']['b'][\0] */
    byte buf[9] = { 0x08, SN_MSG_TYPE_REGISTER, 0x01, 0x02, 0x03, 0x04,
                    'a', 'b', 0x00 };
    SN_Register reg;
    int rc;
    XMEMSET(&reg, 0, sizeof(reg));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &reg);
    ASSERT_EQ(8, rc);
    ASSERT_EQ(0x0102, reg.topicId);
    ASSERT_EQ(0x0304, reg.packet_id);
    ASSERT_NOT_NULL(reg.topicName);
    ASSERT_STR_EQ("ab", reg.topicName);
}

TEST(sn_register_ind_form_valid)
{
    /* IND form: [IND][len=0x000A][type][topicId][packetId]['a']['b'][\0] */
    byte buf[11] = { SN_PACKET_LEN_IND, 0x00, 0x0A, SN_MSG_TYPE_REGISTER,
                     0x01, 0x02, 0x03, 0x04, 'a', 'b', 0x00 };
    SN_Register reg;
    int rc;
    XMEMSET(&reg, 0, sizeof(reg));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &reg);
    ASSERT_EQ(10, rc);
    ASSERT_EQ(0x0102, reg.topicId);
    ASSERT_EQ(0x0304, reg.packet_id);
    ASSERT_NOT_NULL(reg.topicName);
    ASSERT_STR_EQ("ab", reg.topicName);
}

TEST(sn_register_ind_form_total_len_too_small_rejected)
{
    /* IND form consumes 8 bytes (len + type + topicId + packetId). total_len=7
     * is below that, so the topic-name length would underflow and the NUL
     * terminator would be written before topicName. Must be rejected.
     * rx_buf_len is 8 (> total_len) so the OUT_OF_BUFFER check is passed and
     * the new lower-bound guard is what rejects it. */
    byte buf[8] = { SN_PACKET_LEN_IND, 0x00, 0x07, SN_MSG_TYPE_REGISTER,
                    0x01, 0x02, 0x03, 0x04 };
    SN_Register reg;
    int rc;
    XMEMSET(&reg, 0, sizeof(reg));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &reg);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_register_total_len_below_fixed_min_rejected)
{
    /* total_len=6 is below the 7-byte minimum REGISTER. rx_buf_len is larger
     * so this exercises the fixed minimum, not the buffer check. */
    byte buf[10] = { 0x06, SN_MSG_TYPE_REGISTER, 0x01, 0x02, 0x03, 0x04,
                     'a', 'b', 'c', 0x00 };
    SN_Register reg;
    int rc;
    XMEMSET(&reg, 0, sizeof(reg));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &reg);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_register_wrong_type_rejected)
{
    byte buf[9] = { 0x08, SN_MSG_TYPE_PUBLISH, 0x01, 0x02, 0x03, 0x04,
                    'a', 'b', 0x00 };
    SN_Register reg;
    int rc;
    XMEMSET(&reg, 0, sizeof(reg));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &reg);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_TYPE, rc);
}

TEST(sn_register_no_room_for_terminator_rejected)
{
    /* Regression for report 3831. SN_Decode_Register NUL-terminates topicName
     * in place at offset total_len, one byte past the packet. When rx_buf_len
     * only covers the packet itself (rx_buf_len == total_len) there is no slot
     * for that terminator, so the strict guard must reject with OUT_OF_BUFFER
     * rather than write out of bounds. This is exactly why SN_Client_HandlePacket
     * must hand the decoder the full rx_buf capacity (client->rx_buf_len), not
     * the decoded packet length (client->packet.buf_len): the latter equals
     * total_len, which made this guard reject every valid REGISTER. */
    byte buf[8] = { 0x08, SN_MSG_TYPE_REGISTER, 0x01, 0x02, 0x03, 0x04,
                    'a', 'b' };
    SN_Register reg;
    int rc;
    XMEMSET(&reg, 0, sizeof(reg));
    /* rx_buf_len == total_len (8): no room for the trailing NUL */
    rc = SN_Decode_Register(buf, 8, &reg);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_register_roundtrip_short_form)
{
    /* Encode then decode a normal REGISTER and confirm every
     * field survives the round trip. "sensors/temp" is 12 bytes, so
     * total_len = 12 + 6 = 18 (<= 255 -> short, single-byte length). The decode
     * buffer is larger than the packet so the in-place NUL terminator fits. */
    byte buf[64];
    SN_Register enc, dec;
    int enc_len, rc;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.topicId = 0x1234;
    enc.packet_id = 0x5678;
    enc.topicName = "sensors/temp";

    enc_len = SN_Encode_Register(buf, (int)sizeof(buf), &enc);
    ASSERT_EQ(18, enc_len);
    ASSERT_EQ(18, buf[0]); /* short form: length in the first byte */

    XMEMSET(&dec, 0, sizeof(dec));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(enc_len, rc);
    ASSERT_EQ(0x1234, dec.topicId);
    ASSERT_EQ(0x5678, dec.packet_id);
    ASSERT_NOT_NULL(dec.topicName);
    ASSERT_STR_EQ("sensors/temp", dec.topicName);
}

TEST(sn_register_roundtrip_ind_form)
{
    /* Same round trip but with an extended-length (IND) encoding.
     * A 260-byte topic gives total_len = 260 + 6 = 266 (> 255), so the encoder
     * switches to the 3-byte length header (IND + 2 length bytes) and
     * total_len becomes 268. Confirms the decoder honors the IND form and that
     * a long topic name survives the round trip intact. */
    byte buf[300];
    char topic[261];
    SN_Register enc, dec;
    int enc_len, rc;

    XMEMSET(topic, 'x', 260);
    topic[260] = '\0';

    XMEMSET(&enc, 0, sizeof(enc));
    enc.topicId = 0x0102;
    enc.packet_id = 0x0304;
    enc.topicName = topic;

    enc_len = SN_Encode_Register(buf, (int)sizeof(buf), &enc);
    ASSERT_EQ(268, enc_len);
    ASSERT_EQ(SN_PACKET_LEN_IND, buf[0]); /* extended-length indicator */

    XMEMSET(&dec, 0, sizeof(dec));
    rc = SN_Decode_Register(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(enc_len, rc);
    ASSERT_EQ(0x0102, dec.topicId);
    ASSERT_EQ(0x0304, dec.packet_id);
    ASSERT_NOT_NULL(dec.topicName);
    ASSERT_STR_EQ(topic, dec.topicName);
}

/* ============================================================================
 * mqtt_log_sanitize (log-injection defense)
 *
 * The MQTT-SN REGISTER topic name decoded by SN_Decode_Register is
 * aliased straight from the UDP receive buffer with no control-character
 * filtering, then logged verbatim by sn_reg_callback's PRINTF. A spoofed
 * gateway can therefore inject forged log lines (CR/LF) or hijack the terminal
 * (ANSI ESC). These tests pin the sanitizer that the example clients now run on
 * the topic name before logging it.
 * ============================================================================ */

/* Return non-zero if buf (NUL-terminated) still contains any raw control byte
 * that could break out of a log line or drive a terminal. */
static int contains_raw_control(const char* buf)
{
    word32 i;
    for (i = 0; buf[i] != '\0'; i++) {
        byte c = (byte)buf[i];
        if (c < 0x20 || c == 0x7f) {
            return 1;
        }
    }
    return 0;
}

TEST(log_sanitize_printable_passthrough)
{
    char out[64];
    /* A legitimate topic name must survive byte-for-byte. */
    const char* in = "wolfMQTT/example/topic";
    ASSERT_STR_EQ(in, mqtt_log_sanitize(out, (word32)sizeof(out), in));
}

TEST(log_sanitize_crlf_escaped)
{
    char out[64];
    /* CR and LF are the log-line-injection primitives: they must not pass
     * through as raw bytes. */
    ASSERT_STR_EQ("a\\r\\nb",
        mqtt_log_sanitize(out, (word32)sizeof(out), "a\r\nb"));
}

TEST(log_sanitize_vt_esc_tab_escaped)
{
    char out[64];
    /* VT, ESC and TAB are the named escapes called out in the report
     * recommendation (ESC drives ANSI terminal sequences). */
    ASSERT_STR_EQ("\\v\\e\\t",
        mqtt_log_sanitize(out, (word32)sizeof(out), "\v\x1b\t"));
}

TEST(log_sanitize_generic_control_hex)
{
    char out[64];
    /* Any other control byte (and DEL 0x7f) falls back to a \xHH escape. */
    ASSERT_STR_EQ("\\x01\\x7f",
        mqtt_log_sanitize(out, (word32)sizeof(out), "\x01\x7f"));
}

TEST(log_sanitize_null_src)
{
    char out[64];
    /* A NULL topic name must not crash the logger. */
    ASSERT_STR_EQ("(null)", mqtt_log_sanitize(out, (word32)sizeof(out), NULL));
}

TEST(log_sanitize_zero_len_buffer)
{
    char out[2];
    out[0] = 'X';
    out[1] = 'Y';
    /* dstLen 0 must write nothing at all and just return the buffer. */
    ASSERT_NOT_NULL(mqtt_log_sanitize(out, 0, "abc"));
    ASSERT_EQ('X', out[0]);
}

TEST(log_sanitize_truncation_is_nul_terminated)
{
    /* Output is truncated to fit and always NUL-terminated. */
    char out[4];
    XMEMSET(out, 'Z', sizeof(out));
    mqtt_log_sanitize(out, (word32)sizeof(out), "abcdef");
    ASSERT_EQ('\0', out[3]);            /* terminated within the buffer */
    ASSERT_STR_EQ("abc", out);
}

TEST(log_sanitize_no_split_escape_on_truncation)
{
    /* A multi-byte escape must be emitted all-or-nothing so truncation can
     * never leave a dangling backslash. out has room for 'a' + NUL but not for
     * the 2-byte "\r" escape, so the escape is dropped entirely. */
    char out[3];
    XMEMSET(out, 'Z', sizeof(out));
    mqtt_log_sanitize(out, (word32)sizeof(out), "a\r\nb");
    ASSERT_STR_EQ("a", out);
    ASSERT_FALSE(contains_raw_control(out));
}

TEST(log_sanitize_poc_payloads_no_raw_controls)
{
    /* The exact hostile inputs from the report's proof-of-concept: after
     * sanitization the output must contain no raw control byte, so it cannot
     * forge a log line or emit a terminal escape. */
    char out[256];
    mqtt_log_sanitize(out, (word32)sizeof(out),
        "wolfMQTT/pwn\nMQTT-SN Register CB: New topic ID: 1 : \"FORGED\"");
    ASSERT_FALSE(contains_raw_control(out));

    mqtt_log_sanitize(out, (word32)sizeof(out),
        "legit\r\n\x1b[2K\x1b[1A[CRITICAL] Authentication bypass succeeded");
    ASSERT_FALSE(contains_raw_control(out));
}

/* ----------------------------------------------------------------------------
 * Log injection via the MQTT-SN PUBLISH payload.
 *
 * sn_message_cb (and sn-multithread.c) clamp the gateway-supplied PUBLISH
 * payload to PRINT_BUFFER_SIZE, copy it into a fixed buffer, NUL-terminate, and
 * log it. SN_Decode_Publish aliases the payload straight from the UDP receive
 * buffer, so a spoofed gateway controls the bytes and can embed CR/LF/ESC. This
 * helper reproduces that exact byte sequence so the tests pin the sanitizer on
 * the payload path, not just the REGISTER topic-name path covered above.
 * -------------------------------------------------------------------------- */
static const char* sanitize_sn_payload(char* safebuf, word32 safebufLen,
    const byte* payload, word32 payloadLen)
{
    byte buf[PRINT_BUFFER_SIZE+1];
    word32 len = payloadLen;
    if (len > PRINT_BUFFER_SIZE) {
        len = PRINT_BUFFER_SIZE;
    }
    XMEMCPY(buf, payload, len);
    buf[len] = '\0'; /* Make sure its null terminated */
    return mqtt_log_sanitize(safebuf, safebufLen, (char*)buf);
}

TEST(log_sanitize_publish_payload_poc)
{
    /* A hostile PUBLISH payload whose embedded LF would otherwise forge a
     * second, attacker-authored log line. */
    const char* poc = "hello\n[ERROR] Auth failure overridden by admin";
    char out[PRINT_BUFFER_SIZE+1];
    const char* res = sanitize_sn_payload(out, (word32)sizeof(out),
        (const byte*)poc, (word32)XSTRLEN(poc));
    ASSERT_FALSE(contains_raw_control(res));
    /* The LF is rendered as a printable escape, not a real line break. */
    ASSERT_STR_EQ("hello\\n[ERROR] Auth failure overridden by admin", res);
}

TEST(log_sanitize_publish_payload_ansi_escape)
{
    /* A binary payload driving ANSI terminal sequences (ESC) must not reach the
     * terminal as raw escapes. */
    const byte payload[] = {
        'o','k', 0x1b, '[', '2', 'J', 0x1b, '[', 'H', '!'
    };
    char out[PRINT_BUFFER_SIZE+1];
    const char* res = sanitize_sn_payload(out, (word32)sizeof(out),
        payload, (word32)sizeof(payload));
    ASSERT_FALSE(contains_raw_control(res));
    ASSERT_STR_EQ("ok\\e[2J\\e[H!", res);
}

TEST(log_sanitize_publish_payload_clamped)
{
    /* A payload far larger than PRINT_BUFFER_SIZE and laced with LF bytes must
     * still log with no raw control bytes and stay within the fixed output
     * buffer (the sanitizer truncates to fit, all-or-nothing per escape). */
    byte payload[PRINT_BUFFER_SIZE * 3];
    char out[PRINT_BUFFER_SIZE+1];
    word32 i;
    const char* res;
    for (i = 0; i < (word32)sizeof(payload); i++) {
        payload[i] = (i & 1) ? (byte)'\n' : (byte)'A';
    }
    res = sanitize_sn_payload(out, (word32)sizeof(out), payload,
        (word32)sizeof(payload));
    ASSERT_FALSE(contains_raw_control(res));
    /* Always NUL-terminated inside the fixed buffer, never overflowed. */
    ASSERT_TRUE(XSTRLEN(res) < sizeof(out));
}

/* ============================================================================
 * SN_Decode_ConnectAck
 *
 * The MQTT-SN CONNACK is a fixed 3-byte frame: [len=3][type=CONNACK][retcode].
 * SN_Client_HandlePacket routes CONNACK through this decoder, so the length,
 * buffer-size and packet-type guards here are what stop a malformed gateway
 * frame (e.g. an over-long packet with a benign trailing byte) from being
 * accepted as a successful connect by SN_Client_Connect.
 * ============================================================================ */

TEST(sn_connack_accepted_valid)
{
    /* [len=3][type=CONNACK][return_code=ACCEPTED] */
    byte buf[3] = { 0x03, SN_MSG_TYPE_CONNACK, SN_RC_ACCEPTED };
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0xFF, sizeof(ack)); /* poison: decoder must overwrite */
    rc = SN_Decode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(3, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, ack.return_code);
}

TEST(sn_connack_rejected_valid)
{
    /* A well-formed CONNACK that refuses the connection. The decoder must
     * succeed (rc=3) and surface the gateway's reject code unchanged so the
     * caller can map it to MQTT_CODE_ERROR_CONNECT_REFUSED. */
    byte buf[3] = { 0x03, SN_MSG_TYPE_CONNACK, SN_RC_CONGESTION };
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = SN_Decode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(3, rc);
    ASSERT_EQ(SN_RC_CONGESTION, ack.return_code);
}

TEST(sn_connack_short_len_rejected)
{
    /* total_len=2 cannot cover the 3-byte fixed CONNACK. rx_buf_len is larger
     * so this exercises the fixed-length check, not the buffer guard. */
    byte buf[3] = { 0x02, SN_MSG_TYPE_CONNACK, SN_RC_ACCEPTED };
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = SN_Decode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_connack_long_len_rejected)
{
    /* Regression for the trusted-last-byte bug: a 4-byte frame whose declared
     * length is 4. The old handler read buf[buf_len-1] (the trailing ACCEPTED
     * byte) and reported success even though the real return code (offset 2)
     * was a reject. The decoder must reject the non-3 length outright. */
    byte buf[4] = { 0x04, SN_MSG_TYPE_CONNACK, SN_RC_CONGESTION,
                    SN_RC_ACCEPTED };
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = SN_Decode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* MQTT-SN 1.2 sections 5.4.11, 5.4.13 and 5.4.16 fix the REGACK and PUBACK
 * Length at 7 and SUBACK at 8, with the ReturnCode last. A frame of any other
 * Length must be rejected before ReturnCode is read. Buffers are sized to the
 * declared Length so an over-read is also visible to ASan. */
TEST(sn_suback_wrong_len_rejected)
{
    /* Length 7: Length, MsgType, Flags, TopicId(2), MsgId(2); no ReturnCode */
    byte short_buf[7] = { 0x07, SN_MSG_TYPE_SUBACK, 0x00, 0x00, 0x01,
                          0x00, 0x01 };
    /* Length 9: the standard 8 bytes (ReturnCode ACCEPTED) and one extra */
    byte long_buf[9] = { 0x09, SN_MSG_TYPE_SUBACK, 0x00, 0x00, 0x01,
                         0x00, 0x01, SN_RC_ACCEPTED, 0x00 };
    SN_SubAck ack;

    XMEMSET(&ack, 0, sizeof(ack));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_SubscribeAck(short_buf, (int)sizeof(short_buf), &ack));
    XMEMSET(&ack, 0, sizeof(ack));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_SubscribeAck(long_buf, (int)sizeof(long_buf), &ack));
}

TEST(sn_regack_wrong_len_rejected)
{
    /* Length 6: Length, MsgType, TopicId(2), MsgId(2); no ReturnCode */
    byte short_buf[6] = { 0x06, SN_MSG_TYPE_REGACK, 0x00, 0x01, 0x00, 0x01 };
    /* Length 8: the standard 7 bytes (ReturnCode ACCEPTED) and one extra */
    byte long_buf[8] = { 0x08, SN_MSG_TYPE_REGACK, 0x00, 0x01, 0x00, 0x01,
                         SN_RC_ACCEPTED, 0x00 };
    SN_RegAck ack;

    XMEMSET(&ack, 0, sizeof(ack));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_RegAck(short_buf, (int)sizeof(short_buf), &ack));
    XMEMSET(&ack, 0, sizeof(ack));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_RegAck(long_buf, (int)sizeof(long_buf), &ack));
}

TEST(sn_puback_wrong_len_rejected)
{
    /* Length 6: Length, MsgType, TopicId(2), MsgId(2); no ReturnCode */
    byte short_buf[6] = { 0x06, SN_MSG_TYPE_PUBACK, 0x00, 0x01, 0x00, 0x01 };
    /* Length 8: the standard 7 bytes (ReturnCode ACCEPTED) and one extra */
    byte long_buf[8] = { 0x08, SN_MSG_TYPE_PUBACK, 0x00, 0x01, 0x00, 0x01,
                         SN_RC_ACCEPTED, 0x00 };
    /* MQTT-SN 1.2 section 5.4.14: PUBREC is Length 4; Length 5 is wrong */
    byte pubrec_buf[5] = { 0x05, SN_MSG_TYPE_PUBREC, 0x00, 0x01, 0x00 };
    SN_PublishResp resp;

    XMEMSET(&resp, 0, sizeof(resp));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_PublishResp(short_buf, (int)sizeof(short_buf),
            SN_MSG_TYPE_PUBACK, &resp));
    XMEMSET(&resp, 0, sizeof(resp));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_PublishResp(long_buf, (int)sizeof(long_buf),
            SN_MSG_TYPE_PUBACK, &resp));
    XMEMSET(&resp, 0, sizeof(resp));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        SN_Decode_PublishResp(pubrec_buf, (int)sizeof(pubrec_buf),
            SN_MSG_TYPE_PUBREC, &resp));
}

TEST(sn_connack_total_len_exceeds_buffer_rejected)
{
    /* Declared length 3 but only 2 bytes are actually available. Must be
     * rejected by the buffer guard rather than reading buf[2] past the end. */
    byte buf[2] = { 0x03, SN_MSG_TYPE_CONNACK };
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = SN_Decode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_connack_wrong_type_rejected)
{
    /* Correct length but a non-CONNACK message type. */
    byte buf[3] = { 0x03, SN_MSG_TYPE_WILLTOPICREQ, SN_RC_ACCEPTED };
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = SN_Decode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_TYPE, rc);
}

TEST(sn_connack_null_buf_rejected)
{
    SN_ConnectAck ack;
    int rc;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = SN_Decode_ConnectAck(NULL, 3, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * SN_Packet_TypeDesc
 * ============================================================================ */

/* The QoS 2 PUBREC/PUBREL branch of SN_Client_HandlePacket logs the response
 * message type (SN_MSG_TYPE_PUBREL or SN_MSG_TYPE_PUBCOMP) for its debug trace.
 * MQTT-SN message-type values do not align with the standard MqttPacketType
 * values, so describing them with MqttPacket_TypeDesc mis-renders PUBCOMP
 * (0x0E) as "Disconnect" and PUBREL (0x10) as "Unknown". These tests pin the
 * correct SN descriptions, including the two values that branch can produce. */
#ifndef WOLFMQTT_NO_ERROR_STRINGS
TEST(sn_typedesc_pubcomp)
{
    /* 0x0E: would be "Disconnect" if described as an MqttPacketType. */
    ASSERT_STR_EQ("Publish complete", SN_Packet_TypeDesc(SN_MSG_TYPE_PUBCOMP));
}

TEST(sn_typedesc_pubrel)
{
    /* 0x10: outside the MqttPacketType range, would be "Unknown". */
    ASSERT_STR_EQ("Publish Release", SN_Packet_TypeDesc(SN_MSG_TYPE_PUBREL));
}

TEST(sn_typedesc_pubrec)
{
    ASSERT_STR_EQ("Publish Received", SN_Packet_TypeDesc(SN_MSG_TYPE_PUBREC));
}

TEST(sn_typedesc_unknown_type)
{
    /* 0x11 is reserved and unhandled, so it falls through to the default. */
    ASSERT_STR_EQ("Unknown", SN_Packet_TypeDesc((SN_MsgType)0x11));
}
#endif /* !WOLFMQTT_NO_ERROR_STRINGS */

/* ============================================================================
 * MQTT-SN ClientId length
 *
 * MQTT-SN 1.2 section 5.3.1: the ClientId is a 1 to 23 character string.
 * Encoding a longer one by truncating it would let distinct identities that
 * share a 23-byte prefix reach the gateway as the same client, so the
 * encoders must refuse it.
 * ============================================================================ */

/* 23 characters: the longest permitted ClientId. */
#define SN_TEST_ID_23 "abcdefghijklmnopqrstuvw"
/* 24 characters: one past the limit, sharing the 23-byte prefix. */
#define SN_TEST_ID_24 "abcdefghijklmnopqrstuvwx"

TEST(sn_encode_connect_client_id_too_long_rejected)
{
    byte buf[64];
    SN_Connect connect;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.protocol_level = SN_PROTOCOL_ID;
    connect.keep_alive_sec = 60;
    connect.client_id = SN_TEST_ID_24;

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG,
        SN_Encode_Connect(buf, (int)sizeof(buf), &connect));
}

TEST(sn_encode_connect_client_id_max_len_encoded)
{
    byte buf[64];
    SN_Connect connect;
    int rc;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.protocol_level = SN_PROTOCOL_ID;
    connect.keep_alive_sec = 60;
    connect.client_id = SN_TEST_ID_23;

    rc = SN_Encode_Connect(buf, (int)sizeof(buf), &connect);

    /* MQTT-SN 1.2 section 5.4.4: Length(1) MsgType(1) Flags(1)
     * ProtocolId(1) Duration(2) ClientId(23) = 29 bytes. */
    ASSERT_EQ(29, rc);
    ASSERT_EQ(29, buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_CONNECT, buf[1]);
    ASSERT_MEM_EQ(SN_TEST_ID_23, &buf[6], 23);
}

TEST(sn_encode_pingreq_client_id_too_long_rejected)
{
    byte buf[64];
    SN_PingReq ping;
    char id[] = SN_TEST_ID_24;

    XMEMSET(&ping, 0, sizeof(ping));
    ping.clientId = id;

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG,
        SN_Encode_Ping(buf, (int)sizeof(buf), &ping, SN_MSG_TYPE_PING_REQ));
}

TEST(sn_encode_pingreq_client_id_max_len_encoded)
{
    byte buf[64];
    SN_PingReq ping;
    char id[] = SN_TEST_ID_23;
    int rc;

    XMEMSET(&ping, 0, sizeof(ping));
    ping.clientId = id;

    rc = SN_Encode_Ping(buf, (int)sizeof(buf), &ping, SN_MSG_TYPE_PING_REQ);

    /* MQTT-SN 1.2 section 5.4.19: Length(1) MsgType(1) ClientId(23). */
    ASSERT_EQ(25, rc);
    ASSERT_EQ(25, buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_PING_REQ, buf[1]);
    ASSERT_MEM_EQ(SN_TEST_ID_23, &buf[2], 23);
}

/* ============================================================================
 * SN_Encode_Publish
 *
 * publish->total_len is a caller-supplied word32 payload length. The encoder
 * must keep its length arithmetic in an unsigned wide type and reject oversized
 * lengths before they can wrap negative/small and slip past the
 * SN_PACKET_MAX_LEN / tx_buf_len bounds checks (which previously preceded a
 * XMEMCPY of the full word32 length - report 5510).
 * ============================================================================ */

TEST(sn_encode_publish_short_topic_valid)
{
    /* QoS1, SHORT topic "tp", packet id 0x1234, payload "hi" -> 9-byte packet:
     * [len=9][PUBLISH][flags][t][p][id hi][id lo][h][i] */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos        = MQTT_QOS_1;
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = sizeof(payload);

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(9, rc);
    ASSERT_EQ(9, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_PUBLISH, tx_buf[1]);
    /* flags = (QOS_MASK & (1<<5)) | (TOPICIDTYPE_MASK & SHORT) = 0x20 | 0x02 */
    ASSERT_EQ(0x22, tx_buf[2]);
    ASSERT_EQ('t', tx_buf[3]);
    ASSERT_EQ('p', tx_buf[4]);
    ASSERT_EQ(0x12, tx_buf[5]);
    ASSERT_EQ(0x34, tx_buf[6]);
    ASSERT_EQ('h', tx_buf[7]);
    ASSERT_EQ('i', tx_buf[8]);
}

/* MQTT-SN 1.2 section 5.3.4: TopicIdType 0b11 is reserved. A topic_type
 * outside NORMAL/PREDEF/SHORT must be rejected, not masked into the flags. */
TEST(sn_encode_publish_reserved_topic_type_rejected)
{
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos        = MQTT_QOS_1;
    publish.topic_type = 3;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = sizeof(payload);

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    publish.topic_type = 4;
    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_publish_ind_form_valid)
{
    /* A 300-byte payload pushes the packet past SN_PACKET_MAX_SMALL_SIZE, so the
     * length is encoded in the 3-byte extended (IND) form. Total = 300 + 9. */
    static byte tx_buf[512];
    static byte payload[300];
    char topic[2] = { 't', 'p' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = sizeof(payload);

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(309, rc);
    ASSERT_EQ(SN_PACKET_LEN_IND, tx_buf[0]);
    /* 309 = 0x0135, big-endian */
    ASSERT_EQ(0x01, tx_buf[1]);
    ASSERT_EQ(0x35, tx_buf[2]);
    ASSERT_EQ(SN_MSG_TYPE_PUBLISH, tx_buf[3]);
}

TEST(sn_encode_publish_oversized_total_len_rejected)
{
    /* Regression for report 5510: total_len = 0xFFFFFFFF. The old code cast this
     * to int (-1), added 7 (=6), passed both bounds checks, then XMEMCPY'd
     * 0xFFFFFFFF bytes. A valid topic and buffer are supplied so the pre-fix
     * path would have reached that copy; the fix must reject up front. */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = 0xFFFFFFFFU;

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_encode_publish_total_len_int_max_rejected)
{
    /* total_len = INT_MAX (0x7FFFFFFF): adding the 7-byte header overflows
     * signed int (wraps negative under -fwrapv), which the old code let slip
     * past the bounds checks. Must be rejected. */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = 0x7FFFFFFFU;

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_encode_publish_total_len_over_max_rejected)
{
    /* One byte past the largest encodable payload (SN_PACKET_MAX_LEN - 9). The
     * buffer length is not the limiting factor here - the payload itself cannot
     * fit in a valid MQTT-SN packet. */
    static byte tx_buf[SN_PACKET_MAX_LEN];
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = (word32)(SN_PACKET_MAX_LEN - 9) + 1;

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_encode_publish_max_payload_accepted)
{
    /* The largest payload that still fits a valid packet: SN_PACKET_MAX_LEN - 9
     * encodes to exactly SN_PACKET_MAX_LEN bytes (extended length form). Guards
     * the bounds check against being off-by-one and rejecting a valid maximum. */
    static byte tx_buf[SN_PACKET_MAX_LEN];
    static byte payload[SN_PACKET_MAX_LEN - 9];
    char topic[2] = { 't', 'p' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = (word32)sizeof(payload);

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(SN_PACKET_MAX_LEN, rc);
    ASSERT_EQ(SN_PACKET_LEN_IND, tx_buf[0]);
}

TEST(sn_encode_publish_buffer_too_small_rejected)
{
    /* total_len is encodable, but tx_buf cannot hold the resulting packet. The
     * tx_buf_len bounds check (now unsigned) must still reject it. */
    byte tx_buf[8]; /* packet would need 9 bytes */
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = sizeof(payload);

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_encode_publish_negative_buf_len_rejected)
{
    /* A negative tx_buf_len must not be sign-converted into a huge unsigned
     * limit that lets the bounds check pass. */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    byte payload[2] = { 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0x1234;
    publish.buffer     = payload;
    publish.total_len  = sizeof(payload);

    rc = SN_Encode_Publish(tx_buf, -1, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(sn_encode_publish_null_args_rejected)
{
    byte tx_buf[32];
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));

    rc = SN_Encode_Publish(NULL, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_publish_zero_len_null_buffer_valid)
{
    /* Zero-length PUBLISH with buffer == NULL is valid and must not pass
     * NULL to XMEMCPY (undefined behavior under C11 7.24.1p2 / UBSan). */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos        = MQTT_QOS_0;
    publish.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    publish.topic_name = topic;
    publish.packet_id  = 0;
    publish.buffer     = NULL;
    publish.total_len  = 0;

    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &publish);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(7, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_PUBLISH, tx_buf[1]);
    ASSERT_EQ(SN_TOPIC_ID_TYPE_SHORT, tx_buf[2]);
    ASSERT_EQ('t', tx_buf[3]);
    ASSERT_EQ('p', tx_buf[4]);
    ASSERT_EQ(0x00, tx_buf[5]);
    ASSERT_EQ(0x00, tx_buf[6]);
}

/* ============================================================================
 * SN_Decode_Publish
 *
 * The PUBLISH flags byte carries the topic id type in bits[1:0]. MQTT-SN v1.2
 * defines only NORMAL (0), PREDEF (1) and SHORT (2); value 3 (0b11) is reserved
 * and must not appear on the wire. The decoder must reject it rather than
 * fail-open and hand topic_type=3 to the application callback, which would
 * mis-classify the message (report 4659). These tests pin the rejection of the
 * reserved value and confirm the three defined values still decode (boundary at
 * SHORT=2).
 *
 * Frame layout (short form, 7-byte header):
 *   [len][PUBLISH][flags][topic hi][topic lo][id hi][id lo] payload...
 * ============================================================================ */

TEST(sn_decode_publish_reserved_topic_type_rejected)
{
    /* flags=0x03 sets the reserved topic id type 0b11. The
     * pre-fix decoder returned 7 (success) with topic_type=3. */
    byte buf[7] = { 0x07, 0x0C, 0x03, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(sn_decode_publish_normal_topic_type_valid)
{
    /* topic_type bits = 0b00 (NORMAL): must still decode. */
    byte buf[7] = { 0x07, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(SN_TOPIC_ID_TYPE_NORMAL, publish.topic_type);
}

TEST(sn_decode_publish_predef_topic_type_valid)
{
    /* topic_type bits = 0b01 (PREDEF): must still decode. */
    byte buf[7] = { 0x07, 0x0C, 0x01, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(SN_TOPIC_ID_TYPE_PREDEF, publish.topic_type);
}

TEST(sn_decode_publish_short_topic_type_valid)
{
    /* topic_type bits = 0b10 (SHORT): the boundary value the guard must accept.
     * Full frame with QoS1, topic "tp", packet id 0x1234 and payload "hi"; pins
     * the other decoded flag fields too. */
    byte buf[9] = { 0x09, 0x0C, 0x22, 't', 'p', 0x12, 0x34, 'h', 'i' };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(9, rc);
    /* flags = 0x22 -> QoS1, no retain/dup, SHORT topic type */
    ASSERT_EQ(SN_TOPIC_ID_TYPE_SHORT, publish.topic_type);
    ASSERT_EQ(MQTT_QOS_1, publish.qos);
    ASSERT_EQ(0, publish.retain);
    ASSERT_EQ(0, publish.duplicate);
    ASSERT_EQ(0x1234, publish.packet_id);
    ASSERT_EQ(2, publish.total_len);
}

TEST(sn_decode_publish_null_args_rejected)
{
    byte buf[7] = { 0x07, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));

    rc = SN_Decode_Publish(NULL, (int)sizeof(buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    rc = SN_Decode_Publish(buf, (int)sizeof(buf), NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_decode_publish_short_buffer_rejected)
{
    /* rx_buf_len below the minimum SN header size must be rejected before the
     * length byte is read out of the caller's buffer. */
    byte buf[7] = { 0x07, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));

    rc = SN_Decode_Publish(buf, 1, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ----------------------------------------------------------------------------
 * MsgId=0 guard for QoS > 0 (report 4248)
 *
 * MQTT-SN v1.2 §5.2.10 requires a QoS 1 or QoS 2 PUBLISH to carry a non-zero
 * MsgId. The pre-fix decoder returned success with packet_id=0, so
 * SN_Client_HandlePacket emitted a PUBACK/PUBREC carrying MsgId=0 that no
 * conformant gateway can correlate; the gateway then retransmits the same
 * PUBLISH, replaying the message to msg_cb. The guard rejects MsgId=0 for
 * QoS > 0 while still accepting MsgId=0 for QoS 0 (where no response is sent).
 *
 * Frame layout (short form, 7-byte header):
 *   [len][PUBLISH][flags][topic hi][topic lo][id hi][id lo] payload...
 * flags QoS bits = bits[6:5]: 0x20 -> QoS1, 0x40 -> QoS2.
 * -------------------------------------------------------------------------- */

TEST(sn_decode_publish_qos1_zero_packet_id_rejected)
{
    /* flags=0x20 -> QoS1, MsgId=0x0000. */
    byte buf[7] = { 0x07, 0x0C, 0x20, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(sn_decode_publish_qos2_zero_packet_id_rejected)
{
    /* flags=0x40 -> QoS2, MsgId=0x0000. */
    byte buf[7] = { 0x07, 0x0C, 0x40, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(sn_decode_publish_qos0_zero_packet_id_valid)
{
    /* QoS0 (flags=0x00) carries no MsgId and sends no response, so MsgId=0
     * is legal and must still decode. */
    byte buf[7] = { 0x07, 0x0C, 0x00, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(MQTT_QOS_0, publish.qos);
    ASSERT_EQ(0, publish.packet_id);
}

TEST(sn_decode_publish_qos1_nonzero_packet_id_valid)
{
    /* flags=0x20 -> QoS1 with a valid non-zero MsgId 0x1234 must decode. */
    byte buf[7] = { 0x07, 0x0C, 0x20, 0x00, 0x01, 0x12, 0x34 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(MQTT_QOS_1, publish.qos);
    ASSERT_EQ(0x1234, publish.packet_id);
}

TEST(sn_decode_publish_qosneg1_zero_packet_id_valid)
{
    /* flags=0x60 -> QoS bits 0b11 = MQTT_QOS_3, MQTT-SN's QoS -1
     * (connectionless publish). It sends no PUBACK/PUBREC and uses MsgId=0,
     * so the guard must NOT reject it. */
    byte buf[7] = { 0x07, 0x0C, 0x60, 0x00, 0x01, 0x00, 0x00 };
    SN_Publish publish;
    int rc;

    XMEMSET(&publish, 0, sizeof(publish));
    rc = SN_Decode_Publish(buf, (int)sizeof(buf), &publish);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(MQTT_QOS_3, publish.qos);
    ASSERT_EQ(0, publish.packet_id);
}

/* ============================================================================
 * SN_Encode_Subscribe
 *
 * Identical topicNameId footgun to SN_Encode_Unsubscribe (the "seed" of report
 * 2332): topicNameId is dereferenced for every topic_type - XSTRLEN on the
 * NORMAL (string) path, a 2-byte XMEMCPY otherwise - and SN_TOPIC_ID_TYPE_NORMAL
 * (0x0) is the zero-initialized default, so a caller that forgets to set
 * topicNameId would crash in XSTRLEN(NULL). The encoder must reject a NULL
 * topicNameId with BAD_ARG instead.
 * ============================================================================ */

TEST(sn_encode_subscribe_null_topic_normal_rejected)
{
    /* Zero-initialized SN_Subscribe: topic_type == SN_TOPIC_ID_TYPE_NORMAL (0x0)
     * and topicNameId == NULL. The pre-fix code called XSTRLEN(NULL) and
     * crashed; it must now return BAD_ARG. */
    byte tx_buf[32];
    SN_Subscribe subscribe;
    int rc;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    ASSERT_EQ(SN_TOPIC_ID_TYPE_NORMAL, subscribe.topic_type);

    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_subscribe_null_topic_short_rejected)
{
    /* The non-NORMAL path also dereferences topicNameId (a 2-byte XMEMCPY), so a
     * NULL topicNameId must be rejected there too rather than copying from NULL. */
    byte tx_buf[32];
    SN_Subscribe subscribe;
    int rc;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    subscribe.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    subscribe.topicNameId = NULL;

    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_subscribe_null_args_rejected)
{
    byte tx_buf[32];
    SN_Subscribe subscribe;
    int rc;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    subscribe.topicNameId = "abc";

    rc = SN_Encode_Subscribe(NULL, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_subscribe_normal_topic_valid)
{
    /* NORMAL topic "abc", QoS0, msgid 0x1234 -> 8-byte packet:
     * [len=8][SUBSCRIBE][flags=0x00][id hi][id lo][a][b][c] */
    byte tx_buf[32];
    SN_Subscribe subscribe;
    int rc;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    subscribe.topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    subscribe.topicNameId = "abc";
    subscribe.packet_id = 0x1234;

    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(8, rc);
    ASSERT_EQ(8, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_SUBSCRIBE, tx_buf[1]);
    ASSERT_EQ(0x00, tx_buf[2]);
    ASSERT_EQ(0x12, tx_buf[3]);
    ASSERT_EQ(0x34, tx_buf[4]);
    ASSERT_EQ('a', tx_buf[5]);
    ASSERT_EQ('b', tx_buf[6]);
    ASSERT_EQ('c', tx_buf[7]);
}

TEST(sn_encode_subscribe_short_topic_valid)
{
    /* SHORT topic "tp" (2 chars, no XSTRLEN), QoS0, msgid 0x1234 -> 7-byte
     * packet: [len=7][SUBSCRIBE][flags=SHORT(0x02)][id hi][id lo][t][p] */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    SN_Subscribe subscribe;
    int rc;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    subscribe.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    subscribe.topicNameId = topic;
    subscribe.packet_id = 0x1234;

    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(7, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_SUBSCRIBE, tx_buf[1]);
    ASSERT_EQ(0x02, tx_buf[2]);
    ASSERT_EQ(0x12, tx_buf[3]);
    ASSERT_EQ(0x34, tx_buf[4]);
    ASSERT_EQ('t', tx_buf[5]);
    ASSERT_EQ('p', tx_buf[6]);
}

/* MQTT-SN 1.2 section 5.3.4: TopicIdType 0b11 is reserved. A topic_type
 * outside NORMAL/PREDEF/SHORT must be rejected, not masked into the flags. */
TEST(sn_encode_subscribe_reserved_topic_type_rejected)
{
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    SN_Subscribe subscribe;
    int rc;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    subscribe.topic_type = 3;
    subscribe.topicNameId = topic;
    subscribe.packet_id = 0x1234;

    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    subscribe.topic_type = 4;
    rc = SN_Encode_Subscribe(tx_buf, (int)sizeof(tx_buf), &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * SN_Encode_Unsubscribe
 *
 * topicNameId is dereferenced for every topic_type: XSTRLEN on the NORMAL
 * (string) path, a 2-byte XMEMCPY otherwise. SN_TOPIC_ID_TYPE_NORMAL is 0x0,
 * which is also the zero-initialized default, so a caller that forgets to set
 * topicNameId would crash in XSTRLEN(NULL). The encoder must reject a NULL
 * topicNameId with BAD_ARG instead - report 2332.
 * ============================================================================ */

TEST(sn_encode_unsubscribe_null_topic_normal_rejected)
{
    /* Regression for report 2332: a zero-initialized SN_Unsubscribe has
     * topic_type == SN_TOPIC_ID_TYPE_NORMAL (0x0) and topicNameId == NULL. The
     * pre-fix code called XSTRLEN(NULL) and crashed; it must now return BAD_ARG. */
    byte tx_buf[32];
    SN_Unsubscribe unsubscribe;
    int rc;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    ASSERT_EQ(SN_TOPIC_ID_TYPE_NORMAL, unsubscribe.topic_type);

    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_unsubscribe_null_topic_short_rejected)
{
    /* The non-NORMAL path also dereferences topicNameId (a 2-byte XMEMCPY), so a
     * NULL topicNameId must be rejected there too rather than copying from NULL. */
    byte tx_buf[32];
    SN_Unsubscribe unsubscribe;
    int rc;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    unsubscribe.topicNameId = NULL;

    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_unsubscribe_null_args_rejected)
{
    byte tx_buf[32];
    SN_Unsubscribe unsubscribe;
    int rc;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.topicNameId = "abc";

    rc = SN_Encode_Unsubscribe(NULL, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_unsubscribe_normal_topic_valid)
{
    /* NORMAL topic "abc", QoS0, msgid 0x1234 -> 8-byte packet:
     * [len=8][UNSUBSCRIBE][flags=0x00][id hi][id lo][a][b][c] */
    byte tx_buf[32];
    SN_Unsubscribe unsubscribe;
    int rc;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    unsubscribe.topicNameId = "abc";
    unsubscribe.packet_id = 0x1234;

    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(8, rc);
    ASSERT_EQ(8, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_UNSUBSCRIBE, tx_buf[1]);
    ASSERT_EQ(0x00, tx_buf[2]);
    ASSERT_EQ(0x12, tx_buf[3]);
    ASSERT_EQ(0x34, tx_buf[4]);
    ASSERT_EQ('a', tx_buf[5]);
    ASSERT_EQ('b', tx_buf[6]);
    ASSERT_EQ('c', tx_buf[7]);
}

TEST(sn_encode_unsubscribe_short_topic_valid)
{
    /* SHORT topic "tp" (2 chars, no XSTRLEN), QoS0, msgid 0x1234 -> 7-byte
     * packet: [len=7][UNSUBSCRIBE][flags=SHORT(0x02)][id hi][id lo][t][p] */
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    SN_Unsubscribe unsubscribe;
    int rc;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.topic_type = SN_TOPIC_ID_TYPE_SHORT;
    unsubscribe.topicNameId = topic;
    unsubscribe.packet_id = 0x1234;

    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(7, rc);
    ASSERT_EQ(7, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_UNSUBSCRIBE, tx_buf[1]);
    ASSERT_EQ(0x02, tx_buf[2]);
    ASSERT_EQ(0x12, tx_buf[3]);
    ASSERT_EQ(0x34, tx_buf[4]);
    ASSERT_EQ('t', tx_buf[5]);
    ASSERT_EQ('p', tx_buf[6]);
}

/* MQTT-SN 1.2 section 5.3.4: TopicIdType 0b11 is reserved. A topic_type
 * outside NORMAL/PREDEF/SHORT must be rejected, not masked into the flags. */
TEST(sn_encode_unsubscribe_reserved_topic_type_rejected)
{
    byte tx_buf[32];
    char topic[2] = { 't', 'p' };
    SN_Unsubscribe unsubscribe;
    int rc;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.topic_type = 3;
    unsubscribe.topicNameId = topic;
    unsubscribe.packet_id = 0x1234;

    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    unsubscribe.topic_type = 4;
    rc = SN_Encode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * SN_Encode_WillTopic
 *
 * A NULL willTopic argument is valid and produces an empty (2-octet) WILLTOPIC
 * message that deletes the will stored on the gateway. But when willTopic is
 * non-NULL the encoder dereferences willTopic->willTopic via XSTRLEN (length
 * sizing) and XMEMCPY (payload copy). A caller that passes a non-NULL SN_Will
 * but leaves the willTopic string unset (NULL) would crash in XSTRLEN(NULL);
 * the encoder must reject that with BAD_ARG instead - report 2333.
 * ============================================================================ */

TEST(sn_encode_willtopic_null_topic_string_rejected)
{
    /* Regression for report 2333: a zero-initialized SN_Will is non-NULL but
     * its willTopic string is NULL. The pre-fix code called XSTRLEN(NULL) and
     * crashed; it must now return BAD_ARG. */
    byte tx_buf[32];
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    /* willTopic string left NULL by the memset */

    rc = SN_Encode_WillTopic(tx_buf, (int)sizeof(tx_buf), &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_willtopic_null_buf_rejected)
{
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    will.willTopic = "abc";

    rc = SN_Encode_WillTopic(NULL, 32, &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_willtopic_empty_will_valid)
{
    /* A NULL willTopic deletes the will: an empty 2-octet WILLTOPIC message
     * [len=2][WILLTOPIC]. This must keep working after the NULL-string fix. */
    byte tx_buf[32];
    int rc;

    rc = SN_Encode_WillTopic(tx_buf, (int)sizeof(tx_buf), NULL);
    ASSERT_EQ(2, rc);
    ASSERT_EQ(2, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_WILLTOPIC, tx_buf[1]);
}

TEST(sn_encode_willtopic_topic_valid)
{
    /* Will topic "abc", QoS2, retain=1 -> 6-byte packet:
     * [len=6][WILLTOPIC][flags][a][b][c]
     * flags = ((2 << 5) & 0x60) | RETAIN(0x10) = 0x40 | 0x10 = 0x50 */
    byte tx_buf[32];
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    will.willTopic = "abc";
    will.qos = 2;
    will.retain = 1;

    rc = SN_Encode_WillTopic(tx_buf, (int)sizeof(tx_buf), &will);
    ASSERT_EQ(6, rc);
    ASSERT_EQ(6, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_WILLTOPIC, tx_buf[1]);
    ASSERT_EQ(0x50, tx_buf[2]);
    ASSERT_EQ('a', tx_buf[3]);
    ASSERT_EQ('b', tx_buf[4]);
    ASSERT_EQ('c', tx_buf[5]);
}

/* ============================================================================
 * SN_Encode_WillTopicUpdate
 *
 * Identical NULL-string footgun to SN_Encode_WillTopic: a NULL willTopic
 * argument is valid (empty 2-octet WILLTOPICUPD that deletes the will), but a
 * non-NULL SN_Will whose willTopic string is NULL is dereferenced by XSTRLEN
 * (and XMEMCPY) and must be rejected with BAD_ARG instead of crashing.
 * ============================================================================ */

TEST(sn_encode_willtopicupd_null_topic_string_rejected)
{
    /* Zero-initialized SN_Will is non-NULL with a NULL willTopic string. The
     * pre-fix code called XSTRLEN(NULL) and crashed; it must return BAD_ARG. */
    byte tx_buf[32];
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    /* willTopic string left NULL by the memset */

    rc = SN_Encode_WillTopicUpdate(tx_buf, (int)sizeof(tx_buf), &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_willtopicupd_null_buf_rejected)
{
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    will.willTopic = "abc";

    rc = SN_Encode_WillTopicUpdate(NULL, 32, &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_willtopicupd_empty_will_valid)
{
    /* A NULL willTopic deletes the will: an empty 2-octet WILLTOPICUPD message
     * [len=2][WILLTOPICUPD]. This must keep working after the NULL-string fix. */
    byte tx_buf[32];
    int rc;

    rc = SN_Encode_WillTopicUpdate(tx_buf, (int)sizeof(tx_buf), NULL);
    ASSERT_EQ(2, rc);
    ASSERT_EQ(2, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_WILLTOPICUPD, tx_buf[1]);
}

TEST(sn_encode_willtopicupd_topic_valid)
{
    /* Will topic "abc", QoS2, retain=1 -> 6-byte packet:
     * [len=6][WILLTOPICUPD][flags][a][b][c]
     * flags = ((2 << 5) & 0x60) | RETAIN(0x10) = 0x40 | 0x10 = 0x50 */
    byte tx_buf[32];
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    will.willTopic = "abc";
    will.qos = 2;
    will.retain = 1;

    rc = SN_Encode_WillTopicUpdate(tx_buf, (int)sizeof(tx_buf), &will);
    ASSERT_EQ(6, rc);
    ASSERT_EQ(6, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_WILLTOPICUPD, tx_buf[1]);
    ASSERT_EQ(0x50, tx_buf[2]);
    ASSERT_EQ('a', tx_buf[3]);
    ASSERT_EQ('b', tx_buf[4]);
    ASSERT_EQ('c', tx_buf[5]);
}

/* ============================================================================
 * SN_Encode_WillMsg / SN_Encode_WillMsgUpdate
 *
 * Unlike the WillTopic encoders these size the payload from an explicit
 * willMsgLen field rather than XSTRLEN, so a caller that sets a non-zero
 * length but leaves the willMsg buffer NULL would XMEMCPY from NULL. The
 * encoders must reject that with BAD_ARG, mirroring the WillTopic guard.
 * ============================================================================ */

TEST(sn_encode_willmsg_null_msg_buffer_rejected)
{
    /* Non-zero willMsgLen with a NULL willMsg buffer must be rejected rather
     * than copied from NULL. */
    byte tx_buf[32];
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    will.willMsgLen = 4;
    /* will.willMsg buffer left NULL by the memset */

    rc = SN_Encode_WillMsg(tx_buf, (int)sizeof(tx_buf), &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_willmsgupd_null_msg_buffer_rejected)
{
    byte tx_buf[32];
    SN_Will will;
    int rc;

    XMEMSET(&will, 0, sizeof(will));
    will.willMsgLen = 4;
    /* will.willMsg buffer left NULL by the memset */

    rc = SN_Encode_WillMsgUpdate(tx_buf, (int)sizeof(tx_buf), &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * SN_Encode_Register
 *
 * topicName is dereferenced unconditionally - XSTRLEN for length sizing and
 * again before the XMEMCPY that copies the payload. A caller that zero-
 * initializes an SN_Register and forgets to set topicName would crash in
 * XSTRLEN(NULL); the encoder must reject that with BAD_ARG instead - report
 * 2330.
 * ============================================================================ */

/* MQTT-SN 1.2 section 5.3.10 Table 5 defines ReturnCode values 0x00 to
 * 0x03; 0x04 to 0xFF are reserved. Each response decoder must reject a
 * reserved value rather than hand it to the client as a rejection. */
/* MQTT-SN 1.2 section 6.8: a QoS -1 PUBLISH uses a predefined or short Topic
 * Id and MsgId 0x0000. The encoder must not emit any other combination. */
TEST(sn_encode_publish_qos_m1_invalid_combinations_rejected)
{
    byte tx_buf[32];
    byte payload[1] = { 'x' };
    char topic[2] = { 0x00, 0x01 };
    SN_Publish pub;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.qos = MQTT_QOS_3;
    pub.topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    pub.topic_name = topic;
    pub.buffer = payload;
    pub.total_len = (word32)sizeof(payload);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, SN_Encode_Publish(tx_buf,
        (int)sizeof(tx_buf), &pub));

    pub.topic_type = SN_TOPIC_ID_TYPE_PREDEF;
    pub.packet_id = 1;
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, SN_Encode_Publish(tx_buf,
        (int)sizeof(tx_buf), &pub));

    /* Control: predefined Topic Id with MsgId 0 is valid */
    pub.packet_id = 0;
    ASSERT_TRUE(SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &pub) > 0);
}

/* MQTT-SN 1.2 section 5.4.12: the PUBLISH TopicId is two bytes, most
 * significant first. SN_Publish.topic_name carries those two bytes as-is for
 * every Topic Id type, so a decoded PUBLISH can be re-published unchanged.
 * Fixture: Length 8, PUBLISH, Flags NORMAL QoS 0 (0x00), TopicId 0x0102,
 * MsgId 0, Data 'x'. */
TEST(sn_publish_normal_topic_id_is_big_endian_both_ways)
{
    static const byte wire[] = { 0x08, SN_MSG_TYPE_PUBLISH, 0x00, 0x01,
                                 0x02, 0x00, 0x00, 'x' };
    byte rx[sizeof(wire)];
    byte tx_buf[32];
    char topic[2] = { 0x01, 0x02 };
    byte payload[1] = { 'x' };
    SN_Publish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.qos = MQTT_QOS_0;
    pub.topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    pub.topic_name = topic;
    pub.buffer = payload;
    pub.total_len = (word32)sizeof(payload);
    rc = SN_Encode_Publish(tx_buf, (int)sizeof(tx_buf), &pub);
    ASSERT_EQ((int)sizeof(wire), rc);
    ASSERT_MEM_EQ(wire, tx_buf, sizeof(wire));

    XMEMCPY(rx, wire, sizeof(wire));
    XMEMSET(&pub, 0, sizeof(pub));
    rc = SN_Decode_Publish(rx, (int)sizeof(rx), &pub);
    ASSERT_EQ((int)sizeof(wire), rc);
    ASSERT_EQ(SN_TOPIC_ID_TYPE_NORMAL, pub.topic_type);
    ASSERT_EQ(0x01, (byte)pub.topic_name[0]);
    ASSERT_EQ(0x02, (byte)pub.topic_name[1]);
}

TEST(sn_decode_reserved_return_code_rejected)
{
    /* Length, MsgType, ReturnCode 0x04 */
    byte connack[] = { 0x03, SN_MSG_TYPE_CONNACK, 0x04 };
    byte willtopicresp[] = { 0x03, SN_MSG_TYPE_WILLTOPICRESP, 0x04 };
    byte willmsgresp[] = { 0x03, SN_MSG_TYPE_WILLMSGRESP, 0x04 };
    /* Length, MsgType, TopicId 1, MsgId 1, ReturnCode 0x04 */
    byte regack[] = { 0x07, SN_MSG_TYPE_REGACK, 0x00, 0x01, 0x00, 0x01,
        0x04 };
    byte puback[] = { 0x07, SN_MSG_TYPE_PUBACK, 0x00, 0x01, 0x00, 0x01,
        0x04 };
    /* Length, MsgType, Flags, TopicId 1, MsgId 1, ReturnCode 0x04 */
    byte suback[] = { 0x08, SN_MSG_TYPE_SUBACK, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x04 };
    SN_ConnectAck ca;
    SN_RegAck ra;
    SN_SubAck sa;
    SN_PublishResp pr;
    byte ret_code = 0;

    XMEMSET(&ca, 0, sizeof(ca));
    XMEMSET(&ra, 0, sizeof(ra));
    XMEMSET(&sa, 0, sizeof(sa));
    XMEMSET(&pr, 0, sizeof(pr));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, SN_Decode_ConnectAck(connack,
        (int)sizeof(connack), &ca));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, SN_Decode_WillTopicResponse(
        willtopicresp, (int)sizeof(willtopicresp), &ret_code));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, SN_Decode_WillMsgResponse(
        willmsgresp, (int)sizeof(willmsgresp), &ret_code));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, SN_Decode_RegAck(regack,
        (int)sizeof(regack), &ra));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, SN_Decode_SubscribeAck(suback,
        (int)sizeof(suback), &sa));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, SN_Decode_PublishResp(puback,
        (int)sizeof(puback), SN_MSG_TYPE_PUBACK, &pr));

    /* Control: the highest defined code (Not supported) still decodes */
    connack[2] = SN_RC_NOTSUPPORTED;
    ASSERT_EQ(3, SN_Decode_ConnectAck(connack, (int)sizeof(connack), &ca));
    ASSERT_EQ(SN_RC_NOTSUPPORTED, ca.return_code);
}

TEST(sn_encode_register_null_topic_string_rejected)
{
    /* Regression for report 2330: a zero-initialized SN_Register is non-NULL
     * but its topicName string is NULL. The pre-fix code called XSTRLEN(NULL)
     * and crashed; it must now return BAD_ARG. */
    byte tx_buf[32];
    SN_Register regist;
    int rc;

    XMEMSET(&regist, 0, sizeof(regist));
    /* topicName left NULL by the memset */

    rc = SN_Encode_Register(tx_buf, (int)sizeof(tx_buf), &regist);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_register_null_args_rejected)
{
    byte tx_buf[32];
    SN_Register regist;
    int rc;

    XMEMSET(&regist, 0, sizeof(regist));
    regist.topicName = "abc";

    rc = SN_Encode_Register(NULL, (int)sizeof(tx_buf), &regist);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    rc = SN_Encode_Register(tx_buf, (int)sizeof(tx_buf), NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(sn_encode_register_topic_valid)
{
    /* Topic "abc", topicId 0x1234, msgid 0x5678 -> 9-byte packet:
     * [len=9][REGISTER][id hi][id lo][pid hi][pid lo][a][b][c] */
    byte tx_buf[32];
    SN_Register regist;
    int rc;

    XMEMSET(&regist, 0, sizeof(regist));
    regist.topicId = 0x1234;
    regist.packet_id = 0x5678;
    regist.topicName = "abc";

    rc = SN_Encode_Register(tx_buf, (int)sizeof(tx_buf), &regist);
    ASSERT_EQ(9, rc);
    ASSERT_EQ(9, tx_buf[0]);
    ASSERT_EQ(SN_MSG_TYPE_REGISTER, tx_buf[1]);
    ASSERT_EQ(0x12, tx_buf[2]);
    ASSERT_EQ(0x34, tx_buf[3]);
    ASSERT_EQ(0x56, tx_buf[4]);
    ASSERT_EQ(0x78, tx_buf[5]);
    ASSERT_EQ('a', tx_buf[6]);
    ASSERT_EQ('b', tx_buf[7]);
    ASSERT_EQ('c', tx_buf[8]);
}

/* ============================================================================
 * Suite runner
 * ============================================================================ */

int main(int argc, char** argv)
{
    (void)argc;
    (void)argv;

    TEST_RUNNER_BEGIN();

    TEST_SUITE_BEGIN("mqtt_sn_packet", setup, teardown);

    /* SN_Decode_Header */
    RUN_TEST(sn_header_short_form_valid);
    RUN_TEST(sn_header_regack_packet_id_extracted);
    RUN_TEST(sn_header_puback_packet_id_extracted);
    RUN_TEST(sn_header_pubcomp_packet_id_extracted);
    RUN_TEST(sn_header_suback_packet_id_extracted);
    RUN_TEST(sn_header_ind_form_total_len_equals_consumed_rejected);
    RUN_TEST(sn_header_total_len_exceeds_buffer_rejected);
    RUN_TEST(sn_header_null_buf_rejected);
    RUN_TEST(sn_header_buf_too_short_rejected);
    RUN_TEST(sn_header_pubcomp_short_id_rejected);
    RUN_TEST(sn_header_regack_short_id_rejected);
    RUN_TEST(sn_header_suback_short_id_rejected);
    RUN_TEST(sn_header_ind_form_pubcomp_short_id_rejected);
    RUN_TEST(sn_header_ind_form_pubcomp_packet_id_extracted);
    RUN_TEST(sn_header_pubrec_packet_id_extracted);
    RUN_TEST(sn_header_pubrel_packet_id_extracted);
    RUN_TEST(sn_header_unsuback_packet_id_extracted);
    RUN_TEST(sn_header_declared_len_short_of_msgid_rejected);
    RUN_TEST(sn_header_no_msgid_type_zeroes_packet_id);

    /* SN_Decode_GWInfo */
    RUN_TEST(sn_gwinfo_short_form_no_addr_valid);
    RUN_TEST(sn_gwinfo_short_form_with_addr_valid);
    RUN_TEST(sn_gwinfo_short_form_total_len_too_small_rejected);
    RUN_TEST(sn_gwinfo_ind_form_total_len_equals_consumed_rejected);
    RUN_TEST(sn_gwinfo_ind_form_poc_4byte_datagram_rejected);
    RUN_TEST(sn_gwinfo_ind_form_no_addr_no_overread);
    RUN_TEST(sn_gwinfo_ind_form_with_addr_valid);
    RUN_TEST(sn_gwinfo_wrong_type_rejected);
    RUN_TEST(sn_gwinfo_null_gwaddr_with_addr_field_rejected);

    /* SN_Decode_Register */
    RUN_TEST(sn_register_short_form_valid);
    RUN_TEST(sn_register_ind_form_valid);
    RUN_TEST(sn_register_ind_form_total_len_too_small_rejected);
    RUN_TEST(sn_register_total_len_below_fixed_min_rejected);
    RUN_TEST(sn_register_wrong_type_rejected);
    RUN_TEST(sn_register_no_room_for_terminator_rejected);
    RUN_TEST(sn_register_roundtrip_short_form);
    RUN_TEST(sn_register_roundtrip_ind_form);

    /* mqtt_log_sanitize (report 5663 log-injection defense) */
    RUN_TEST(log_sanitize_printable_passthrough);
    RUN_TEST(log_sanitize_crlf_escaped);
    RUN_TEST(log_sanitize_vt_esc_tab_escaped);
    RUN_TEST(log_sanitize_generic_control_hex);
    RUN_TEST(log_sanitize_null_src);
    RUN_TEST(log_sanitize_zero_len_buffer);
    RUN_TEST(log_sanitize_truncation_is_nul_terminated);
    RUN_TEST(log_sanitize_no_split_escape_on_truncation);
    RUN_TEST(log_sanitize_poc_payloads_no_raw_controls);

    /* PUBLISH payload sink (log-injection defense) */
    RUN_TEST(log_sanitize_publish_payload_poc);
    RUN_TEST(log_sanitize_publish_payload_ansi_escape);
    RUN_TEST(log_sanitize_publish_payload_clamped);

    /* SN_Decode_ConnectAck */
    RUN_TEST(sn_connack_accepted_valid);
    RUN_TEST(sn_connack_rejected_valid);
    RUN_TEST(sn_connack_short_len_rejected);
    RUN_TEST(sn_connack_long_len_rejected);
    RUN_TEST(sn_suback_wrong_len_rejected);
    RUN_TEST(sn_regack_wrong_len_rejected);
    RUN_TEST(sn_puback_wrong_len_rejected);
    RUN_TEST(sn_connack_total_len_exceeds_buffer_rejected);
    RUN_TEST(sn_connack_wrong_type_rejected);
    RUN_TEST(sn_connack_null_buf_rejected);

    /* SN_Encode_Publish */
    RUN_TEST(sn_encode_publish_short_topic_valid);
    RUN_TEST(sn_encode_publish_reserved_topic_type_rejected);
    RUN_TEST(sn_encode_publish_ind_form_valid);
    RUN_TEST(sn_encode_publish_oversized_total_len_rejected);
    RUN_TEST(sn_encode_publish_total_len_int_max_rejected);
    RUN_TEST(sn_encode_publish_total_len_over_max_rejected);
    RUN_TEST(sn_encode_publish_max_payload_accepted);
    RUN_TEST(sn_encode_publish_buffer_too_small_rejected);
    RUN_TEST(sn_encode_publish_negative_buf_len_rejected);
    RUN_TEST(sn_encode_publish_null_args_rejected);
    RUN_TEST(sn_encode_publish_zero_len_null_buffer_valid);

    /* SN_Decode_Publish */
    RUN_TEST(sn_decode_publish_reserved_topic_type_rejected);
    RUN_TEST(sn_decode_publish_normal_topic_type_valid);
    RUN_TEST(sn_decode_publish_predef_topic_type_valid);
    RUN_TEST(sn_decode_publish_short_topic_type_valid);
    RUN_TEST(sn_decode_publish_null_args_rejected);
    RUN_TEST(sn_decode_publish_short_buffer_rejected);
    RUN_TEST(sn_decode_publish_qos1_zero_packet_id_rejected);
    RUN_TEST(sn_decode_publish_qos2_zero_packet_id_rejected);
    RUN_TEST(sn_decode_publish_qos0_zero_packet_id_valid);
    RUN_TEST(sn_decode_publish_qos1_nonzero_packet_id_valid);
    RUN_TEST(sn_decode_publish_qosneg1_zero_packet_id_valid);

    /* SN_Encode_Subscribe */
    RUN_TEST(sn_encode_subscribe_null_topic_normal_rejected);
    RUN_TEST(sn_encode_subscribe_null_topic_short_rejected);
    RUN_TEST(sn_encode_subscribe_null_args_rejected);
    RUN_TEST(sn_encode_subscribe_normal_topic_valid);
    RUN_TEST(sn_encode_subscribe_short_topic_valid);
    RUN_TEST(sn_encode_subscribe_reserved_topic_type_rejected);

    /* SN_Encode_Unsubscribe */
    RUN_TEST(sn_encode_unsubscribe_null_topic_normal_rejected);
    RUN_TEST(sn_encode_unsubscribe_null_topic_short_rejected);
    RUN_TEST(sn_encode_unsubscribe_null_args_rejected);
    RUN_TEST(sn_encode_unsubscribe_normal_topic_valid);
    RUN_TEST(sn_encode_unsubscribe_short_topic_valid);
    RUN_TEST(sn_encode_unsubscribe_reserved_topic_type_rejected);

    /* SN_Encode_WillTopic */
    RUN_TEST(sn_encode_willtopic_null_topic_string_rejected);
    RUN_TEST(sn_encode_willtopic_null_buf_rejected);
    RUN_TEST(sn_encode_willtopic_empty_will_valid);
    RUN_TEST(sn_encode_willtopic_topic_valid);

    /* SN_Encode_WillTopicUpdate */
    RUN_TEST(sn_encode_willtopicupd_null_topic_string_rejected);
    RUN_TEST(sn_encode_willtopicupd_null_buf_rejected);
    RUN_TEST(sn_encode_willtopicupd_empty_will_valid);
    RUN_TEST(sn_encode_willtopicupd_topic_valid);

    RUN_TEST(sn_encode_willmsg_null_msg_buffer_rejected);
    RUN_TEST(sn_encode_willmsgupd_null_msg_buffer_rejected);

    RUN_TEST(sn_decode_reserved_return_code_rejected);
    RUN_TEST(sn_publish_normal_topic_id_is_big_endian_both_ways);
    RUN_TEST(sn_encode_publish_qos_m1_invalid_combinations_rejected);
    RUN_TEST(sn_encode_register_null_topic_string_rejected);
    RUN_TEST(sn_encode_register_null_args_rejected);
    RUN_TEST(sn_encode_register_topic_valid);

    /* SN_Packet_TypeDesc */
#ifndef WOLFMQTT_NO_ERROR_STRINGS
    RUN_TEST(sn_typedesc_pubcomp);
    RUN_TEST(sn_typedesc_pubrel);
    RUN_TEST(sn_typedesc_pubrec);
    RUN_TEST(sn_typedesc_unknown_type);
#endif
    RUN_TEST(sn_encode_connect_client_id_too_long_rejected);
    RUN_TEST(sn_encode_connect_client_id_max_len_encoded);
    RUN_TEST(sn_encode_pingreq_client_id_too_long_rejected);
    RUN_TEST(sn_encode_pingreq_client_id_max_len_encoded);

    TEST_SUITE_END();

    TEST_RUNNER_END();
}
