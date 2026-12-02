/* test_mqtt_packet.c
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

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

/* mqtt_client.h must be included before mqtt_packet.h: it pulls in
 * wolfmqtt/options.h (WOLFMQTT_V5 et al.) for non-autotools builds. */
#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_packet.h"
#include "tests/unit_test.h"

void run_mqtt_packet_tests(void);

static void setup(void)     { }
static void teardown(void)  { }

/* ============================================================================
 * MqttEncode_Num / MqttDecode_Num
 * ============================================================================ */

TEST(encode_num_basic)
{
    byte buf[2];
    int ret = MqttEncode_Num(buf, 0x1234);
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0x12, buf[0]);
    ASSERT_EQ(0x34, buf[1]);
}

TEST(encode_num_zero)
{
    byte buf[2];
    int ret = MqttEncode_Num(buf, 0);
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0, buf[0]);
    ASSERT_EQ(0, buf[1]);
}

TEST(encode_num_max)
{
    byte buf[2];
    int ret = MqttEncode_Num(buf, 0xFFFF);
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0xFF, buf[0]);
    ASSERT_EQ(0xFF, buf[1]);
}

TEST(encode_num_null_buf)
{
    /* NULL buf: length-only probe; returns size without writing */
    int ret = MqttEncode_Num(NULL, 0x1234);
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
}

TEST(decode_num_basic)
{
    byte buf[2] = { 0x12, 0x34 };
    word16 val = 0;
    int ret = MqttDecode_Num(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0x1234, val);
}

TEST(decode_num_zero)
{
    byte buf[2] = { 0x00, 0x00 };
    word16 val = 0xFFFF;
    int ret = MqttDecode_Num(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0, val);
}

TEST(decode_num_max)
{
    byte buf[2] = { 0xFF, 0xFF };
    word16 val = 0;
    int ret = MqttDecode_Num(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0xFFFF, val);
}

TEST(decode_num_buffer_too_small)
{
    byte buf[1] = { 0x12 };
    word16 val = 0;
    int ret = MqttDecode_Num(buf, &val, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, ret);
}

TEST(encode_decode_num_roundtrip)
{
    byte buf[2];
    word16 val;
    int ret;

    ret = MqttEncode_Num(buf, 0xABCD);
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ret = MqttDecode_Num(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_DATA_LEN_SIZE, ret);
    ASSERT_EQ(0xABCD, val);
}

/* ============================================================================
 * MqttEncode_Vbi / MqttDecode_Vbi
 * ============================================================================ */

TEST(encode_vbi_one_byte)
{
    byte buf[4];
    int len = MqttEncode_Vbi(buf, 127);
    ASSERT_EQ(1, len);
    ASSERT_EQ(0x7F, buf[0]);
}

TEST(encode_vbi_two_bytes)
{
    byte buf[4];
    int len = MqttEncode_Vbi(buf, 128);
    ASSERT_EQ(2, len);
}

TEST(encode_vbi_three_bytes)
{
    byte buf[4];
    int len = MqttEncode_Vbi(buf, 16384);
    ASSERT_EQ(3, len);
}

TEST(encode_vbi_four_bytes)
{
    byte buf[4];
    int len = MqttEncode_Vbi(buf, 2097152);
    ASSERT_EQ(4, len);
}

TEST(encode_vbi_null_buf)
{
    ASSERT_EQ(1, MqttEncode_Vbi(NULL, 127));
    ASSERT_EQ(2, MqttEncode_Vbi(NULL, 128));
    ASSERT_EQ(3, MqttEncode_Vbi(NULL, 16384));
    ASSERT_EQ(4, MqttEncode_Vbi(NULL, 2097152));
}

/* [MQTT-2.2.3] Values above 268,435,455 must be rejected. Without the guard,
 * the encoding loop's rc < 4 terminator would silently truncate the value
 * to 4 bytes and produce a valid-looking but incorrect encoding. */
TEST(encode_vbi_overflow_above_max)
{
    byte buf[4];
    int rc = MqttEncode_Vbi(buf, 268435456);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_vbi_overflow_u32_max)
{
    byte buf[4];
    int rc = MqttEncode_Vbi(buf, 0xFFFFFFFF);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_vbi_overflow_null_buf)
{
    int rc = MqttEncode_Vbi(NULL, 268435456);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_vbi_one_byte_zero)
{
    byte buf[1] = { 0x00 };
    word32 val = 0xFFFFFFFF;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(1, rc);
    ASSERT_EQ(0, val);
}

TEST(decode_vbi_one_byte_max)
{
    byte buf[1] = { 0x7F };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(1, rc);
    ASSERT_EQ(127, val);
}

TEST(decode_vbi_two_bytes_min)
{
    byte buf[2] = { 0x80, 0x01 };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(2, rc);
    ASSERT_EQ(128, val);
}

TEST(decode_vbi_two_bytes_max)
{
    byte buf[2] = { 0xFF, 0x7F };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(2, rc);
    ASSERT_EQ(16383, val);
}

TEST(decode_vbi_three_bytes_max)
{
    byte buf[3] = { 0xFF, 0xFF, 0x7F };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(3, rc);
    ASSERT_EQ(2097151, val);
}

TEST(decode_vbi_four_bytes_max)
{
    byte buf[4] = { 0xFF, 0xFF, 0xFF, 0x7F };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(4, rc);
    ASSERT_EQ(268435455, val);
}

TEST(decode_vbi_five_byte_malformed)
{
    byte buf[5] = { 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_vbi_buffer_too_small)
{
    byte buf[1] = { 0x80 };   /* needs a continuation byte */
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* [MQTT-1.5.5-1] Overlong encodings must be rejected */
TEST(decode_vbi_overlong_2byte_zero)
{
    byte buf[2] = { 0x80, 0x00 };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_vbi_overlong_3byte_zero)
{
    byte buf[3] = { 0x80, 0x80, 0x00 };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_vbi_overlong_4byte_zero)
{
    byte buf[4] = { 0x80, 0x80, 0x80, 0x00 };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_vbi_overlong_2byte_127)
{
    byte buf[2] = { 0xFF, 0x00 };
    word32 val = 0;
    int rc = MqttDecode_Vbi(buf, &val, sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_decode_vbi_roundtrip)
{
    byte buf[4];
    word32 val;
    int enc, dec;

    /* Boundary values covering each VBI size */
    const word32 cases[] = { 0, 127, 128, 16383, 16384, 2097151, 2097152,
                             268435455 };
    size_t i;
    for (i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        enc = MqttEncode_Vbi(buf, cases[i]);
        ASSERT_TRUE(enc > 0);
        val = 0;
        dec = MqttDecode_Vbi(buf, &val, sizeof(buf));
        ASSERT_EQ(enc, dec);
        ASSERT_EQ(cases[i], val);
    }
}

typedef struct PacketReadFixture {
    const byte* data;
    int data_len;
    int pos;
    int calls;
    int max_chunk; /* bytes delivered per read, 0 for no limit */
    int extra;     /* added to the reported length to simulate over-report */
} PacketReadFixture;

static int packet_read_fixture(void* context, byte* buf, int buf_len,
    int timeout_ms)
{
    PacketReadFixture* fixture = (PacketReadFixture*)context;
    int read_len = fixture->data_len - fixture->pos;

    (void)timeout_ms;
    fixture->calls++;
    if (read_len > buf_len) {
        read_len = buf_len;
    }
    if (fixture->max_chunk > 0 && read_len > fixture->max_chunk) {
        read_len = fixture->max_chunk;
    }
    if (read_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    XMEMCPY(buf, fixture->data + fixture->pos, (size_t)read_len);
    fixture->pos += read_len;
    return read_len + fixture->extra;
}

static int packet_net_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int packet_net_write(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int packet_net_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

TEST(packet_read_rejects_buffer_shorter_than_max_header)
{
    static const byte extended_header[] = {
        0x30, 0x80, 0x80, 0x80, 0x00
    };
    static const byte short_header[] = { 0xD0, 0x00 };
    byte guarded[7];
    byte client_rx[16];
    byte client_tx[16];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rx_len;
    int rc;

    XMEMSET(&net, 0, sizeof(net));
    XMEMSET(&fixture, 0, sizeof(fixture));
    net.context = &fixture;
    net.connect = packet_net_connect;
    net.read = packet_read_fixture;
    net.write = packet_net_write;
    net.disconnect = packet_net_disconnect;
    rc = MqttClient_Init(&client, &net, NULL, client_tx,
        (int)sizeof(client_tx), client_rx, (int)sizeof(client_rx), 0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    for (rx_len = 1; rx_len < MQTT_PACKET_MAX_LEN_BYTES + 1; rx_len++) {
        XMEMSET(guarded, 0xA5, sizeof(guarded));
        XMEMSET(&fixture, 0, sizeof(fixture));
        fixture.data = extended_header;
        fixture.data_len = (int)sizeof(extended_header);

        rc = MqttPacket_Read(&client, &guarded[1], rx_len, 0);
        ASSERT_EQ(0xA5, guarded[0]);
        ASSERT_EQ(0xA5, guarded[rx_len + 1]);
        ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
        ASSERT_EQ(0, fixture.calls);
    }

    XMEMSET(guarded, 0xA5, sizeof(guarded));
    XMEMSET(&fixture, 0, sizeof(fixture));
    fixture.data = short_header;
    fixture.data_len = (int)sizeof(short_header);

    rc = MqttPacket_Read(&client, &guarded[1],
        MQTT_PACKET_MAX_LEN_BYTES + 1, 0);
    ASSERT_EQ((int)sizeof(short_header), rc);
    ASSERT_EQ(0xA5, guarded[0]);
    ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);

    MqttClient_DeInit(&client);
}

static int packet_write_count(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    PacketReadFixture* fixture = (PacketReadFixture*)context;

    (void)buf;
    (void)timeout_ms;
    fixture->calls++;
    return buf_len + fixture->extra;
}

static int packet_io_client_init(MqttClient* client, MqttNet* net,
    PacketReadFixture* fixture, byte* tx, int tx_len, byte* rx, int rx_len)
{
    XMEMSET(net, 0, sizeof(*net));
    XMEMSET(fixture, 0, sizeof(*fixture));
    net->context = fixture;
    net->connect = packet_net_connect;
    net->read = packet_read_fixture;
    net->write = packet_write_count;
    net->disconnect = packet_net_disconnect;
    return MqttClient_Init(client, net, NULL, tx, tx_len, rx, rx_len, 0);
}

/* A corrupted negative socket position must be rejected before it is used
 * as a buffer index or in the remaining-length arithmetic. */
TEST(packet_read_write_reject_negative_socket_pos)
{
    static const byte ping_resp[] = { 0xD0, 0x00 };
    byte client_rx[16];
    byte client_tx[16];
    byte buf[8];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, packet_io_client_init(&client, &net,
        &fixture, client_tx, (int)sizeof(client_tx), client_rx,
        (int)sizeof(client_rx)));
    fixture.data = ping_resp;
    fixture.data_len = (int)sizeof(ping_resp);

    client.read.pos = -1;
    rc = MqttPacket_Read(&client, buf, (int)sizeof(buf), 0);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0, fixture.calls);

    XMEMSET(buf, 0, sizeof(buf));
    client.write.pos = -1;
    rc = MqttPacket_Write(&client, buf, 2);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0, fixture.calls);

    MqttClient_DeInit(&client);
}

/* Resuming in MQTT_PK_READ with corrupted header/remaining lengths must fail
 * without reading, rather than computing an out-of-range return length. */
TEST(packet_read_rejects_corrupt_resume_state)
{
    byte client_rx[16];
    byte client_tx[16];
    byte buf[8];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, packet_io_client_init(&client, &net,
        &fixture, client_tx, (int)sizeof(client_tx), client_rx,
        (int)sizeof(client_rx)));

    client.packet.stat = MQTT_PK_READ;
    client.packet.header_len = -1;
    client.packet.remain_len = 1;
    rc = MqttPacket_Read(&client, buf, (int)sizeof(buf), 0);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0, fixture.calls);

    client.packet.stat = MQTT_PK_READ;
    client.packet.header_len = (int)sizeof(buf) + 1;
    client.packet.remain_len = 1;
    rc = MqttPacket_Read(&client, buf, (int)sizeof(buf), 0);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0, fixture.calls);

    client.packet.stat = MQTT_PK_READ;
    client.packet.header_len = 2;
    client.packet.remain_len = -1;
    rc = MqttPacket_Read(&client, buf, (int)sizeof(buf), 0);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, fixture.calls);

    MqttClient_DeInit(&client);
}

/* The running byte totals saturate instead of overflowing a signed int. */
TEST(packet_read_write_total_saturates)
{
    static const byte ping_resp[] = { 0xD0, 0x00 };
    static const byte ping_req[] = { 0xC0, 0x00 };
    byte client_rx[16];
    byte client_tx[16];
    byte buf[8];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, packet_io_client_init(&client, &net,
        &fixture, client_tx, (int)sizeof(client_tx), client_rx,
        (int)sizeof(client_rx)));
    fixture.data = ping_resp;
    fixture.data_len = (int)sizeof(ping_resp);

    client.read.total = 0x7FFFFFFF - 1;
    rc = MqttPacket_Read(&client, buf, (int)sizeof(buf), 0);
    ASSERT_EQ((int)sizeof(ping_resp), rc);
    ASSERT_EQ(0x7FFFFFFF, client.read.total);
    ASSERT_EQ(0, client.read.pos);

    XMEMCPY(buf, ping_req, sizeof(ping_req));
    client.write.total = 0x7FFFFFFF;
    rc = MqttPacket_Write(&client, buf, (int)sizeof(ping_req));
    ASSERT_EQ((int)sizeof(ping_req), rc);
    ASSERT_EQ(0x7FFFFFFF, client.write.total);
    ASSERT_EQ(0, client.write.pos);

    MqttClient_DeInit(&client);
}

/* A callback that reports more bytes than requested must be clamped: the
 * returned length stays exact and nothing outside the buffer is touched. */
TEST(packet_read_write_clamp_over_reported_length)
{
    /* PUBLISH QoS 0: fixed header 0x30, Remaining Length 3,
     * Topic Name length 0x0001, Topic Name "a" (MQTT 5.0 section 3.3) */
    static const byte publish[] = { 0x30, 0x03, 0x00, 0x01, 0x61 };
    static const byte ping_req[] = { 0xC0, 0x00 };
    byte client_rx[16];
    byte client_tx[16];
    byte guarded[10];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, packet_io_client_init(&client, &net,
        &fixture, client_tx, (int)sizeof(client_tx), client_rx,
        (int)sizeof(client_rx)));
    fixture.data = publish;
    fixture.data_len = (int)sizeof(publish);
    fixture.extra = 5;

    XMEMSET(guarded, 0xA5, sizeof(guarded));
    rc = MqttPacket_Read(&client, &guarded[1], (int)sizeof(guarded) - 2, 0);
    ASSERT_EQ((int)sizeof(publish), rc);
    ASSERT_EQ(0, XMEMCMP(&guarded[1], publish, sizeof(publish)));
    ASSERT_EQ(0xA5, guarded[0]);
    ASSERT_EQ(0xA5, guarded[sizeof(publish) + 1]);
    ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);
    ASSERT_EQ(0, client.read.pos);
    ASSERT_EQ((int)sizeof(publish), fixture.pos);

    XMEMCPY(guarded, ping_req, sizeof(ping_req));
    rc = MqttPacket_Write(&client, guarded, (int)sizeof(ping_req));
    ASSERT_EQ((int)sizeof(ping_req), rc);
    ASSERT_EQ(0, client.write.pos);

    MqttClient_DeInit(&client);
}

#ifndef WOLFMQTT_NONBLOCK
/* Like packet_read_fixture, but reports a zero-byte read (as an interrupted
 * select or a peer close does) once the staged data runs out. */
static int packet_read_fixture_zero_at_end(void* context, byte* buf,
    int buf_len, int timeout_ms)
{
    PacketReadFixture* fixture = (PacketReadFixture*)context;
    int read_len = fixture->data_len - fixture->pos;

    (void)timeout_ms;
    fixture->calls++;
    if (read_len > buf_len) {
        read_len = buf_len;
    }
    if (read_len <= 0) {
        return 0;
    }
    XMEMCPY(buf, &fixture->data[fixture->pos], (size_t)read_len);
    fixture->pos += read_len;
    return read_len;
}

/* MQTT 3.1.1 section 2.2.3: a packet ends after Remaining Length bytes. A
 * zero-byte read partway through the body cannot resume in a blocking build,
 * so it must fail as a network error (as it does while reading the fixed
 * header) rather than return 0 and let the rest of the body be parsed as a
 * new packet. Wire: PUBLISH QoS 0, Remaining Length 5, Topic "a", then only
 * 1 of 2 payload bytes arrives. */
TEST(packet_read_zero_byte_read_mid_body_is_network_error)
{
    static const byte partial[] = { 0x30, 0x05, 0x00, 0x01, 'a', 'x' };
    byte client_rx[16];
    byte client_tx[16];
    byte rx[32];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, packet_io_client_init(&client, &net,
        &fixture, client_tx, (int)sizeof(client_tx), client_rx,
        (int)sizeof(client_rx)));
    net.read = packet_read_fixture_zero_at_end;
    fixture.data = partial;
    fixture.data_len = (int)sizeof(partial);

    rc = MqttPacket_Read(&client, rx, (int)sizeof(rx), 0);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    MqttClient_DeInit(&client);
}
#endif /* !WOLFMQTT_NONBLOCK */

/* One byte per callback: blocking builds reassemble the packet in a single
 * MqttPacket_Read; non-blocking builds resume from read.pos on each call. */
TEST(packet_read_reassembles_one_byte_reads)
{
    /* PUBLISH QoS 0 with Remaining Length 128, encoded as the two-byte
     * Variable Byte Integer 0x80 0x01 [MQTT-1.5.5]. Variable header is
     * Topic Name length 0x0001 and "a"; the remaining 125 bytes are
     * payload (MQTT 5.0 section 3.3). */
    byte publish[3 + 128];
    byte client_rx[16];
    byte client_tx[16];
    byte rx[160];
    MqttClient client;
    MqttNet net;
    PacketReadFixture fixture;
    int rc;
    int i;
#ifdef WOLFMQTT_NONBLOCK
    int prev_pos = 0;
    int iters = 0;
#endif

    publish[0] = 0x30;
    publish[1] = 0x80;
    publish[2] = 0x01;
    publish[3] = 0x00;
    publish[4] = 0x01;
    publish[5] = 0x61;
    for (i = 6; i < (int)sizeof(publish); i++) {
        publish[i] = (byte)i;
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, packet_io_client_init(&client, &net,
        &fixture, client_tx, (int)sizeof(client_tx), client_rx,
        (int)sizeof(client_rx)));
    fixture.data = publish;
    fixture.data_len = (int)sizeof(publish);
    fixture.max_chunk = 1;

    XMEMSET(rx, 0, sizeof(rx));
#ifdef WOLFMQTT_NONBLOCK
    do {
        rc = MqttPacket_Read(&client, rx, (int)sizeof(rx), 0);
        if (rc == MQTT_CODE_CONTINUE) {
            /* progress either continues the current read or starts the
             * next one */
            ASSERT_TRUE(client.read.pos == prev_pos + 1 ||
                client.read.pos == 1);
            prev_pos = client.read.pos;
        }
        iters++;
    } while (rc == MQTT_CODE_CONTINUE && iters <= (int)sizeof(publish));
#else
    rc = MqttPacket_Read(&client, rx, (int)sizeof(rx), 0);
#endif
    ASSERT_EQ((int)sizeof(publish), rc);
    ASSERT_EQ(0, XMEMCMP(rx, publish, sizeof(publish)));
    ASSERT_EQ(0, client.read.pos);
    ASSERT_EQ((int)sizeof(publish), fixture.calls);

    MqttClient_DeInit(&client);
}

/* ============================================================================
 * UTF-8 well-formedness validation [MQTT-1.5.3-1]
 *
 * MqttDecode_String validates that the bytes following the 2-byte length
 * prefix are well-formed UTF-8 per RFC 3629, including the surrogate-code-
 * point ban (U+D800..U+DFFF). The internal validator is static; we exercise
 * it through the protocol-level decoders (Subscribe, Publish, Connect) since
 * those are what enforce the spec rule on the wire.
 *
 * Each test below builds a SUBSCRIBE packet whose topic-filter bytes carry
 * the UTF-8 sequence under test, and asserts:
 *   - well-formed bytes -> decode succeeds (rc > 0)
 *   - ill-formed bytes  -> MQTT_CODE_ERROR_MALFORMED_DATA (which the broker's
 *     existing error path translates into a connection close).
 *
 * Bytes used by the tests:
 *   ASCII "ab"               61 62
 *   2-byte U+00E9 (é)        C3 A9
 *   3-byte U+20AC (€)        E2 82 AC
 *   3-byte U+0800 (low edge) E0 A0 80
 *   3-byte U+D7FF (last pre- ED 9F BF
 *                  surrogate)
 *   3-byte U+E000 (first post-EE 80 80
 *                  surrogate)
 *   4-byte U+10000           F0 90 80 80
 *   4-byte U+10FFFF (max)    F4 8F BF BF
 *   overlong 2-byte 0x2F     C0 AF
 *   overlong 3-byte 0x2F     E0 80 AF
 *   overlong 4-byte 0x2F     F0 80 80 AF
 *   surrogate U+D800         ED A0 80
 *   surrogate U+DFFF         ED BF BF
 *   > U+10FFFF               F4 90 80 80
 *   F5+ leading byte         F5 80 80 80
 *   lone continuation        80
 *   truncated 2-byte         C2
 *   truncated 4-byte         F0 90 80
 *   invalid leading FE/FF    FE / FF
 * ============================================================================ */

#ifdef WOLFMQTT_BROKER
/* Build a v3.1.1 SUBSCRIBE wire buffer with the given topic_filter bytes
 * and write it into out. Returns the total wire length. */
static int build_subscribe_with_topic(byte* out, size_t out_sz,
    const byte* topic, word16 topic_len)
{
    /* type=0x82, remain=VBI, packet_id=0x0001, topic_len=word16,
     * topic..., options=0x01. remain = 2 + 2 + topic_len + 1 = topic_len+5 */
    int remain = (int)topic_len + 5;
    int written = 0;
    if ((size_t)remain + 2 > out_sz || remain > 127) {
        return -1;
    }
    out[written++] = 0x82;
    out[written++] = (byte)remain;
    out[written++] = 0x00; out[written++] = 0x01;            /* packet_id */
    out[written++] = (byte)(topic_len >> 8);
    out[written++] = (byte)(topic_len & 0xFF);
    if (topic_len > 0) {
        XMEMCPY(out + written, topic, topic_len);
        written += topic_len;
    }
    out[written++] = 0x01; /* options: QoS 1 */
    return written;
}

/* Run a SUBSCRIBE through the decoder with the given topic-filter bytes and
 * return the decoder's return code. */
static int decode_subscribe_with_topic(const byte* topic, word16 topic_len)
{
    byte rx_buf[128];
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int wire_len = build_subscribe_with_topic(rx_buf, sizeof(rx_buf),
        topic, topic_len);
    if (wire_len < 0) {
        return -1;
    }
    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    return MqttDecode_Subscribe(rx_buf, wire_len, &sub);
}

TEST(decode_string_utf8_valid_ascii)
{
    byte t[] = { 'a', 'b' };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_valid_2byte)
{
    /* "café" tail: U+00E9 = C3 A9 */
    byte t[] = { 'c', 0xC3, 0xA9 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_valid_3byte)
{
    /* U+20AC € = E2 82 AC */
    byte t[] = { 0xE2, 0x82, 0xAC };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_valid_4byte)
{
    /* U+10000 = F0 90 80 80 */
    byte t[] = { 0xF0, 0x90, 0x80, 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_valid_max_codepoint)
{
    /* U+10FFFF = F4 8F BF BF */
    byte t[] = { 0xF4, 0x8F, 0xBF, 0xBF };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_valid_d7ff_just_below_surrogate)
{
    /* U+D7FF = ED 9F BF (last code point before the surrogate range) */
    byte t[] = { 0xED, 0x9F, 0xBF };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_valid_e000_just_above_surrogate)
{
    /* U+E000 = EE 80 80 (first code point after the surrogate range) */
    byte t[] = { 0xEE, 0x80, 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_TRUE(rc > 0);
}

TEST(decode_string_utf8_invalid_overlong_2byte)
{
    /* 0xC0 0xAF encodes '/' (0x2F) overlong; RFC 3629 forbids overlong. */
    byte t[] = { 0xC0, 0xAF };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_overlong_3byte)
{
    /* 0xE0 0x80 0xAF encodes '/' overlong */
    byte t[] = { 0xE0, 0x80, 0xAF };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_overlong_4byte)
{
    /* 0xF0 0x80 0x80 0xAF encodes '/' overlong */
    byte t[] = { 0xF0, 0x80, 0x80, 0xAF };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_surrogate_low)
{
    /* U+D800 = ED A0 80 - first surrogate, [MQTT-1.5.3-1] forbids. */
    byte t[] = { 0xED, 0xA0, 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_surrogate_high)
{
    /* U+DFFF = ED BF BF - last surrogate */
    byte t[] = { 0xED, 0xBF, 0xBF };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_above_max)
{
    /* F4 90 80 80 encodes U+110000 (above U+10FFFF). */
    byte t[] = { 0xF4, 0x90, 0x80, 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_f5_leading)
{
    /* F5..FF are not valid UTF-8 leading bytes. */
    byte t[] = { 0xF5, 0x80, 0x80, 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_lone_continuation)
{
    /* 0x80 alone - continuation byte without a leading byte. */
    byte t[] = { 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_truncated_2byte)
{
    /* 0xC2 needs one continuation but is alone. */
    byte t[] = { 0xC2 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_truncated_4byte)
{
    /* 0xF0 0x90 0x80 needs one more continuation. */
    byte t[] = { 0xF0, 0x90, 0x80 };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_string_utf8_invalid_FE_FF)
{
    /* FE / FF are not valid UTF-8 anywhere. */
    byte t[] = { 0xFE };
    int rc = decode_subscribe_with_topic(t, (word16)sizeof(t));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_connect_invalid_utf8_clientid_overlong)
{
    /* CONNECT v3.1.1 with ClientId bytes 0xC0 0xAF (overlong). Reporter's
     * dynamic test case `connect_clientid_overlong` - should now refuse.
     * Wire: 0x10 + remain=14, "MQTT", level=4, flags=0x02, keepalive=60,
     *       client_id_len=0x0002, [C0 AF]. */
    byte rx_buf[] = {
        0x10, 14,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,
        0x00, 0x3C,
        0x00, 0x02, 0xC0, 0xAF
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(rx_buf, (int)sizeof(rx_buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_connect_invalid_utf8_clientid_surrogate)
{
    /* Reporter's `connect_clientid_surrogate` case: ClientId bytes ED A0 80
     * (U+D800). */
    byte rx_buf[] = {
        0x10, 15,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,
        0x00, 0x3C,
        0x00, 0x03, 0xED, 0xA0, 0x80
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(rx_buf, (int)sizeof(rx_buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-2] U+0000 is forbidden in every MQTT UTF-8 string field,
 * not just Will Topic. Pin client_id as a separate entry point so a
 * future regression that bypasses Utf8WellFormed on this field (e.g.,
 * a bespoke client_id decoder) is caught by CI. */
TEST(decode_connect_clientid_contains_u0000_rejected)
{
    /* ClientId "a\\0b" (length 3 with U+0000 at position 1). */
    byte rx_buf[] = {
        0x10, 15,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,
        0x00, 0x3C,
        0x00, 0x03, 'a', 0x00, 'b'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(rx_buf, (int)sizeof(rx_buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_BROKER */

TEST(decode_publish_invalid_utf8_topic)
{
    /* PUBLISH QoS 0 with topic bytes ED A0 80 (surrogate U+D800).
     * Wire: 0x30, remain=7, topic_len=0x0003, [ED A0 80], payload "x". */
    byte buf[] = {
        0x30, 7,
        0x00, 0x03, 0xED, 0xA0, 0x80,
        'x', 'x' /* dummy payload bytes */
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_BROKER
/* CONNECT with a binary (non-UTF-8) password must decode successfully,
 * because MQTT defines the Password field as Binary Data - not a UTF-8
 * string. The diff routes the password decode around MqttDecode_String to
 * avoid spuriously rejecting valid binary passwords containing bytes like
 * 0xC0 (which are not legal UTF-8 leading bytes). */
TEST(decode_connect_v311_binary_password)
{
    /* Hand-built v3.1.1 CONNECT wire:
     *   fixed:   0x10, remain=20
     *   var hdr: "MQTT" (4 + len2), level 4, flags 0xC2 (user|pass|clean),
     *            keepalive 60
     *   payload: client_id "c" (3), username "u" (3),
     *            password [0xC0 0xAF] (length 2 + 2 = 4)
     * remain = 10 + 3 + 3 + 4 = 20 */
    byte rx_buf[] = {
        0x10, 20,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0xC2,           /* flags: USER|PASS|CLEAN */
        0x00, 0x3C,
        0x00, 0x01, 'c',
        0x00, 0x01, 'u',
        0x00, 0x02, 0xC0, 0xAF
    };
    MqttConnect dec;
    int rc;
    word16 plen = 0;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(rx_buf, (int)sizeof(rx_buf), &dec);
    ASSERT_TRUE(rc > 0);
    ASSERT_NOT_NULL(dec.password);

    /* The broker reads the password length by stepping back 2 bytes from
     * the password pointer (see src/mqtt_broker.c). Pin that contract: the
     * 2 bytes preceding mc_connect->password must encode 0x0002. */
    ASSERT_EQ(MQTT_DATA_LEN_SIZE,
        MqttDecode_Num((byte*)dec.password - MQTT_DATA_LEN_SIZE,
            &plen, MQTT_DATA_LEN_SIZE));
    ASSERT_EQ(2, plen);
    ASSERT_EQ((byte)0xC0, ((byte*)dec.password)[0]);
    ASSERT_EQ((byte)0xAF, ((byte*)dec.password)[1]);
}

/* CONNECT with an invalid UTF-8 username must be refused. Username is a
 * UTF-8 string per [MQTT-3.1.3.4] and goes through MqttDecode_String. */
TEST(decode_connect_invalid_utf8_username)
{
    /* Same shape as decode_connect_v311_binary_password but no password
     * flag; username = surrogate ED A0 80.
     * remain = 10 + 3 + 5 = 18 */
    byte rx_buf[] = {
        0x10, 18,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x82,           /* flags: USER|CLEAN */
        0x00, 0x3C,
        0x00, 0x01, 'c',
        0x00, 0x03, 0xED, 0xA0, 0x80
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(rx_buf, (int)sizeof(rx_buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-1] / [MQTT-3.1.3-11]: ill-formed UTF-8 in CONNECT User
 * Name MUST cause the receiver to close the connection. The companion
 * test above covers a surrogate; this one covers the overlong-encoding
 * bucket (C0 AF - the overlong representation of '/'). MqttDecode_String
 * routes the field through Utf8WellFormed, which rejects both. */
TEST(decode_connect_invalid_utf8_username_overlong)
{
    /* User name = C0 AF (2-byte overlong representation of U+002F).
     * remain = 10 + 3 + 4 = 17 */
    byte rx_buf[] = {
        0x10, 17,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x82,
        0x00, 0x3C,
        0x00, 0x01, 'c',
        0x00, 0x02, 0xC0, 0xAF
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(rx_buf, (int)sizeof(rx_buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_BROKER */

/* ============================================================================
 * MqttEncode_Publish
 * ============================================================================ */

/* MQTT 3.1.1 section 2.2.3 / MQTT 5.0 section 1.5.5: Remaining Length is at
 * most 268435455. A total_len beyond that, including one above INT_MAX that
 * would turn negative in an int, must be rejected rather than produce a
 * fixed header that disagrees with the payload. */
TEST(encode_publish_total_len_over_max_remain_len_rejected)
{
    byte tx_buf[64];
    byte payload[4] = { 1, 2, 3, 4 };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "t";
    pub.qos = MQTT_QOS_0;
    pub.buffer = payload;
    pub.buffer_len = (word32)sizeof(payload);
    pub.total_len = 0xFFFFFFFFUL;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc < 0);

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "t";
    pub.qos = MQTT_QOS_0;
    pub.buffer = payload;
    pub.buffer_len = (word32)sizeof(payload);
    pub.total_len = MQTT_PACKET_MAX_REMAIN_LEN;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc < 0);
}

TEST(encode_publish_qos1_packet_id_zero)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_1;
    pub.packet_id = 0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(encode_publish_qos2_packet_id_zero)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_2;
    pub.packet_id = 0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(encode_publish_qos0_packet_id_zero_ok)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_0;
    pub.packet_id = 0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-1.5.3-1] The encoders must reject ill-formed UTF-8 before emitting,
 * symmetric with MqttDecode_String, so a caller gets a clean local error
 * instead of a peer-side disconnect. Exercised through the public
 * MqttEncode_Publish Topic Name path (client_id, Will Topic, username, and
 * topic filters share the same MqttEncode_Utf8Ok check). Kept outside the
 * broker test guard so non-broker builds also cover the encoder change. */
TEST(encode_publish_invalid_utf8_topic_rejected)
{
    byte buf[64];
    MqttPublish pub;
    /* Topic Name with a lone continuation byte 0x80 - ill-formed UTF-8, but
     * free of wildcards so it passes MqttPacket_TopicNameValid. */
    char topic[] = { 'a', (char)0x80, 'b', '\0' };
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = topic;
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(buf, (int)sizeof(buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_publish_valid_utf8_topic_accepted)
{
    byte buf[64];
    MqttPublish pub;
    /* ASCII prefix followed by U+00E9 (C3 A9), a well-formed 2-byte sequence. */
    char topic[] = { 'c', 'a', 'f', (char)0xC3, (char)0xA9, '\0' };
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = topic;
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(buf, (int)sizeof(buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
}

TEST(encode_publish_qos1_valid)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_1;
    pub.packet_id = 1;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
}

/* The encoder must clamp the copied payload to buffer_len so a
 * total_len larger than the bytes actually present cannot read past the
 * source buffer (the broker fan-out OOB read). */
TEST(encode_publish_clamps_payload_to_buffer_len)
{
    byte tx_buf[256];
    byte payload[100];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(payload, 'x', sizeof(payload));
    pub.topic_name = "t";
    pub.qos = MQTT_QOS_0;
    pub.buffer = payload;
    pub.buffer_len = 10;   /* only 10 valid bytes present */
    pub.total_len = 100;   /* wire-declared size exceeds buffer_len */
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(10, (int)pub.buffer_pos);
}

/* Verify the fixed-header flag bits (retain/QoS/dup) are actually emitted.
 * Covers deletion mutations of the retain / qos / duplicate branches in
 * MqttEncode_FixedHeader. */
TEST(encode_publish_qos1_retain_flags_in_header)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_1;
    pub.retain = 1;
    pub.duplicate = 0;
    pub.packet_id = 1;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH,
              MQTT_PACKET_TYPE_GET(tx_buf[0]));
    ASSERT_EQ(MQTT_QOS_1,
              (int)MQTT_PACKET_FLAGS_GET_QOS(tx_buf[0]));
    ASSERT_TRUE((MQTT_PACKET_FLAGS_GET(tx_buf[0]) &
                 MQTT_PACKET_FLAG_RETAIN) != 0);
    ASSERT_TRUE((MQTT_PACKET_FLAGS_GET(tx_buf[0]) &
                 MQTT_PACKET_FLAG_DUPLICATE) == 0);
}

TEST(encode_publish_qos2_duplicate_flags_in_header)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_2;
    pub.retain = 0;
    pub.duplicate = 1;
    pub.packet_id = 1;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH,
              MQTT_PACKET_TYPE_GET(tx_buf[0]));
    ASSERT_EQ(MQTT_QOS_2,
              (int)MQTT_PACKET_FLAGS_GET_QOS(tx_buf[0]));
    ASSERT_TRUE((MQTT_PACKET_FLAGS_GET(tx_buf[0]) &
                 MQTT_PACKET_FLAG_DUPLICATE) != 0);
    ASSERT_TRUE((MQTT_PACKET_FLAGS_GET(tx_buf[0]) &
                 MQTT_PACKET_FLAG_RETAIN) == 0);
}

/* QoS 0, no retain, no dup -> flag nibble must be 0. Catches any mutation
 * that unconditionally sets flag bits. */
TEST(encode_publish_qos0_no_flags_in_header)
{
    byte tx_buf[256];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "test/topic";
    pub.qos = MQTT_QOS_0;
    pub.retain = 0;
    pub.duplicate = 0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH,
              MQTT_PACKET_TYPE_GET(tx_buf[0]));
    ASSERT_EQ(0, (int)MQTT_PACKET_FLAGS_GET(tx_buf[0]));
}

/* [MQTT-3.3.1-2] DUP MUST be 0 for all QoS 0 messages. The encoder must
 * refuse the forbidden combination at the API boundary so the library can't
 * produce a wire packet that the decoder (and any spec-compliant receiver)
 * would reject as malformed. */
TEST(encode_publish_qos0_with_dup_rejected)
{
    byte tx_buf[64];
    byte payload[] = { 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "a";
    pub.qos = MQTT_QOS_0;
    pub.duplicate = 1;
    pub.buffer = payload;
    pub.total_len = sizeof(payload);

    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* QoS 1 with DUP=1 is a legitimate retransmission shape per [MQTT-4.3.2].
 * Pin that the new check is QoS-0-specific and doesn't break retransmits. */
TEST(encode_publish_qos1_with_dup_accepted)
{
    byte tx_buf[64];
    byte payload[] = { 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "a";
    pub.qos = MQTT_QOS_1;
    pub.packet_id = 42;
    pub.duplicate = 1;
    pub.buffer = payload;
    pub.total_len = sizeof(payload);

    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
    /* Fixed-header low nibble: DUP|QoS1 = 0x8 | 0x2 = 0xA. */
    ASSERT_EQ(0xA, (int)MQTT_PACKET_FLAGS_GET(tx_buf[0]));
}

/* QoS 2 with DUP=1 is also a legitimate retransmission shape per [MQTT-4.3.3]. */
TEST(encode_publish_qos2_with_dup_accepted)
{
    byte tx_buf[64];
    byte payload[] = { 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "a";
    pub.qos = MQTT_QOS_2;
    pub.packet_id = 42;
    pub.duplicate = 1;
    pub.buffer = payload;
    pub.total_len = sizeof(payload);

    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
    /* DUP|QoS2 = 0x8 | 0x4 = 0xC. */
    ASSERT_EQ(0xC, (int)MQTT_PACKET_FLAGS_GET(tx_buf[0]));
}

/* A topic_name with strlen > 65535 must not produce a "successful"
 * encode. MqttEncode_String returns -1 for oversize strings; the encoder
 * must surface that as a negative return rather than adding -1 to the
 * tx_payload pointer and reporting header_len+remain_len as success. */
TEST(encode_publish_topic_oversized_rejected)
{
    const int str_len = 0x10000; /* one byte past MQTT UTF-8 limit */
    const int buf_len = str_len + 64;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *topic = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttPublish pub;
    int rc;

    if (tx_buf == NULL || topic == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(topic);
        FAIL("allocation failed");
    }
    XMEMSET(topic, 'A', str_len);
    topic[str_len] = '\0';

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = topic;
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(tx_buf, buf_len, &pub, 0);

    WOLFMQTT_FREE(topic);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* Pin the helper truth table for both v3.1.1 (level=0/4) and v5
 * (level=5). Wildcards are forbidden in either version
 * ([MQTT-3.3.2-2]); empty is rejected in v3.1.1 ([MQTT-4.7.3-1]) but
 * permitted in v5 (section 3.3.2.3.4 - empty Topic Name with Topic Alias). */
TEST(topic_name_valid_helper_table)
{
    byte v311 = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    byte v5   = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    /* Empty: rejected in v3.1.1, accepted in v5 - but only via empty
     * string, not NULL. NULL is API misuse regardless of len; v5 Topic
     * Alias placeholders must use "". */
    ASSERT_EQ(0, MqttPacket_TopicNameValid(NULL, 0, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("", 0, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid(NULL, 0, v5));
    ASSERT_EQ(1, MqttPacket_TopicNameValid("", 0, v5));
    /* NULL with non-zero len is also malformed. */
    ASSERT_EQ(0, MqttPacket_TopicNameValid(NULL, 1, v5));
    /* Plain topics. */
    ASSERT_EQ(1, MqttPacket_TopicNameValid("a", 1, v311));
    ASSERT_EQ(1, MqttPacket_TopicNameValid("sensor/value", 12, v311));
    ASSERT_EQ(1, MqttPacket_TopicNameValid("/", 1, v311));
    /* Wildcards are forbidden in both versions regardless of position. */
    ASSERT_EQ(0, MqttPacket_TopicNameValid("#", 1, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("+", 1, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("sensor/#", 8, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("sensor/+", 8, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("sen+sor", 7, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("sen#sor", 7, v311));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("sensor/#", 8, v5));
    ASSERT_EQ(0, MqttPacket_TopicNameValid("sensor/+", 8, v5));
}

/* MqttEncode_Publish must reject a malformed Topic Name before
 * serializing the packet; the broker rejects on inbound, so silent
 * encoder acceptance produces a packet that strict peers will refuse. */
TEST(encode_publish_empty_topic_rejected)
{
    byte tx_buf[64];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "";
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_publish_wildcard_topic_rejected)
{
    byte tx_buf[64];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = "sensor/#";
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);

    pub.topic_name = "sensor/+";
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* NULL topic_name is API misuse (separate from a malformed wire
 * packet) - surface it as BAD_ARG to match the surrounding NULL-check
 * convention in this function. */
TEST(encode_publish_null_topic_returns_bad_arg)
{
    byte tx_buf[64];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = NULL;
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

#ifdef WOLFMQTT_V5
/* MQTT v5 section 3.3.2.3.4: a zero-length Topic Name is permitted when paired
 * with a Topic Alias property. The encoder must not reject the empty
 * topic on the v5 path; the alias-empty pairing is the application's
 * responsibility. */
TEST(encode_publish_v5_empty_topic_accepted)
{
    byte tx_buf[64];
    MqttPublish pub;
    MqttProp prop;
    int rc;

    /* An empty v5 Topic Name is only valid when a Topic Alias is supplied;
     * the encoder now mirrors the decoder and rejects it otherwise. */
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_TOPIC_ALIAS;
    prop.data_short = 1;
    prop.next = NULL;
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    pub.topic_name = "";
    pub.qos = MQTT_QOS_0;
    pub.props = &prop;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc > 0);
}

TEST(encode_publish_v5_empty_topic_no_alias_rejected)
{
    byte tx_buf[64];
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    pub.topic_name = "";
    pub.qos = MQTT_QOS_0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_TRUE(rc < 0);
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * MqttDecode_Publish
 * ============================================================================ */

TEST(decode_publish_qos0_valid)
{
    /* Fixed header (PUBLISH, QoS 0, remain_len=7), topic "a/b",
     * payload "HI". Using nonzero payload bytes catches a
     * qos>MQTT_QOS_0 -> qos>=MQTT_QOS_0 mutation that would read
     * the first 2 payload bytes as a spurious packet_id. */
    byte buf[] = { 0x30, 7,
                   0x00, 0x03, 'a', '/', 'b',
                   'H', 'I' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_0, pub.qos);
    ASSERT_EQ(0, pub.packet_id);
    ASSERT_EQ(3, pub.topic_name_len);
    ASSERT_EQ(0, XMEMCMP(pub.topic_name, "a/b", 3));
    ASSERT_EQ(2, (int)pub.total_len);
    ASSERT_EQ(2, (int)pub.buffer_len);
    ASSERT_EQ('H', pub.buffer[0]);
    ASSERT_EQ('I', pub.buffer[1]);
}

TEST(decode_publish_qos1_valid)
{
    /* Fixed header (PUBLISH | QoS 1 = 0x32, remain_len=7),
     * topic "t", packet_id=42, payload "xy". */
    byte buf[] = { 0x32, 7,
                   0x00, 0x01, 't',
                   0x00, 0x2A,
                   'x', 'y' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_1, pub.qos);
    ASSERT_EQ(42, pub.packet_id);
    ASSERT_EQ(1, pub.topic_name_len);
    ASSERT_EQ(0, XMEMCMP(pub.topic_name, "t", 1));
    ASSERT_EQ(2, (int)pub.total_len);
    ASSERT_EQ(2, (int)pub.buffer_len);
    ASSERT_EQ('x', pub.buffer[0]);
    ASSERT_EQ('y', pub.buffer[1]);
}

/* Zero-payload PUBLISH is valid per spec; catches a
 * variable_len>remain_len -> variable_len>=remain_len mutation. */
TEST(decode_publish_qos0_zero_payload)
{
    byte buf[] = { 0x30, 3,
                   0x00, 0x01, 'a' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_0, pub.qos);
    ASSERT_EQ(1, pub.topic_name_len);
    ASSERT_EQ(0, (int)pub.total_len);
    ASSERT_EQ(0, (int)pub.buffer_len);
}

/* Fixed header claims remain_len=3, but topic declares length=5
 * (consuming 7 bytes of variable header). After decoding the topic,
 * variable_len (7) exceeds remain_len (3), which must be rejected. */
TEST(decode_publish_malformed_variable_exceeds_remain)
{
    byte buf[] = { 0x30, 3,
                   0x00, 0x05, 'h', 'e', 'l', 'l', 'o' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* [MQTT-1.5.3-2] / [MQTT-4.7.3-2]: a topic name containing U+0000 must be
 * rejected. Without this check, downstream broker logic uses C-string
 * semantics on the stored topic and a publish to "se\0cret" would route
 * to subscribers of "se". */
TEST(decode_publish_rejects_nul_in_topic)
{
    byte buf[] = { 0x30, 10,
                   0x00, 0x07, 's', 'e', 0x00, 'c', 'r', 'e', 't',
                   'X' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-4.7.3-1] PUBLISH Topic Name length 0x0000 is malformed. Wire
 * shape: PUBLISH | QoS 0, remain=3, topic_len=0, single payload byte. */
TEST(decode_publish_empty_topic_rejected)
{
    byte buf[] = { 0x30, 0x03, 0x00, 0x00, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.3.2-2] / [MQTT-4.7.1-1] PUBLISH Topic Names MUST NOT contain
 * wildcards. Wire encodes "sensor/#" / "sensor/+" as the Topic Name. */
TEST(decode_publish_wildcard_hash_topic_rejected)
{
    byte buf[] = {
        0x30, 0x0B,
        0x00, 0x08, 's', 'e', 'n', 's', 'o', 'r', '/', '#',
        'x'
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_publish_wildcard_plus_topic_rejected)
{
    byte buf[] = {
        0x30, 0x0B,
        0x00, 0x08, 's', 'e', 'n', 's', 'o', 'r', '/', '+',
        'x'
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-2] U+0000 forbidden in PUBLISH Topic Name as well - broaden
 * coverage of the new check to a non-CONNECT entry point. */
TEST(decode_publish_topic_contains_u0000_rejected)
{
    /* PUBLISH QoS 0, remain=6, topic "a\0b", payload "x". */
    byte buf[] = {
        0x30, 0x06,
        0x00, 0x03, 'a', 0x00, 'b',
        'x'
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_V5
/* MQTT v5 section 3.3.2.3.4: a zero-length Topic Name is valid at the wire
 * level when paired with a Topic Alias. The decoder accepts it; the client
 * layer decides whether it can resolve the alias. Wire: PUBLISH QoS 0,
 * remain=7, topic_len=0, props_len=3, TOPIC_ALIAS(35)=1, payload "x". */
TEST(decode_publish_v5_empty_topic_with_alias_accepted)
{
    byte buf[] = { 0x30, 0x07, 0x00, 0x00, 0x03, 0x23, 0x00, 0x01, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0, pub.topic_name_len);
    MqttProps_Free(pub.props);
}

/* A non-empty Topic Name paired with a Topic Alias is a valid v5 PUBLISH that
 * establishes or updates the alias mapping; the decoder accepts it at the wire
 * level. Wire: PUBLISH QoS 0, remain=9, topic "ta", props_len=3,
 * TOPIC_ALIAS(35)=1, payload "x". */
TEST(decode_publish_v5_topic_alias_with_topic_accepted)
{
    byte buf[] = { 0x30, 0x09, 0x00, 0x02, 't', 'a', 0x03,
                   0x23, 0x00, 0x01, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(2, pub.topic_name_len);
    ASSERT_TRUE(pub.props != NULL);
    MqttProps_Free(pub.props);
}

/* [MQTT-3.3.2-8] A zero-length Topic Name with no Topic Alias property is a
 * Protocol Error. Wire: PUBLISH QoS 0, remain=4, topic_len=0, props_len=0. */
TEST(decode_publish_v5_empty_topic_no_alias_rejected)
{
    byte buf[] = { 0x30, 0x04, 0x00, 0x00, 0x00, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(pub.props);
}

/* [MQTT-3.8.2.1.2] A Subscription Identifier of 0 is reserved and a Protocol
 * Error. Wire: PUBLISH QoS 0, topic "t", props_len=2, SUBSCRIPTION_ID(11)=0. */
TEST(decode_publish_v5_subscription_id_zero_rejected)
{
    byte buf[] = { 0x30, 0x07, 0x00, 0x01, 't', 0x02, 0x0B, 0x00, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(pub.props);
}

/* [MQTT-3.3.2-7] A Topic Alias of 0 is a Protocol Error. Wire: PUBLISH QoS 0,
 * topic "t", props_len=3, TOPIC_ALIAS(35)=0. */
TEST(decode_publish_v5_topic_alias_zero_rejected)
{
    byte buf[] = { 0x30, 0x08, 0x00, 0x01, 't', 0x03, 0x23, 0x00, 0x00, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(pub.props);
}

/* A Byte property value other than 0 or 1 is a Protocol Error and must be
 * rejected at decode, symmetric with MqttEncode_Props, so a decoded property
 * always re-encodes. Wire: PUBLISH QoS 0, topic "t", props_len=2,
 * PAYLOAD_FORMAT_IND(1)=2. */
TEST(decode_publish_v5_byte_property_out_of_range_rejected)
{
    byte buf[] = { 0x30, 0x07, 0x00, 0x01, 't', 0x02, 0x01, 0x02, 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(pub.props);
}

/* [MQTT-3.3.2-14] A Response Topic is a Topic Name and MUST NOT contain
 * wildcards. Wire: PUBLISH QoS 0, topic "t", props_len=6, RESP_TOPIC(8)="a/#". */
TEST(decode_publish_v5_response_topic_wildcard_rejected)
{
    byte buf[] = { 0x30, 0x0B, 0x00, 0x01, 't', 0x06,
                   0x08, 0x00, 0x03, 'a', '/', '#', 'x' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(pub.props);
}

/* Encode-side counterpart of the test above. [MQTT-3.3.2-14] a Response Topic
 * MUST NOT contain wildcards, so MqttEncode_Props must reject what
 * MqttDecode_Props rejects instead of emitting a property block its own decoder
 * (or a conformant peer) treats as malformed. MqttEncode_Publish maps any
 * property-encode failure to the generic MQTT_CODE_ERROR_PROPERTY, so the wire
 * packet is refused rather than serialized. */
TEST(encode_publish_v5_response_topic_wildcard_rejected)
{
    byte tx_buf[64];
    MqttPublish pub;
    MqttProp* prop;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    pub.topic_name = "t";
    pub.qos = MQTT_QOS_0;

    prop = MqttProps_Add(&pub.props);
    ASSERT_TRUE(prop != NULL);
    prop->type = MQTT_PROP_RESP_TOPIC;
    prop->data_str.str = (char*)"a/#";
    prop->data_str.len = 3;

    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    MqttProps_Free(pub.props);
}

/* [MQTT-4.7.3-1] A Response Topic is a Topic Name, so it is at least one
 * character long; the empty-name Topic Alias exception applies only to the
 * PUBLISH Topic Name. Decode wire: PUBLISH QoS 0, Remaining Length 7, topic
 * "t", Properties length 3 holding Response Topic (0x08) of length 0. */
TEST(publish_v5_empty_response_topic_rejected)
{
    byte buf[] = { 0x30, 0x07, 0x00, 0x01, 't', 0x03, 0x08, 0x00, 0x00 };
    byte tx_buf[64];
    MqttPublish pub;
    MqttProp* prop;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(pub.props);

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    pub.topic_name = "t";
    pub.qos = MQTT_QOS_0;
    prop = MqttProps_Add(&pub.props);
    ASSERT_TRUE(prop != NULL);
    prop->type = MQTT_PROP_RESP_TOPIC;
    prop->data_str.str = (char*)"";
    prop->data_str.len = 0;
    rc = MqttEncode_Publish(tx_buf, (int)sizeof(tx_buf), &pub, 0);
    MqttProps_Free(pub.props);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
}

/* MqttProps_FindType is public API: it must return the first property of the
 * requested type, NULL when the list has none, and NULL for an empty list. */
TEST(props_find_type)
{
    MqttProp* head = NULL;
    MqttProp* first;
    MqttProp* second;
    MqttProp* third;

    ASSERT_NULL(MqttProps_FindType(NULL, MQTT_PROP_USER_PROP));

    first = MqttProps_Add(&head);
    ASSERT_TRUE(first != NULL);
    first->type = MQTT_PROP_CONTENT_TYPE;
    second = MqttProps_Add(&head);
    ASSERT_TRUE(second != NULL);
    second->type = MQTT_PROP_USER_PROP;
    third = MqttProps_Add(&head);
    ASSERT_TRUE(third != NULL);
    third->type = MQTT_PROP_USER_PROP;

    ASSERT_TRUE(MqttProps_FindType(head, MQTT_PROP_CONTENT_TYPE) == first);
    /* The first match wins when a type repeats. */
    ASSERT_TRUE(MqttProps_FindType(head, MQTT_PROP_USER_PROP) == second);
    ASSERT_NULL(MqttProps_FindType(head, MQTT_PROP_RESP_TOPIC));

    MqttProps_Free(head);
}

#ifndef WOLFMQTT_DYN_PROP
/* A released property returns to the process-lifetime static pool. Clearing
 * only the type leaves the previous owner's pointers, lengths and values (for
 * example v5 Authentication Data) in the slot until it is reused, so the
 * whole record must be wiped on release. */
TEST(props_free_wipes_static_pool_record)
{
    static byte auth_data[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    static const byte zero[sizeof(MqttProp)] = { 0 };
    MqttProp* head = NULL;
    MqttProp* first;
    MqttProp* second;

    first = MqttProps_Add(&head);
    ASSERT_NOT_NULL(first);
    first->type = MQTT_PROP_AUTH_DATA;
    first->data_bin.data = auth_data;
    first->data_bin.len = (word16)sizeof(auth_data);
    second = MqttProps_Add(&head);
    ASSERT_NOT_NULL(second);
    second->type = MQTT_PROP_SESSION_EXPIRY_INTERVAL;
    second->data_int = 0x12345678;

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttProps_Free(head));

    /* Pool slots stay addressable after release */
    ASSERT_MEM_EQ(zero, first, sizeof(MqttProp));
    ASSERT_MEM_EQ(zero, second, sizeof(MqttProp));
}
#endif

/* A single message may not carry more than the internal
 * MQTT_MAX_PROPS (default 30) properties; otherwise a peer can saturate the
 * shared property pool. 40 User Property entries exceeds that cap. The cap
 * returns MQTT_CODE_ERROR_PROPERTY, distinct from the MQTT_CODE_ERROR_MEMORY a
 * pool-exhaustion would have produced before the fix. */
TEST(decode_publish_v5_property_count_capped)
{
    byte buf[300];
    MqttPublish pub;
    int rc, i, pos;
    /* 40 User Property entries, 7 bytes each (k=v). */
    word32 nprops = 40;
    word32 props_len = nprops * 7;
    word32 remain = 3 + 2 + props_len; /* topic(3) + props_vbi(2) + props */

    pos = 0;
    buf[pos++] = 0x30;                              /* PUBLISH QoS 0 */
    buf[pos++] = (byte)((remain & 0x7F) | 0x80);    /* remain VBI low */
    buf[pos++] = (byte)(remain >> 7);               /* remain VBI high */
    buf[pos++] = 0x00; buf[pos++] = 0x01; buf[pos++] = 't'; /* topic "t" */
    buf[pos++] = (byte)((props_len & 0x7F) | 0x80); /* props_len VBI low */
    buf[pos++] = (byte)(props_len >> 7);            /* props_len VBI high */
    for (i = 0; i < (int)nprops; i++) {
        buf[pos++] = 0x26;                          /* User Property */
        buf[pos++] = 0x00; buf[pos++] = 0x01; buf[pos++] = 'k';
        buf[pos++] = 0x00; buf[pos++] = 0x01; buf[pos++] = 'v';
    }

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, pos, &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(pub.props);
}

/* [MQTT v5 2.2.2.2] A singleton property (here TOPIC_ALIAS) appearing twice is
 * a Protocol Error. Wire: PUBLISH QoS 0, topic "t", props_len=6, two
 * TOPIC_ALIAS(35)=1 entries. */
TEST(decode_publish_v5_duplicate_singleton_prop_rejected)
{
    byte buf[] = { 0x30, 0x0A, 0x00, 0x01, 't', 0x06,
                   0x23, 0x00, 0x01, 0x23, 0x00, 0x01 };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(pub.props);
}

/* A late OUT_OF_BUFFER return (variable_len > remain_len) reached after the v5
 * property block was already decoded must release and NULL publish->props so a
 * caller cannot leak the property list. Wire: PUBLISH QoS 0 with remain_len=4
 * but topic "t" plus a PAYLOAD_FORMAT_INDICATOR property make variable_len=6;
 * the over-length buffer lets decoding reach the length-consistency check. */
TEST(decode_publish_v5_props_freed_on_short_remain_len)
{
    byte buf[] = { 0x30, 0x04, 0x00, 0x01, 't', 0x02, 0x01, 0x00 };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_NULL(pub.props);
}
#endif /* WOLFMQTT_V5 */

/* [MQTT-2.3.1-1] PUBLISH with QoS > 0 must carry a non-zero Packet
 * Identifier. The encoder rejects packet_id=0 already; this guards the
 * symmetric decode-side check so a peer cannot smuggle in a malformed
 * packet that downstream logic would treat as an absent / unset id. */
TEST(decode_publish_qos1_packet_id_zero_rejected)
{
    /* PUBLISH | QoS 1 = 0x32, remain_len=7, topic "t", packet_id=0, "xy" */
    byte buf[] = { 0x32, 7,
                   0x00, 0x01, 't',
                   0x00, 0x00,
                   'x', 'y' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(decode_publish_qos2_packet_id_zero_rejected)
{
    /* PUBLISH | QoS 2 = 0x34, remain_len=7, topic "t", packet_id=0, "xy" */
    byte buf[] = { 0x34, 7,
                   0x00, 0x01, 't',
                   0x00, 0x00,
                   'x', 'y' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

/* QoS 2 with non-zero Packet Identifier is the matching positive case so a
 * future regression that turns the zero check into "always reject" would
 * trip here as well as in decode_publish_qos1_valid. */
TEST(decode_publish_qos2_packet_id_one_valid)
{
    byte buf[] = { 0x34, 7,
                   0x00, 0x01, 't',
                   0x00, 0x01,
                   'x', 'y' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_2, pub.qos);
    ASSERT_EQ(1, pub.packet_id);
}


#ifdef WOLFMQTT_V5
/* Hand-validated MQTT v5 PUBLISH packet (independent oracle, not produced by
 * MqttEncode_Publish) so encode and decode cannot hide a shared bug:
 *   fixed header:     0x30 (PUBLISH, QoS 0), remain_len = 21
 *   topic:            "a/b"             (2-byte len + 3 bytes)
 *   props length:     0x0D (13)
 *   property:         0x03 CONTENT_TYPE, 2-byte len 0x000A, "text/plain"
 *   payload:          "HI"
 */
TEST(decode_publish_v5_content_type_property)
{
    byte buf[] = {
        0x30, 21,
        0x00, 0x03, 'a', '/', 'b',
        0x0D,
        0x03, 0x00, 0x0A,
        't', 'e', 'x', 't', '/', 'p', 'l', 'a', 'i', 'n',
        'H', 'I'
    };
    MqttPublish pub;
    MqttProp* prop;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_0, pub.qos);
    ASSERT_EQ(0, pub.packet_id);
    ASSERT_EQ(3, pub.topic_name_len);
    ASSERT_EQ(0, XMEMCMP(pub.topic_name, "a/b", 3));
    ASSERT_EQ(2, (int)pub.total_len);

    for (prop = pub.props; prop != NULL; prop = prop->next) {
        if (prop->type == MQTT_PROP_CONTENT_TYPE)
            break;
    }
    ASSERT_TRUE(prop != NULL);
    ASSERT_EQ(MQTT_PROP_CONTENT_TYPE, prop->type);
    ASSERT_EQ(10, (int)prop->data_str.len);
    ASSERT_EQ(0, XMEMCMP(prop->data_str.str, "text/plain", 10));

    MqttProps_Free(pub.props);
}

/* [MQTT-1.5.4-2]: an embedded NUL in a v5 STRING property must be
 * rejected. Uses a PUBLISH packet with a Content Type property whose
 * value contains 0x00. MqttDecode_Props propagates MALFORMED_DATA from
 * MqttDecode_String distinctly from generic MQTT_CODE_ERROR_PROPERTY. */
TEST(decode_publish_v5_rejects_nul_in_string_property)
{
    /* Wire: PUBLISH QoS 0, remain_len=13, topic "a/b", props_len=7,
     *       prop 0x03 CONTENT_TYPE, str_len=4, "t\0xt". No payload. */
    byte buf[] = {
        0x30, 13,
        0x00, 0x03, 'a', '/', 'b',
        0x07,
        0x03, 0x00, 0x04, 't', 0x00, 'x', 't'
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    MqttProps_Free(pub.props);
}

/* STRING_PAIR (USER_PROPERTY) NUL rejection - first string of pair. The
 * MqttDecode_Props path runs MqttDecode_String twice for STRING_PAIR;
 * this pins coverage on the first sub-decode propagating MALFORMED_DATA. */
TEST(decode_publish_v5_rejects_nul_in_user_prop_key)
{
    /* Wire: PUBLISH QoS 0, remain_len=14, topic "a/b", props_len=8,
     *       prop 0x26 USER_PROPERTY, key_len=2 "k\0", val_len=1 "v". */
    byte buf[] = {
        0x30, 14,
        0x00, 0x03, 'a', '/', 'b',
        0x08,
        0x26, 0x00, 0x02, 'k', 0x00,
              0x00, 0x01, 'v'
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    MqttProps_Free(pub.props);
}

/* STRING_PAIR (USER_PROPERTY) NUL rejection - second string of pair.
 * Pins coverage on the second sub-decode propagating MALFORMED_DATA. */
TEST(decode_publish_v5_rejects_nul_in_user_prop_value)
{
    /* Wire: PUBLISH QoS 0, remain_len=14, topic "a/b", props_len=8,
     *       prop 0x26 USER_PROPERTY, key_len=1 "k", val_len=2 "v\0". */
    byte buf[] = {
        0x30, 14,
        0x00, 0x03, 'a', '/', 'b',
        0x08,
        0x26, 0x00, 0x01, 'k',
              0x00, 0x02, 'v', 0x00
    };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    MqttProps_Free(pub.props);
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * MqttDecode_ConnectAck
 * ============================================================================ */

TEST(decode_connack_valid)
{
    byte buf[4];
    MqttConnectAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    buf[1] = 2;
    buf[2] = 0;
    buf[3] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, 4, &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0, ack.return_code);
}

TEST(decode_connack_malformed_remain_len_zero)
{
    byte buf[2];
    MqttConnectAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    buf[1] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, 2, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_connack_malformed_remain_len_one)
{
    byte buf[3];
    MqttConnectAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    buf[1] = 1;
    buf[2] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, 3, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Single-byte buffer carries only the type byte — no Remaining Length VBI
 * byte is present. The fixed-header decoder must reject this rather than
 * deref header->len (which points one past the only valid byte). */
TEST(decode_connack_truncated_one_byte_buffer)
{
    byte buf[1];
    MqttConnectAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* Fixed header claims remain_len=2 but the caller-supplied buffer does
 * not actually contain both variable-header bytes; MqttDecode_ConnectAck
 * must reject this rather than read flags/return_code past the buffer end. */
TEST(decode_connack_truncated_no_var_header)
{
    byte buf[2];
    MqttConnectAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    buf[1] = 2;  /* remain_len claims 2 bytes follow, but none are present */
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(decode_connack_truncated_partial_var_header)
{
    byte buf[3];
    MqttConnectAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    buf[1] = 2;  /* remain_len=2 but only 1 var-header byte present */
    buf[2] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* MQTT 3.1.1 section 3.2.1 fixes the CONNACK Remaining Length at 2 and
 * section 3.2.3 states "The CONNACK Packet has no payload". A CONNACK
 * carrying a third byte is a protocol violation the receiver must reject so
 * it closes the Network Connection per [MQTT-4.8.0-1].
 *
 * Wire layout, hand-built from section 3.2:
 *   0x20        fixed header, type 2 (CONNACK), reserved flags 0
 *   0x03        Remaining Length = 3 (must be 2)
 *   0x00        Connect Acknowledge Flags, Session Present = 0
 *   0x00        Connect Return Code, 0 = Connection Accepted
 *   0xFF        extra byte the spec does not allow
 */
TEST(decode_connack_v311_extra_payload_rejected)
{
    byte buf[] = { 0x20, 0x03, 0x00, 0x00, 0xFF };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Positive control for the same gate: the identical prefix with the correct
 * Remaining Length of 2 must still decode. Pins the check to the length
 * rather than to the presence of trailing bytes in the caller's buffer. */
TEST(decode_connack_v311_exact_remain_len_accepted)
{
    byte buf[] = { 0x20, 0x02, 0x00, 0x00 };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(4, rc);
    ASSERT_EQ(0, ack.flags);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_ACCEPTED, ack.return_code);
}

#ifdef WOLFMQTT_V5
/* MQTT 5.0 section 3.2.2.1 appends a Properties block to the CONNACK variable
 * header, so a v5 session must still accept Remaining Length > 2. Pins the v5
 * arm of the gate so the v3.1.1 exact-length rule cannot regress onto v5 -
 * the wire is remain_len = 3 = flags + reason code + props_len(0). */
TEST(decode_connack_v5_longer_remain_len_accepted)
{
    byte buf[] = { 0x20, 0x03, 0x00, MQTT_REASON_SUCCESS, 0x00 };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(5, rc);
    MqttProps_Free(ack.props);
}
#endif /* WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* The strict v3.1.1 length rule keys off connect_ack->protocol_level, which
 * MqttConnectAck otherwise only carries as output. A caller that hands in a
 * zeroed struct is therefore treated as v3.1.1, so a v5-shaped CONNACK is
 * rejected as malformed. Pin that contract: the in-tree client always sets
 * protocol_level first (src/mqtt_client.c), and an external caller decoding a
 * v5 CONNACK must do the same. */
TEST(decode_connack_v5_shape_without_protocol_level_rejected)
{
    byte buf[] = { 0x20, 0x03, 0x00, MQTT_REASON_SUCCESS, 0x00 };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ASSERT_EQ(0, (int)ack.protocol_level);
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);

    /* Same bytes, protocol level supplied: accepted. */
    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(5, rc);
    MqttProps_Free(ack.props);
}
#endif /* WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* MQTT 5.0 section 3.2.2.3: the Property Length belongs to this CONNACK,
 * so bytes after its declared Remaining Length cannot satisfy the property
 * block. The trailing bytes form a valid Maximum QoS property deliberately. */
TEST(decode_connack_v5_props_cannot_cross_packet_end)
{
    byte buf[] = {
        0x20, 0x03, 0x00, MQTT_REASON_SUCCESS, 0x02,
        MQTT_PROP_MAX_QOS, MQTT_QOS_1
    };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);

    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_NULL(ack.props);
}

/* MQTT 5.0 section 3.2.2 requires the Remaining Length to contain exactly
 * the flags, Reason Code, Property Length, and declared Properties. */
TEST(decode_connack_v5_rejects_bytes_after_property_block)
{
    byte buf[] = {
        0x20, 0x05, 0x00, MQTT_REASON_SUCCESS, 0x00,
        MQTT_PROP_MAX_QOS, MQTT_QOS_1
    };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(ack.props);
}
#endif /* WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* MQTT 5.0 sections 3.4.2 to 3.7.2: a PUBACK, PUBREC, PUBREL or PUBCOMP has
 * no payload, so Packet Identifier, Reason Code, Property Length and
 * Properties must consume the Remaining Length exactly. */
TEST(decode_puback_v5_rejects_bytes_after_property_block)
{
    /* Remaining Length 5: packet_id 0x0001, Reason 0x00, Property Length 0,
     * then one trailing byte. */
    byte buf[] = { 0x40, 0x05, 0x00, 0x01, MQTT_REASON_SUCCESS, 0x00, 0xFF };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(resp.props);
}

/* The Property Length belongs to this PUBACK; bytes after its Remaining
 * Length cannot satisfy it. The trailing bytes form a valid empty Reason
 * String property deliberately. */
TEST(decode_puback_v5_props_cannot_cross_packet_end)
{
    byte buf[] = {
        0x40, 0x04, 0x00, 0x01, MQTT_REASON_SUCCESS, 0x03,
        MQTT_PROP_REASON_STR, 0x00, 0x00
    };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);

    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_NULL(resp.props);
}

/* MQTT 5.0 section 3.14.3: DISCONNECT has no payload. */
TEST(decode_disconnect_v5_rejects_bytes_after_property_block)
{
    /* Remaining Length 3: Reason 0x00, Property Length 0, one trailing
     * byte. */
    byte buf[] = { 0xE0, 0x03, MQTT_REASON_SUCCESS, 0x00, 0xFF };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(disc.props);
}

TEST(decode_disconnect_v5_props_cannot_cross_packet_end)
{
    byte buf[] = {
        0xE0, 0x02, MQTT_REASON_SUCCESS, 0x03,
        MQTT_PROP_REASON_STR, 0x00, 0x00
    };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);

    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_NULL(disc.props);
}

/* MQTT 5.0 section 3.15.3: AUTH has no payload. */
TEST(decode_auth_v5_rejects_bytes_after_property_block)
{
    /* Remaining Length 7: Reason 0x18 (Continue authentication), Property
     * Length 4, Authentication Method "x", one trailing byte. */
    byte buf[] = {
        0xF0, 0x07, MQTT_REASON_CONT_AUTH, 0x04,
        MQTT_PROP_AUTH_METHOD, 0x00, 0x01, 'x',
        0xFF
    };
    MqttAuth auth;
    int rc;

    XMEMSET(&auth, 0, sizeof(auth));

    rc = MqttDecode_Auth(buf, (int)sizeof(buf), &auth);

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(auth.props);
}

TEST(decode_auth_v5_props_cannot_cross_packet_end)
{
    byte buf[] = {
        0xF0, 0x02, MQTT_REASON_CONT_AUTH, 0x04,
        MQTT_PROP_AUTH_METHOD, 0x00, 0x01, 'x'
    };
    MqttAuth auth;
    int rc;

    XMEMSET(&auth, 0, sizeof(auth));

    rc = MqttDecode_Auth(buf, (int)sizeof(buf), &auth);

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(auth.props);
}

/* MQTT 5.0 section 3.15.2.2.2: it is a Protocol Error to omit the
 * Authentication Method from an AUTH packet's properties. */
TEST(decode_auth_v5_missing_auth_method_rejected)
{
    /* Remaining Length 6: Reason 0x18 (Continue authentication), Property
     * Length 4, Reason String (0x1F) "r", no Authentication Method. */
    byte cont[] = {
        0xF0, 0x06, MQTT_REASON_CONT_AUTH, 0x04,
        MQTT_PROP_REASON_STR, 0x00, 0x01, 'r'
    };
    /* Same properties with Reason 0x00 (Success): the long form carries a
     * property block, so the Authentication Method is still required. */
    byte success[] = {
        0xF0, 0x06, MQTT_REASON_SUCCESS, 0x04,
        MQTT_PROP_REASON_STR, 0x00, 0x01, 'r'
    };
    MqttAuth auth;
    int rc;

    XMEMSET(&auth, 0, sizeof(auth));
    rc = MqttDecode_Auth(cont, (int)sizeof(cont), &auth);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(auth.props);

    XMEMSET(&auth, 0, sizeof(auth));
    rc = MqttDecode_Auth(success, (int)sizeof(success), &auth);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(auth.props);
}
#endif /* WOLFMQTT_V5 */

/* [MQTT-3.2.2-1] / [MQTT-3.2.2-4] CONNACK Flags receive-side validation.
 *
 * The Connect Acknowledge Flags byte has only bit 0 (Session Present)
 * defined; bits 7-1 are reserved and MUST be 0. Additionally, a non-zero
 * return code (refusal) MUST come back with Session Present = 0. The
 * decoder must reject violations so the client closes the connection
 * per [MQTT-4.8.0-1].
 *
 * Helper: build a 4-byte v3.1.1 CONNACK with the given flags+return_code
 * and ask MqttDecode_ConnectAck what it returns. */
static int decode_connack_flags(byte flags, byte return_code)
{
    byte buf[4];
    MqttConnectAck ack;
    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_CONNECT_ACK);
    buf[1] = 2;
    buf[2] = flags;
    buf[3] = return_code;
    XMEMSET(&ack, 0, sizeof(ack));
    return MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
}

TEST(decode_connack_flags_session_present_accepted)
{
    /* SP=1 with return_code=0 is the canonical resumed-session case. */
    int rc = decode_connack_flags(0x01, MQTT_CONNECT_ACK_CODE_ACCEPTED);
    ASSERT_TRUE(rc > 0);
}

TEST(decode_connack_flags_no_session_accepted)
{
    int rc = decode_connack_flags(0x00, MQTT_CONNECT_ACK_CODE_ACCEPTED);
    ASSERT_TRUE(rc > 0);
}

TEST(decode_connack_flags_reserved_bit_1_rejected)
{
    /* 0x02: bit 1 set (reserved). */
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0x02, MQTT_CONNECT_ACK_CODE_ACCEPTED));
}

TEST(decode_connack_flags_reserved_bit_7_rejected)
{
    /* 0x80: bit 7 set (reserved). */
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0x80, MQTT_CONNECT_ACK_CODE_ACCEPTED));
}

TEST(decode_connack_flags_all_reserved_rejected)
{
    /* 0xFE: bits 7-1 all set, SP=0. */
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0xFE, MQTT_CONNECT_ACK_CODE_ACCEPTED));
}

TEST(decode_connack_flags_all_bits_rejected)
{
    /* 0xFF: bits 7-1 set + SP=1. Reserved-bit check fires first. */
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0xFF, MQTT_CONNECT_ACK_CODE_ACCEPTED));
}

TEST(decode_connack_refused_with_session_present_rejected)
{
    /* [MQTT-3.2.2-4]: refused CONNACK MUST have SP=0. flags=0x01 with a
     * non-zero return code is malformed. */
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0x01, MQTT_CONNECT_ACK_CODE_REFUSED_PROTO));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0x01, MQTT_CONNECT_ACK_CODE_REFUSED_ID));
}

TEST(decode_connack_refused_without_session_present_accepted)
{
    /* Refusal with SP=0 is the legal shape. */
    int rc = decode_connack_flags(0x00, MQTT_CONNECT_ACK_CODE_REFUSED_PROTO);
    ASSERT_TRUE(rc > 0);
}

/* MQTT 3.1.1 section 3.2.2.3 assigns return codes 0-5 and reserves 6-255, so
 * a CONNACK carrying a reserved code is a protocol violation, not an
 * ordinary refusal. */
TEST(decode_connack_v311_reserved_return_code_rejected)
{
    ASSERT_TRUE(decode_connack_flags(0x00,
        MQTT_CONNECT_ACK_CODE_REFUSED_NOT_AUTH) > 0); /* 0x05, last assigned */
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0x00, 0x06));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA,
        decode_connack_flags(0x00, 0xFF));
}

#ifdef WOLFMQTT_V5
/* MQTT 5.0 section 3.2.2.2 lists the CONNACK Reason Codes; 0x01 is not one
 * of them. Wire: CONNACK, Remaining Length 3, flags 0, reason 0x01,
 * Property Length 0. */
TEST(decode_connack_v5_unassigned_reason_code_rejected)
{
    byte buf[] = { 0x20, 0x03, 0x00, 0x01, 0x00 };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(ack.props);
}

/* [MQTT-3.1.2-2] A v3.1.1-only server answers a level 5 CONNECT with the
 * two-byte v3.1.1 CONNACK refusing the protocol level. A v5 client must read
 * it as that refusal. Wire (MQTT 3.1.1 section 3.2): 0x20 CONNACK, Remaining
 * Length 2, Connect Acknowledge Flags 0x00, return code 0x01. Every other
 * two-byte CONNACK still lacks the v5 Property Length and stays rejected. */
TEST(decode_connack_v5_accepts_v311_protocol_level_refusal)
{
    byte refusal[] = { 0x20, 0x02, 0x00, 0x01 };
    byte accepted[] = { 0x20, 0x02, 0x00, 0x00 };
    byte not_auth[] = { 0x20, 0x02, 0x00, 0x05 };
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_ConnectAck(refusal, (int)sizeof(refusal), &ack);
    ASSERT_EQ((int)sizeof(refusal), rc);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_REFUSED_PROTO, ack.return_code);
    ASSERT_EQ(0, ack.flags);
    ASSERT_NULL(ack.props);

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_ConnectAck(accepted, (int)sizeof(accepted), &ack);
    ASSERT_TRUE(rc < 0);

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_ConnectAck(not_auth, (int)sizeof(not_auth), &ack);
    ASSERT_TRUE(rc < 0);
}
#endif

#ifdef WOLFMQTT_BROKER
/* [MQTT-3.2.2-4] Session Present must be zero when a connection is refused.
 * The encoder must not produce a CONNACK that the matching decoder rejects. */
TEST(encode_connack_refused_with_session_present_rejected)
{
    byte buf[16];
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    XMEMSET(buf, 0xA5, sizeof(buf));
    ack.flags = 1;
    ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_PROTO;
#ifdef WOLFMQTT_V5
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    rc = MqttEncode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0xA5, buf[0]);

#ifdef WOLFMQTT_V5
    XMEMSET(buf, 0xA5, sizeof(buf));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    ack.return_code = MQTT_REASON_NOT_AUTHORIZED;
    rc = MqttEncode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0xA5, buf[0]);
#endif
}
#endif /* WOLFMQTT_BROKER */

#if defined(WOLFMQTT_BROKER) && defined(WOLFMQTT_V5)
/* MQTT v3.1.1 section 3.2.2.3 permits only return codes 0x00-0x05, while
 * MQTT 5.0 section 3.2.2.2 uses the version-specific Reason Code table. */
TEST(encode_connack_rejects_version_invalid_reason_codes)
{
    byte buf[16];
    MqttConnectAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    XMEMSET(buf, 0xA5, sizeof(buf));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    ack.return_code = MQTT_REASON_UNSPECIFIED_ERR;
    rc = MqttEncode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0xA5, buf[0]);

    XMEMSET(buf, 0xA5, sizeof(buf));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    ack.return_code = MQTT_REASON_GRANTED_QOS_1;
    rc = MqttEncode_ConnectAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0xA5, buf[0]);
}
#endif /* WOLFMQTT_BROKER && WOLFMQTT_V5 */

/* ============================================================================
 * MqttEncode_Subscribe
 * ============================================================================ */

TEST(encode_subscribe_packet_id_zero)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 0;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(encode_subscribe_valid)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-3.8.1-1] SUBSCRIBE fixed header flags must be 0b0010 (reserved).
 * Verifies the QoS branch in MqttEncode_FixedHeader fires even for non-
 * PUBLISH packets. */
TEST(encode_subscribe_fixed_header_flags)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_PACKET_TYPE_SUBSCRIBE,
              MQTT_PACKET_TYPE_GET(tx_buf[0]));
    ASSERT_EQ(0x2, (int)MQTT_PACKET_FLAGS_GET(tx_buf[0]));
}

/* [MQTT-3.8.3-1] Payload options byte bits 0-1 carry QoS. Remaining bits
 * carry v5-only No Local (bit 2), Retain As Published (bit 3), and Retain
 * Handling (bits 4-5); bits 6-7 are reserved. The encoded options byte is
 * the last byte of a single-topic SUBSCRIBE packet. */
TEST(encode_subscribe_options_byte_qos0)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0x00, tx_buf[rc - 1]);
}

TEST(encode_subscribe_options_byte_qos1)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_1;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0x01, tx_buf[rc - 1]);
}

TEST(encode_subscribe_options_byte_qos2)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_2;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0x02, tx_buf[rc - 1]);
}

#ifdef WOLFMQTT_V5
/* The v5 option bits (bits 2-5) are reserved on a v3.1.1 SUBSCRIBE and MUST
 * be 0. With protocol_level < 5 the encoder must ignore sub_options and emit
 * a QoS-only options byte. */
TEST(encode_subscribe_v311_ignores_sub_options)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_1;
    /* Request every v5 option bit; a v3.1.1 encode must drop them all. */
    topic.sub_options = MQTT_SUBSCRIBE_NO_LOCAL |
                        MQTT_SUBSCRIBE_RETAIN_AS_PUBLISHED |
                        MQTT_SUBSCRIBE_RETAIN_HANDLING_2;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    /* Options byte is the last byte: QoS 1 only, no v5 option bits. */
    ASSERT_EQ(0x01, tx_buf[rc - 1]);
}

/* Retain Handling = 3 is reserved [MQTT v5 3.8.3.1] and the decoder rejects
 * it, so the encoder must refuse it too rather than emit a packet its own
 * decoder would reject. */
TEST(encode_subscribe_v5_retain_handling_3_rejected)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_1;
    /* Bits 4-5 both set is Retain Handling = 3 (reserved). */
    topic.sub_options = MQTT_SUBSCRIBE_RETAIN_HANDLING_1 |
                        MQTT_SUBSCRIBE_RETAIN_HANDLING_2;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Bits 6-7 are reserved [MQTT v5 3.8.3.1]; sub_options should only hold bits
 * 2-5, so any bit outside that mask must be refused by the encoder. */
TEST(encode_subscribe_v5_reserved_sub_options_bit_rejected)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_1;
    topic.sub_options = 0x40; /* reserved bit 6 */
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_V5 */

/* A topic_filter with strlen > 65535 must be rejected with a negative
 * return. Guards the unchecked tx_payload += MqttEncode_String(...) in the
 * SUBSCRIBE payload loop. */
TEST(encode_subscribe_topic_filter_oversized_rejected)
{
    const int str_len = 0x10000; /* one byte past MQTT UTF-8 limit */
    const int buf_len = str_len + 64;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *filter = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    if (tx_buf == NULL || filter == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(filter);
        FAIL("allocation failed");
    }
    XMEMSET(filter, 'A', str_len);
    filter[str_len] = '\0';

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = filter;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, buf_len, &sub);

    WOLFMQTT_FREE(filter);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* when multiple topics are supplied and a later one is oversized,
 * the encoder must still reject - the length-validation loop covers every
 * entry, not just the first. */
TEST(encode_subscribe_topic_filter_oversized_second_rejected)
{
    const int str_len = 0x10000;
    const int buf_len = str_len + 128;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *filter = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttSubscribe sub;
    MqttTopic topics[2];
    int rc;

    if (tx_buf == NULL || filter == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(filter);
        FAIL("allocation failed");
    }
    XMEMSET(filter, 'B', str_len);
    filter[str_len] = '\0';

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "ok/topic";
    topics[1].topic_filter = filter;
    sub.topics = topics;
    sub.topic_count = 2;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, buf_len, &sub);

    WOLFMQTT_FREE(filter);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* [MQTT-3.8.1-1] SUBSCRIBE fixed header reserved flags MUST equal 0b0010,
 * which encodes QoS 1. Verifies the QoS 1 bit directly via
 * MQTT_PACKET_FLAGS_GET_QOS so a mutation of MQTT_QOS_1 to MQTT_QOS_0 in
 * MqttEncode_Subscribe's call to MqttEncode_FixedHeader is detected. */
TEST(encode_subscribe_has_qos1_flag)
{
    byte tx_buf[256];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_1, MQTT_PACKET_FLAGS_GET_QOS(tx_buf[0]));
}

/* ============================================================================
 * MqttEncode_Unsubscribe
 * ============================================================================ */

TEST(encode_unsubscribe_packet_id_zero)
{
    byte tx_buf[256];
    MqttUnsubscribe unsub;
    MqttTopic topic;
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    unsub.topics = &topic;
    unsub.topic_count = 1;
    unsub.packet_id = 0;
    rc = MqttEncode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

TEST(encode_unsubscribe_valid)
{
    byte tx_buf[256];
    MqttUnsubscribe unsub;
    MqttTopic topic;
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    unsub.topics = &topic;
    unsub.topic_count = 1;
    unsub.packet_id = 1;
    rc = MqttEncode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsub);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-3.10.1-1] UNSUBSCRIBE fixed header flags must be 0b0010. */
TEST(encode_unsubscribe_fixed_header_flags)
{
    byte tx_buf[256];
    MqttUnsubscribe unsub;
    MqttTopic topic;
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    unsub.topics = &topic;
    unsub.topic_count = 1;
    unsub.packet_id = 1;
    rc = MqttEncode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_PACKET_TYPE_UNSUBSCRIBE,
              MQTT_PACKET_TYPE_GET(tx_buf[0]));
    ASSERT_EQ(0x2, (int)MQTT_PACKET_FLAGS_GET(tx_buf[0]));
}

/* topic_filter with strlen > 65535 must be rejected with a negative
 * return. Guards the unchecked tx_payload += MqttEncode_String(...) in the
 * UNSUBSCRIBE payload loop. */
TEST(encode_unsubscribe_topic_filter_oversized_rejected)
{
    const int str_len = 0x10000; /* one byte past MQTT UTF-8 limit */
    const int buf_len = str_len + 64;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *filter = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttUnsubscribe unsub;
    MqttTopic topic;
    int rc;

    if (tx_buf == NULL || filter == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(filter);
        FAIL("allocation failed");
    }
    XMEMSET(filter, 'A', str_len);
    filter[str_len] = '\0';

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = filter;
    unsub.topics = &topic;
    unsub.topic_count = 1;
    unsub.packet_id = 1;
    rc = MqttEncode_Unsubscribe(tx_buf, buf_len, &unsub);

    WOLFMQTT_FREE(filter);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* when multiple topics are supplied and a later one is oversized,
 * the encoder must still reject - the length-validation loop covers every
 * entry, not just the first. */
TEST(encode_unsubscribe_topic_filter_oversized_second_rejected)
{
    const int str_len = 0x10000;
    const int buf_len = str_len + 128;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *filter = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttUnsubscribe unsub;
    MqttTopic topics[2];
    int rc;

    if (tx_buf == NULL || filter == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(filter);
        FAIL("allocation failed");
    }
    XMEMSET(filter, 'B', str_len);
    filter[str_len] = '\0';

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "ok/topic";
    topics[1].topic_filter = filter;
    unsub.topics = topics;
    unsub.topic_count = 2;
    unsub.packet_id = 1;
    rc = MqttEncode_Unsubscribe(tx_buf, buf_len, &unsub);

    WOLFMQTT_FREE(filter);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* [MQTT-3.10.1-1] UNSUBSCRIBE fixed header reserved flags MUST equal 0b0010,
 * which encodes QoS 1. Verifies the QoS 1 bit directly via
 * MQTT_PACKET_FLAGS_GET_QOS so a mutation of MQTT_QOS_1 to MQTT_QOS_0 in
 * MqttEncode_Unsubscribe's call to MqttEncode_FixedHeader is detected. */
TEST(encode_unsubscribe_has_qos1_flag)
{
    byte tx_buf[256];
    MqttUnsubscribe unsub;
    MqttTopic topic;
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    unsub.topics = &topic;
    unsub.topic_count = 1;
    unsub.packet_id = 1;
    rc = MqttEncode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_QOS_1, MQTT_PACKET_FLAGS_GET_QOS(tx_buf[0]));
}

/* ============================================================================
 * MqttEncode_Connect
 * ============================================================================ */

/* [MQTT-3.1.2-22] Password must not be present without username */
TEST(encode_connect_password_without_username)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    conn.username = NULL;
    conn.password = "secret";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(encode_connect_default_password_without_username)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.password = "secret";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
#ifdef WOLFMQTT_V5
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_CONNECT_PROTOCOL_LEVEL_5, conn.protocol_level);
#else
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CONNECT_PROTOCOL_LEVEL_4, conn.protocol_level);
#endif
}

/* [MQTT-3.1.3-7] "If the Client supplies a zero-byte ClientId, the Client MUST
 * also set CleanSession to 1." A conforming Server answers the pairing with
 * Identifier Rejected [MQTT-3.1.3-8], so the encoder must refuse to build the
 * packet rather than hand the caller a CONNECT it is not allowed to send. */
TEST(encode_connect_v311_empty_client_id_without_clean_session_rejected)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "";
    conn.clean_session = 0;
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* Positive control: the pairing the spec does allow. Section 3.1.3.1 notes a
 * Server may assign a unique ClientId when the Client sends a zero-byte one,
 * and the CleanSession bit is 0x02 in the Connect Flags byte (section 3.1.2.4),
 * which sits at offset 9 of the CONNECT variable header. */
TEST(encode_connect_v311_empty_client_id_with_clean_session_accepted)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "";
    conn.clean_session = 1;
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    /* 0x10 type, 0x0C remaining length, then the 10-byte variable header:
     * 00 04 'M' 'Q' 'T' 'T' 04 <flags> <keepalive hi> <keepalive lo>. */
    ASSERT_EQ(MQTT_CONNECT_FLAG_CLEAN_SESSION, (int)tx_buf[9]);
    /* Followed by the zero-length ClientId: 00 00. */
    ASSERT_EQ(0, (int)tx_buf[12]);
    ASSERT_EQ(0, (int)tx_buf[13]);
}

/* Second positive control: a non-empty ClientId with CleanSession 0 is the
 * ordinary persistent-session CONNECT and must stay legal, so the guard keys
 * on the pairing rather than on CleanSession alone. */
TEST(encode_connect_v311_client_id_without_clean_session_accepted)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.clean_session = 0;
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0, (int)tx_buf[9]);
}

#ifdef WOLFMQTT_V5
/* MQTT 5.0 section 3.1.3.1 drops the coupling: a zero-length Client Identifier
 * asks the Server to assign one and carries no Clean Start requirement, so the
 * v3.1.1 guard must not reach a v5 CONNECT. */
TEST(encode_connect_v5_empty_client_id_without_clean_session_accepted)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "";
    conn.clean_session = 0;
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-4.7.3-1] The Will Topic is a Topic Name, which must be at least one
 * character long. The empty-topic exception for PUBLISH with a Topic Alias
 * does not apply to the Will, and MqttDecode_Connect rejects it, so the
 * encoder must too. */
TEST(encode_connect_v5_empty_will_topic_rejected)
{
    byte tx_buf[256];
    MqttConnect conn;
    MqttMessage lwt;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    XMEMSET(&lwt, 0, sizeof(lwt));
    lwt.topic_name = "";
    conn.client_id = "test_client";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    conn.enable_lwt = 1;
    conn.lwt_msg = &lwt;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_V5 */

TEST(encode_connect_unsupported_protocol_level)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.protocol_level = 3;
    conn.username = "user";
    conn.password = "secret";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);

    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5 + 1;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

#ifdef WOLFMQTT_V5
/* MQTT v5 permits the Password Flag without the User Name Flag.
 * [MQTT-3.1.2-22] is scoped to MQTT 3.1.1; v5 section 3.1.2.9
 * explicitly removes that restriction. */
TEST(encode_connect_v5_password_without_username)
{
    byte tx_buf[256];
    static const byte expected[] = {
        /* Fixed header: CONNECT, Remaining Length 32. */
        0x10, 0x20,
        /* Variable header: MQTT, level 5, Password flag, keepalive 0,
         * Properties Length 0. */
        0x00, 0x04, 'M', 'Q', 'T', 'T', 0x05, 0x40, 0x00, 0x00, 0x00,
        /* Payload: Client Identifier "test_client", Password "secret". */
        0x00, 0x0B, 't', 'e', 's', 't', '_', 'c', 'l', 'i', 'e', 'n', 't',
        0x00, 0x06, 's', 'e', 'c', 'r', 'e', 't'
    };
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    conn.password = "secret";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ((int)sizeof(expected), rc);
    ASSERT_MEM_EQ(expected, tx_buf, sizeof(expected));
}
#else
/* A build without v5 support cannot encode the v5 CONNECT Properties
 * Length field, so it must reject an application-selected v5 level. */
TEST(encode_connect_v5_unsupported)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    conn.username = "user";
    conn.password = "secret";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}
#endif

TEST(encode_connect_username_and_password)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = "user";
    conn.password = "secret";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-3.1.3.5] The Password is Binary Data, not a UTF-8 string, so the
 * encoder must accept a password containing bytes that are not legal UTF-8
 * (0xC0 0xAF is an overlong sequence Utf8WellFormed rejects). Locks in that
 * the Password field bypasses encode-side UTF-8 validation, unlike the
 * username/client_id/topic string fields. */
/* [MQTT-3.1.3.5] the Password is "Binary Data", 0 to 65535 bytes with a
 * two-byte length prefix, so an embedded 0x00 is legal. Without an explicit
 * length the encoder measured it with XSTRLEN and truncated at that byte.
 *
 * Wire layout, hand-built from section 3.1:
 *   10 18                  CONNECT, Remaining Length 24
 *   00 04 4D 51 54 54      protocol name "MQTT"
 *   04                     protocol level 4
 *   C0                     flags: User Name + Password
 *   00 00                  keep alive 0
 *   00 03 63 69 64         ClientId "cid"
 *   00 04 75 73 65 72      User Name "user"
 *   00 03 41 00 42         Password 'A' 0x00 'B'  <- the three bytes at issue
 */
TEST(encode_connect_binary_password_with_len_not_truncated)
{
    byte tx_buf[256];
    MqttConnect conn;
    static const char password[] = { 'A', '\0', 'B', '\0' };
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "cid";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    conn.clean_session = 1;
    conn.username = "user";
    conn.password = password;
    conn.password_len = 3;

    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);

    /* Password field sits last: after the 10-byte variable header, the
     * ClientId (2+3) and the User Name (2+4). */
    {
        int off = 2 + 10 + 2 + 3 + 2 + 4;
        ASSERT_EQ(0x00, (int)tx_buf[off]);
        ASSERT_EQ(0x03, (int)tx_buf[off + 1]);
        ASSERT_EQ('A',  (int)tx_buf[off + 2]);
        ASSERT_EQ(0x00, (int)tx_buf[off + 3]);
        ASSERT_EQ('B',  (int)tx_buf[off + 4]);
        ASSERT_EQ(off + 5, rc);
    }
}

/* password_len 0 keeps the original NUL-terminated behaviour, so existing
 * callers that never set the field are unaffected. */
TEST(encode_connect_password_len_zero_uses_strlen)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "cid";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    conn.clean_session = 1;
    conn.username = "user";
    conn.password = "pw";

    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    {
        int off = 2 + 10 + 2 + 3 + 2 + 4;
        ASSERT_EQ(0x00, (int)tx_buf[off]);
        ASSERT_EQ(0x02, (int)tx_buf[off + 1]);
        ASSERT_EQ('p',  (int)tx_buf[off + 2]);
        ASSERT_EQ('w',  (int)tx_buf[off + 3]);
        ASSERT_EQ(off + 4, rc);
    }
}

/* password_len is the Password length regardless of protocol level, so the
 * v5 encoder must honour it too [MQTT-3.1.3.5]. Same payload shape as the
 * v3.1.1 case plus the CONNECT Properties length byte. */
#ifdef WOLFMQTT_V5
TEST(encode_connect_v5_binary_password_with_len_not_truncated)
{
    byte tx_buf[256];
    MqttConnect conn;
    static const char password[] = { 'A', '\0', 'B', '\0' };
    int rc;
    int off;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "cid";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    conn.clean_session = 1;
    conn.username = "user";
    conn.password = password;
    conn.password_len = 3;

    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);

    /* 2 fixed header + 10 variable header + 1 property length + ClientId
     * (2+3) + User Name (2+4). */
    off = 2 + 10 + 1 + 2 + 3 + 2 + 4;
    ASSERT_EQ(0x00, (int)tx_buf[off]);
    ASSERT_EQ(0x03, (int)tx_buf[off + 1]);
    ASSERT_EQ('A',  (int)tx_buf[off + 2]);
    ASSERT_EQ(0x00, (int)tx_buf[off + 3]);
    ASSERT_EQ('B',  (int)tx_buf[off + 4]);
    ASSERT_EQ(off + 5, rc);
}
#endif /* WOLFMQTT_V5 */

/* password_len describes `password`; with no password there is no Password
 * field and the Password flag must stay clear, whatever the field says. */
TEST(encode_connect_password_len_without_password_ignored)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "cid";
    conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    conn.clean_session = 1;
    conn.username = "user";
    conn.password = NULL;
    conn.password_len = 3;

    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    /* 2 fixed header + 10 variable header + ClientId (2+3) + User Name (2+4),
     * and nothing after it. */
    ASSERT_EQ(2 + 10 + 2 + 3 + 2 + 4, rc);
    /* [MQTT-3.1.2-20] Password Flag (bit 6) must be 0 when absent. */
    ASSERT_EQ(0, (int)(tx_buf[9] & 0x40));
}

#ifdef WOLFMQTT_BROKER
/* MqttDecode_Connect must report the wire Password length: the decoded
 * pointer is into rx_buf, which is not NUL terminated, so a caller that
 * re-encodes the CONNECT would otherwise fall back to XSTRLEN and either
 * truncate at an embedded 0x00 or read past the buffer [MQTT-3.1.3.5]. */
TEST(decode_connect_reports_password_len)
{
    byte tx_buf[256];
    MqttConnect enc;
    MqttConnect dec;
    MqttMessage lwt;
    static const char password[] = { 'A', '\0', 'B', '\0' };
    int rc;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.client_id = "cid";
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    enc.clean_session = 1;
    enc.username = "user";
    enc.password = password;
    enc.password_len = 3;

    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &enc);
    ASSERT_TRUE(rc > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    /* Pre-set it to a wrong value: the decoder must overwrite, and must also
     * clear it when no Password is present. */
    dec.password_len = 0xFFFF;
    ASSERT_TRUE(MqttDecode_Connect(tx_buf, rc, &dec) > 0);
    ASSERT_NOT_NULL(dec.password);
    ASSERT_EQ(3, (int)dec.password_len);
    ASSERT_EQ('A', (int)((byte*)dec.password)[0]);
    ASSERT_EQ(0x00, (int)((byte*)dec.password)[1]);
    ASSERT_EQ('B', (int)((byte*)dec.password)[2]);
}

/* The same CONNECT without a Password must leave password_len at 0, so a
 * reused MqttConnect cannot carry a stale length into the next encode. */
TEST(decode_connect_without_password_clears_password_len)
{
    byte tx_buf[256];
    MqttConnect enc;
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.client_id = "cid";
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    enc.clean_session = 1;

    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &enc);
    ASSERT_TRUE(rc > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    dec.password_len = 0xFFFF;
    ASSERT_TRUE(MqttDecode_Connect(tx_buf, rc, &dec) > 0);
    ASSERT_NULL(dec.password);
    ASSERT_EQ(0, (int)dec.password_len);
}
#endif /* WOLFMQTT_BROKER */

TEST(encode_connect_binary_password_accepted)
{
    byte tx_buf[256];
    MqttConnect conn;
    char password[] = { 'p', (char)0xC0, (char)0xAF, '\0' };
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = "user";
    conn.password = password;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-1.5.3-1] Each encoder call site of MqttEncode_Utf8Ok is exercised
 * independently so a per-site slip (wrong variable, omitted check) is caught,
 * not just the shared helper. 0x80 is a lone continuation byte - ill-formed
 * UTF-8 with no wildcards, so it reaches the UTF-8 check. */
TEST(encode_connect_invalid_utf8_clientid_rejected)
{
    byte tx_buf[128];
    MqttConnect conn;
    char client_id[] = { 'a', (char)0x80, '\0' };
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = client_id;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_connect_invalid_utf8_username_rejected)
{
    byte tx_buf[128];
    MqttConnect conn;
    char username[] = { 'u', (char)0x80, '\0' };
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = username;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_connect_invalid_utf8_will_topic_rejected)
{
    byte tx_buf[128];
    MqttConnect conn;
    MqttMessage lwt;
    char will_topic[] = { 'w', (char)0x80, '\0' };
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    XMEMSET(&lwt, 0, sizeof(lwt));
    lwt.topic_name = will_topic;
    conn.client_id = "test_client";
    conn.enable_lwt = 1;
    conn.lwt_msg = &lwt;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_subscribe_invalid_utf8_filter_rejected)
{
    byte tx_buf[128];
    MqttSubscribe sub;
    MqttTopic topic;
    char filter[] = { 'a', (char)0x80, '\0' };
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = filter;
    topic.qos = MQTT_QOS_0;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_unsubscribe_invalid_utf8_filter_rejected)
{
    byte tx_buf[128];
    MqttUnsubscribe unsub;
    MqttTopic topic;
    char filter[] = { 'a', (char)0x80, '\0' };
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = filter;
    unsub.topics = &topic;
    unsub.topic_count = 1;
    unsub.packet_id = 1;
    rc = MqttEncode_Unsubscribe(tx_buf, (int)sizeof(tx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(encode_connect_username_only)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = "user";
    conn.password = NULL;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
}

TEST(encode_connect_no_credentials)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = NULL;
    conn.password = NULL;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
}

/* [MQTT-3.1.1] CONNECT fixed header flags must be all zero. */
TEST(encode_connect_fixed_header_flags)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT,
              MQTT_PACKET_TYPE_GET(tx_buf[0]));
    ASSERT_EQ(0, (int)MQTT_PACKET_FLAGS_GET(tx_buf[0]));
}

/* CONNECT variable header layout: 2-byte protocol name length + 4-byte "MQTT"
 * + 1-byte protocol level + 1-byte connect flags. Offset computed from the
 * decoded VBI instead of assuming a 1-byte remaining-length encoding. */
static int connect_flags_offset(const byte *tx_buf, int tx_buf_len)
{
    word32 remain_len = 0;
    int vbi_len = MqttDecode_Vbi((byte*)&tx_buf[1], &remain_len,
                                 (word32)(tx_buf_len - 1));
    if (vbi_len < 0) {
        return vbi_len;
    }
    return 1 + vbi_len + 2 + 4 + 1;
}

/* [MQTT-3.1.2] CONNECT variable header flags byte encodes credential and
 * clean-session bits. */
TEST(encode_connect_flags_username_password_clean)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;
    int flags_off;
    byte flags;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = "user";
    conn.password = "pass";
    conn.clean_session = 1;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    flags_off = connect_flags_offset(tx_buf, rc);
    ASSERT_TRUE(flags_off > 0 && flags_off < rc);
    flags = tx_buf[flags_off];
    ASSERT_EQ(MQTT_CONNECT_FLAG_USERNAME,
              flags & MQTT_CONNECT_FLAG_USERNAME);
    ASSERT_EQ(MQTT_CONNECT_FLAG_PASSWORD,
              flags & MQTT_CONNECT_FLAG_PASSWORD);
    ASSERT_EQ(MQTT_CONNECT_FLAG_CLEAN_SESSION,
              flags & MQTT_CONNECT_FLAG_CLEAN_SESSION);
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_WILL_FLAG);
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_WILL_RETAIN);
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_WILL_QOS_MASK);
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_RESERVED);
}

TEST(encode_connect_flags_none)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;
    int flags_off;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    flags_off = connect_flags_offset(tx_buf, rc);
    ASSERT_TRUE(flags_off > 0 && flags_off < rc);
    ASSERT_EQ(0, (int)tx_buf[flags_off]);
}

TEST(encode_connect_flags_clean_session_only)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;
    int flags_off;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.clean_session = 1;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    flags_off = connect_flags_offset(tx_buf, rc);
    ASSERT_TRUE(flags_off > 0 && flags_off < rc);
    ASSERT_EQ(MQTT_CONNECT_FLAG_CLEAN_SESSION, (int)tx_buf[flags_off]);
}

TEST(encode_connect_flags_username_only)
{
    byte tx_buf[256];
    MqttConnect conn;
    int rc;
    int flags_off;

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "test_client";
    conn.username = "user";
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    flags_off = connect_flags_offset(tx_buf, rc);
    ASSERT_TRUE(flags_off > 0 && flags_off < rc);
    ASSERT_EQ(MQTT_CONNECT_FLAG_USERNAME,
              tx_buf[flags_off] & MQTT_CONNECT_FLAG_USERNAME);
    ASSERT_EQ(0, tx_buf[flags_off] & MQTT_CONNECT_FLAG_PASSWORD);
}

TEST(encode_connect_flags_lwt_qos1_retain)
{
    byte tx_buf[256];
    byte lwt_payload[] = {'b', 'y', 'e'};
    MqttConnect conn;
    MqttMessage lwt;
    int rc;
    int flags_off;
    byte flags;

    XMEMSET(&conn, 0, sizeof(conn));
    XMEMSET(&lwt, 0, sizeof(lwt));
    lwt.topic_name = "will/topic";
    lwt.buffer = lwt_payload;
    lwt.total_len = (word32)sizeof(lwt_payload);
    lwt.qos = MQTT_QOS_1;
    lwt.retain = 1;

    conn.client_id = "test_client";
    conn.enable_lwt = 1;
    conn.lwt_msg = &lwt;
    rc = MqttEncode_Connect(tx_buf, (int)sizeof(tx_buf), &conn);
    ASSERT_TRUE(rc > 0);
    flags_off = connect_flags_offset(tx_buf, rc);
    ASSERT_TRUE(flags_off > 0 && flags_off < rc);
    flags = tx_buf[flags_off];
    ASSERT_EQ(MQTT_CONNECT_FLAG_WILL_FLAG,
              flags & MQTT_CONNECT_FLAG_WILL_FLAG);
    ASSERT_EQ(MQTT_CONNECT_FLAG_WILL_RETAIN,
              flags & MQTT_CONNECT_FLAG_WILL_RETAIN);
    ASSERT_EQ((int)MQTT_QOS_1,
              (int)MQTT_CONNECT_FLAG_GET_QOS(flags));
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_USERNAME);
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_PASSWORD);
    ASSERT_EQ(0, flags & MQTT_CONNECT_FLAG_CLEAN_SESSION);
}

/* A client_id with strlen > 65535 must be rejected with a negative
 * return. MqttEncode_String returns -1 for such strings; the encoder must
 * not report header_len+remain_len as a successful encode while tx_payload
 * silently moves backward by one byte. */
TEST(encode_connect_client_id_oversized_rejected)
{
    const int str_len = 0x10000; /* one byte past MQTT UTF-8 limit */
    const int buf_len = str_len + 64;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *client_id = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttConnect conn;
    int rc;

    if (tx_buf == NULL || client_id == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(client_id);
        FAIL("allocation failed");
    }
    XMEMSET(client_id, 'A', str_len);
    client_id[str_len] = '\0';

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = client_id;
    rc = MqttEncode_Connect(tx_buf, buf_len, &conn);

    WOLFMQTT_FREE(client_id);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* A username with strlen > 65535. Password is supplied so the
 * USERNAME+PASSWORD branch exercises both credential encodes. */
TEST(encode_connect_username_oversized_rejected)
{
    const int str_len = 0x10000;
    const int buf_len = str_len + 128;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *username = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttConnect conn;
    int rc;

    if (tx_buf == NULL || username == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(username);
        FAIL("allocation failed");
    }
    XMEMSET(username, 'U', str_len);
    username[str_len] = '\0';

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "cid";
    conn.username = username;
    conn.password = "pw";
    rc = MqttEncode_Connect(tx_buf, buf_len, &conn);

    WOLFMQTT_FREE(username);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* A password with strlen > 65535. */
TEST(encode_connect_password_oversized_rejected)
{
    const int str_len = 0x10000;
    const int buf_len = str_len + 128;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *password = (char*)WOLFMQTT_MALLOC(str_len + 1);
    MqttConnect conn;
    int rc;

    if (tx_buf == NULL || password == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(password);
        FAIL("allocation failed");
    }
    XMEMSET(password, 'P', str_len);
    password[str_len] = '\0';

    XMEMSET(&conn, 0, sizeof(conn));
    conn.client_id = "cid";
    conn.username = "user";
    conn.password = password;
    rc = MqttEncode_Connect(tx_buf, buf_len, &conn);

    WOLFMQTT_FREE(password);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

/* An LWT topic_name with strlen > 65535. */
TEST(encode_connect_lwt_topic_oversized_rejected)
{
    const int str_len = 0x10000;
    const int buf_len = str_len + 128;
    byte *tx_buf = (byte*)WOLFMQTT_MALLOC(buf_len);
    char *lwt_topic = (char*)WOLFMQTT_MALLOC(str_len + 1);
    byte lwt_payload[] = { 'b', 'y', 'e' };
    MqttConnect conn;
    MqttMessage lwt;
    int rc;

    if (tx_buf == NULL || lwt_topic == NULL) {
        WOLFMQTT_FREE(tx_buf);
        WOLFMQTT_FREE(lwt_topic);
        FAIL("allocation failed");
    }
    XMEMSET(lwt_topic, 'T', str_len);
    lwt_topic[str_len] = '\0';

    XMEMSET(&conn, 0, sizeof(conn));
    XMEMSET(&lwt, 0, sizeof(lwt));
    lwt.topic_name = lwt_topic;
    lwt.buffer = lwt_payload;
    lwt.total_len = (word32)sizeof(lwt_payload);
    conn.client_id = "cid";
    conn.enable_lwt = 1;
    conn.lwt_msg = &lwt;
    rc = MqttEncode_Connect(tx_buf, buf_len, &conn);

    WOLFMQTT_FREE(lwt_topic);
    WOLFMQTT_FREE(tx_buf);
    ASSERT_TRUE(rc < 0);
}

#ifdef WOLFMQTT_V5
/* [MQTT-3.1.3.2] Session Expiry Interval is a CONNECT property, not a Will
 * Property, so the encoder must reject it before writing the packet. */
TEST(encode_connect_v5_invalid_will_property_rejected)
{
    byte buf[256];
    MqttConnect connect;
    MqttMessage lwt;
    MqttProp will_prop;
    int rc;

    XMEMSET(&connect, 0, sizeof(connect));
    XMEMSET(&lwt, 0, sizeof(lwt));
    XMEMSET(&will_prop, 0, sizeof(will_prop));
    XMEMSET(buf, 0xA5, sizeof(buf));
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    connect.client_id = "cid";
    connect.enable_lwt = 1;
    connect.lwt_msg = &lwt;
    lwt.topic_name = "will/topic";
    will_prop.type = MQTT_PROP_SESSION_EXPIRY_INTERVAL;
    will_prop.data_int = 30;
    lwt.props = &will_prop;

    rc = MqttEncode_Connect(buf, (int)sizeof(buf), &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_EQ(0xA5, buf[0]);
}

/* [MQTT-3.1.3.2] Payload Format Indicator and Content Type are Will
 * Properties, so a CONNECT carrying them in the Will must encode. */
TEST(encode_connect_v5_will_publish_properties_accepted)
{
    byte buf[64];
    MqttConnect connect;
    MqttMessage lwt;
    MqttProp pfi;
    MqttProp content_type;
    int rc;
    /* MQTT 5.0 section 3.1: CONNECT, Remaining Length 28 */
    static const byte expected[] = {
        0x10, 0x1C,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05, 0x04, 0x00, 0x00,         /* v5, Will Flag, Keep Alive 0 */
        0x00,                           /* CONNECT Properties length 0 */
        0x00, 0x03, 'c', 'i', 'd',      /* Client Identifier */
        0x06,                           /* Will Properties length 6 */
        0x01, 0x01,                     /* Payload Format Indicator 1 */
        0x03, 0x00, 0x01, 't',          /* Content Type "t" */
        0x00, 0x01, 'w',                /* Will Topic */
        0x00, 0x00                      /* empty Will Payload */
    };

    XMEMSET(&connect, 0, sizeof(connect));
    XMEMSET(&lwt, 0, sizeof(lwt));
    XMEMSET(&pfi, 0, sizeof(pfi));
    XMEMSET(&content_type, 0, sizeof(content_type));
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    connect.client_id = "cid";
    connect.enable_lwt = 1;
    connect.lwt_msg = &lwt;
    lwt.topic_name = "w";
    pfi.type = MQTT_PROP_PAYLOAD_FORMAT_IND;
    pfi.data_byte = 1;
    pfi.next = &content_type;
    content_type.type = MQTT_PROP_CONTENT_TYPE;
    content_type.data_str.str = (char*)"t";
    content_type.data_str.len = 1;
    lwt.props = &pfi;

    rc = MqttEncode_Connect(buf, (int)sizeof(buf), &connect);
    ASSERT_EQ((int)sizeof(expected), rc);
    ASSERT_EQ(0, XMEMCMP(expected, buf, sizeof(expected)));
}

/* MQTT 5.0 section 3.1.2.11: Message Expiry Interval and Will Delay Interval
 * are not CONNECT Properties; they belong only in the Will Properties. */
TEST(encode_connect_v5_will_only_properties_in_connect_rejected)
{
    byte buf[64];
    MqttConnect connect;
    MqttProp prop;
    int rc;

    XMEMSET(&connect, 0, sizeof(connect));
    XMEMSET(&prop, 0, sizeof(prop));
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    connect.client_id = "cid";
    connect.props = &prop;
    prop.data_int = 30;

    prop.type = MQTT_PROP_MSG_EXPIRY_INTERVAL;
    rc = MqttEncode_Connect(buf, (int)sizeof(buf), &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    prop.type = MQTT_PROP_WILL_DELAY_INTERVAL;
    rc = MqttEncode_Connect(buf, (int)sizeof(buf), &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
}

TEST(encode_connect_v5_cyclic_will_properties_rejected)
{
    byte buf[256];
    MqttConnect connect;
    MqttMessage lwt;
    MqttProp will_prop;
    int rc;

    XMEMSET(&connect, 0, sizeof(connect));
    XMEMSET(&lwt, 0, sizeof(lwt));
    XMEMSET(&will_prop, 0, sizeof(will_prop));
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    connect.client_id = "cid";
    connect.enable_lwt = 1;
    connect.lwt_msg = &lwt;
    lwt.topic_name = "will/topic";
    will_prop.type = MQTT_PROP_USER_PROP;
    will_prop.data_str.str = (char*)"key";
    will_prop.data_str.len = 3;
    will_prop.data_str2.str = (char*)"value";
    will_prop.data_str2.len = 5;
    will_prop.next = &will_prop;
    lwt.props = &will_prop;

    rc = MqttEncode_Connect(buf, (int)sizeof(buf), &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
}

TEST(encode_connect_v5_excess_will_properties_rejected)
{
    enum { prop_count = 40 };
    byte buf[512];
    MqttConnect connect;
    MqttMessage lwt;
    MqttProp will_props[prop_count];
    int i;
    int rc;

    XMEMSET(&connect, 0, sizeof(connect));
    XMEMSET(&lwt, 0, sizeof(lwt));
    XMEMSET(will_props, 0, sizeof(will_props));
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    connect.client_id = "cid";
    connect.enable_lwt = 1;
    connect.lwt_msg = &lwt;
    lwt.topic_name = "will/topic";
    for (i = 0; i < prop_count; i++) {
        will_props[i].type = MQTT_PROP_USER_PROP;
        will_props[i].data_str.str = (char*)"k";
        will_props[i].data_str.len = 1;
        will_props[i].data_str2.str = (char*)"v";
        will_props[i].data_str2.len = 1;
        if (i + 1 < prop_count) {
            will_props[i].next = &will_props[i + 1];
        }
    }
    lwt.props = will_props;

    rc = MqttEncode_Connect(buf, (int)sizeof(buf), &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * MqttDecode_Connect (broker-side)
 * ============================================================================ */

#ifdef WOLFMQTT_BROKER
/* (a) Valid v3.1.1 CONNECT with username + password: decoder must surface both
 * credential strings and the session/keep-alive fields. */
TEST(decode_connect_v311_username_password)
{
    byte buf[256];
    MqttConnect enc, dec;
    int enc_len, dec_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    enc.client_id      = "test_client";
    enc.username       = "user";
    enc.password       = "pass";
    enc.clean_session  = 1;
    enc.keep_alive_sec = 60;

    enc_len = MqttEncode_Connect(buf, (int)sizeof(buf), &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Connect(buf, enc_len, &dec);
    ASSERT_EQ(enc_len, dec_len);
    ASSERT_EQ(MQTT_CONNECT_PROTOCOL_LEVEL_4, dec.protocol_level);
    ASSERT_EQ(1, dec.clean_session);
    ASSERT_EQ(0, dec.enable_lwt);
    ASSERT_EQ(60, dec.keep_alive_sec);
    ASSERT_NOT_NULL(dec.client_id);
    ASSERT_EQ(0, XMEMCMP(dec.client_id, "test_client",
                         XSTRLEN("test_client")));
    ASSERT_NOT_NULL(dec.username);
    ASSERT_EQ(0, XMEMCMP(dec.username, "user", 4));
    ASSERT_NOT_NULL(dec.password);
    ASSERT_EQ(0, XMEMCMP(dec.password, "pass", 4));
}

/* (b) CONNECT with USERNAME/PASSWORD flags clear: decoder must NULL the
 * credential fields so the caller never observes uninitialized rx_buf
 * bytes as credentials. Pre-poison the struct to make the clearing visible. */
TEST(decode_connect_v311_no_credentials)
{
    byte buf[256];
    MqttConnect enc, dec;
    int enc_len, dec_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    enc.client_id      = "c1";
    enc.clean_session  = 1;

    enc_len = MqttEncode_Connect(buf, (int)sizeof(buf), &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    dec.username = (const char*)0x1;
    dec.password = (const char*)0x1;
    dec_len = MqttDecode_Connect(buf, enc_len, &dec);
    ASSERT_EQ(enc_len, dec_len);
    ASSERT_NULL(dec.username);
    ASSERT_NULL(dec.password);
}

/* (c) Wrong protocol name ("MQT_" with correct length=4) must be rejected
 * with MQTT_CODE_ERROR_MALFORMED_DATA. Catches an '||' -> '&&' mutation of
 * the protocol-name guard, where an acceptance would require both the
 * length and name to simultaneously be wrong. */
TEST(decode_connect_wrong_protocol_name)
{
    byte buf[] = {
        0x10, 0x10,                     /* CONNECT, remain_len = 16 */
        0x00, 0x04,                     /* protocol name length = 4 */
        'M', 'Q', 'T', '_',             /* WRONG protocol name */
        0x04,                           /* protocol level = v3.1.1 */
        0x02,                           /* flags: clean_session */
        0x00, 0x3C,                     /* keep alive = 60 */
        0x00, 0x04, 'c', 'i', 'd', '1'  /* client_id "cid1" */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* (d) Wrong protocol length (3 instead of 4) must be rejected with
 * MQTT_CODE_ERROR_MALFORMED_DATA. Paired with (c) this covers both sides
 * of the length/name disjunction. */
TEST(decode_connect_wrong_protocol_length)
{
    byte buf[] = {
        0x10, 0x10,
        0x00, 0x03,                     /* WRONG protocol name length = 3 */
        'M', 'Q', 'T', 'T',
        0x04,
        0x02,
        0x00, 0x3C,
        0x00, 0x04, 'c', 'i', 'd', '1'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* (e) CONNECT with WILL_FLAG set: decoder must set enable_lwt=1 and populate
 * lwt_msg topic/payload/qos/retain from the flags and payload. Catches a
 * mutation that flips the enable_lwt boolean, which would drop LWT decoding
 * entirely. */
TEST(decode_connect_v311_with_lwt)
{
    byte buf[256];
    byte lwt_payload[] = { 'b', 'y', 'e' };
    MqttConnect enc, dec;
    MqttMessage enc_lwt, dec_lwt;
    int enc_len, dec_len;

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&enc_lwt, 0, sizeof(enc_lwt));
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    enc.client_id      = "c1";
    enc.enable_lwt     = 1;
    enc.lwt_msg        = &enc_lwt;
    enc_lwt.topic_name = "will/topic";
    enc_lwt.buffer     = lwt_payload;
    enc_lwt.total_len  = (word32)sizeof(lwt_payload);
    enc_lwt.qos        = MQTT_QOS_1;
    enc_lwt.retain     = 1;

    enc_len = MqttEncode_Connect(buf, (int)sizeof(buf), &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&dec_lwt, 0, sizeof(dec_lwt));
    dec.lwt_msg = &dec_lwt;
    dec_len = MqttDecode_Connect(buf, enc_len, &dec);
    ASSERT_EQ(enc_len, dec_len);
    ASSERT_EQ(1, dec.enable_lwt);
    ASSERT_EQ((int)MQTT_QOS_1, (int)dec_lwt.qos);
    ASSERT_EQ(1, dec_lwt.retain);
    ASSERT_EQ((int)XSTRLEN("will/topic"), (int)dec_lwt.topic_name_len);
    ASSERT_EQ(0, XMEMCMP(dec_lwt.topic_name, "will/topic",
                         XSTRLEN("will/topic")));
    ASSERT_EQ((word32)sizeof(lwt_payload), dec_lwt.total_len);
    ASSERT_EQ((word32)sizeof(lwt_payload), dec_lwt.buffer_len);
    ASSERT_NOT_NULL(dec_lwt.buffer);
    ASSERT_EQ(0, XMEMCMP(dec_lwt.buffer, lwt_payload, sizeof(lwt_payload)));
}

/* [MQTT-1.5.3-2]: an embedded NUL in the ClientId must be rejected.
 * Otherwise BrokerClient_FindByClientId() (which uses XSTRCMP) will treat
 * "ad\0min" as "ad" and collide with an existing "ad" session. */
TEST(decode_connect_rejects_nul_in_client_id)
{
    byte buf[] = {
        0x10, 0x12,                         /* CONNECT, remain_len = 18 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',     /* protocol name */
        0x04,                               /* protocol level v3.1.1 */
        0x02,                               /* flags: clean_session */
        0x00, 0x3C,                         /* keep alive */
        0x00, 0x06, 'a', 'd', 0x00, 'm', 'i', 'n'  /* client_id with NUL */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.2-20] Password Flag=0 means no password field is present in the
 * payload. A peer that sets User Name Flag=1, Password Flag=0 but appends
 * password-shaped bytes after the user name produces a CONNECT whose
 * Remaining Length covers more than the flagged fields. The decoder must
 * reject the trailing bytes as malformed instead of silently treating the
 * packet as username-only-with-extra-trailer. Hand-built wire mirrors the
 * issue's reproducer exactly. */
TEST(decode_connect_password_flag_zero_with_extra_payload_rejected)
{
    byte buf[] = {
        0x10, 0x1D,                     /* CONNECT, remain_len = 29 */
        0x00, 0x04, 'M', 'Q', 'T', 'T', /* protocol name */
        0x04,                           /* protocol level = 4 (v3.1.1) */
        0x82,                           /* flags: clean_session|user_name */
        0x00, 0x3C,                     /* keep alive = 60 */
        0x00, 0x03, 'c', 'i', 'd',      /* client_id "cid" */
        0x00, 0x04, 'u', 's', 'e', 'r', /* username "user" */
        0x00, 0x06, 's', 'e', 'c', 'r', /* extra password-shaped bytes */
        'e', 't'                        /* "secret" - must not be accepted */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-2]: an embedded NUL in the username must be rejected.
 * Otherwise BrokerStrCompare() (which uses XSTRLEN) will treat
 * "us\0er" as "us" and accept it against a configured "us" credential. */
TEST(decode_connect_rejects_nul_in_username)
{
    byte buf[] = {
        0x10, 0x15,                         /* CONNECT, remain_len = 21 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x82,                               /* clean_session + USERNAME */
        0x00, 0x3C,
        0x00, 0x02, 'c', '1',               /* client_id "c1" */
        0x00, 0x05, 'u', 's', 0x00, 'e', 'r'  /* username with NUL */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* User Name Flag=0 cannot legally be followed by a username (and any
 * trailing bytes therefore include none of the flagged fields). The
 * payload-consumption check rejects the trailer regardless of which flag
 * the bytes are shaped like. */
TEST(decode_connect_username_flag_zero_with_extra_payload_rejected)
{
    byte buf[] = {
        0x10, 0x15,                     /* CONNECT, remain_len = 21 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,                           /* flags: clean_session only */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',      /* client_id */
        0x00, 0x04, 'u', 's', 'e', 'r'  /* username-shaped extra bytes */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-2] / [MQTT-4.7.3-2]: a Will Topic with embedded NUL must
 * be rejected. The same C-string truncation that affects PUBLISH topics
 * applies to Will Topics persisted by the broker. */
TEST(decode_connect_rejects_nul_in_will_topic)
{
    byte buf[] = {
        0x10, 0x16,                         /* CONNECT, remain_len = 22 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x06,                               /* clean_session + WILL_FLAG */
        0x00, 0x3C,
        0x00, 0x02, 'c', '1',               /* client_id */
        0x00, 0x03, 't', 0x00, 'p',         /* will topic with NUL */
        0x00, 0x01, 'X'                     /* will payload */
    };
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.2-11] Will Flag=0 forbids Will Topic and Will Message fields
 * in the payload. Wire matches the issue's reproducer: ClientId "cid"
 * followed by a complete Will Topic/Message pair after Will Flag is
 * cleared. The CONNECT consumed-length check rejects the trailing
 * bytes regardless of which fields they look like. */
TEST(decode_connect_will_flag_zero_with_will_topic_and_message_rejected)
{
    byte buf[] = {
        0x10, 0x21,                     /* CONNECT, remain_len = 33 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,                           /* flags: clean_session only */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0x00, 0x0A, 'w', 'i', 'l', 'l', '/', 't', 'o', 'p', 'i', 'c',
        0x00, 0x04, 'b', 'o', 'o', 'm'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Will Flag=0 with will-topic-shaped trailing bytes is the symmetric case
 * for the LWT half of the payload. Pins the same consumed-length invariant
 * for the will fields. */
TEST(decode_connect_will_flag_zero_with_extra_payload_rejected)
{
    byte buf[] = {
        0x10, 0x17,                     /* CONNECT, remain_len = 23 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,                           /* flags: clean_session only */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0x00, 0x06, 'w', '/', 't', 'o', 'p', 'i'  /* extra "w/topi" */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.2-3] CONNECT flags bit 0 is reserved and MUST be 0. Applies
 * regardless of protocol level. Flags 0x03 = reserved | clean_session. */
TEST(decode_connect_reserved_flag_bit_rejected)
{
    byte buf[] = {
        0x10, 0x0F,                     /* CONNECT, remain_len = 15 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,                           /* protocol level = 4 */
        0x03,                           /* flags: reserved | clean_session */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.2-13] If Will Flag is 0, Will QoS MUST be 0. Flags 0x0A =
 * clean_session | will_qos=1 with Will Flag clear. */
TEST(decode_connect_will_qos_with_will_flag_zero_rejected)
{
    byte buf[] = {
        0x10, 0x0F,                     /* CONNECT, remain_len = 15 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x0A,                           /* will_qos=1 but will_flag=0 */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.2-15] If Will Flag is 0, Will Retain MUST be 0. Flags 0x22 =
 * clean_session | will_retain with Will Flag clear. */
TEST(decode_connect_will_retain_with_will_flag_zero_rejected)
{
    byte buf[] = {
        0x10, 0x0F,                     /* CONNECT, remain_len = 15 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x22,                           /* will_retain but will_flag=0 */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.2-14] Will QoS = 3 is reserved. Flags 0x1E set the full QoS
 * mask (bits 4-3 = 0b11) along with Will Flag and Clean Session. The
 * earlier Will-Flag-0 check would not catch this - only the QoS-value
 * check fires. Provides full Will fields so a regression that drops the
 * QoS=3 check returns success rather than tripping a downstream
 * OUT_OF_BUFFER. */
TEST(decode_connect_will_qos3_rejected)
{
    byte buf[] = {
        0x10, 0x1C,                     /* CONNECT, remain_len = 28 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x1E,                           /* clean | will_flag | will_qos=3 */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0x00, 0x06, 'w', '/', 't', 'o', 'p', 'c', /* will topic */
        0x00, 0x03, 'b', 'y', 'e'                  /* will payload */
    };
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-1] / [MQTT-3.1.3-10] CONNECT Will Topic must be a
 * well-formed UTF-8 string. Wire flag 0x06 = clean | will_flag, Will
 * QoS = 0, ClientId "cid", Will Topic = C0 AF (overlong representation
 * of '/'). MqttDecode_String routes the field through Utf8WellFormed
 * which catches the malformed encoding before the decoder accepts. */
TEST(decode_connect_will_topic_invalid_utf8_rejected)
{
    /* remain = 6 + 1 + 1 + 2 + 5 + 4 + 3 = 22 bytes */
    byte buf[] = {
        0x10, 0x16,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x06,                                  /* clean | will_flag */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0x00, 0x02, 0xC0, 0xAF,                /* overlong UTF-8 */
        0x00, 0x01, 'm'
    };
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-2] U+0000 MUST NOT appear in any MQTT UTF-8 encoded
 * string. Wire is the issue's reproducer: Will Topic "a\\0b" has a
 * length-valid 3-byte string with U+0000 embedded. */
TEST(decode_connect_will_topic_contains_u0000_rejected)
{
    /* remain = 6 + 1 + 1 + 2 + 5 + 5 + 3 = 23 bytes */
    byte buf[] = {
        0x10, 0x17,
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x06,
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0x00, 0x03, 'a', 0x00, 'b',            /* embedded U+0000 */
        0x00, 0x01, 'm'
    };
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.1.3.3] / [MQTT-4.7.1-1]: the Will Topic is a Topic Name and
 * cannot contain wildcard characters. This fixture carries "sport/#". */
TEST(decode_connect_will_topic_wildcard_rejected)
{
    byte buf[] = {
        0x10, 0x1B,                         /* CONNECT, remain_len = 27 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x06,                               /* clean | will_flag */
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0x00, 0x07, 's', 'p', 'o', 'r', 't', '/', '#',
        0x00, 0x01, 'm'
    };
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_V5
/* [MQTT-4.7.3-1]: a Will Topic must contain at least one character.
 * Topic Alias does not apply to the CONNECT Will Topic. */
TEST(decode_connect_v5_empty_will_topic_rejected)
{
    byte buf[] = {
        0x10, 0x16,                         /* CONNECT, remain_len = 22 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05,
        0x06,                               /* clean | will_flag */
        0x00, 0x3C,
        0x00,                               /* CONNECT properties length */
        0x00, 0x03, 'c', 'i', 'd',
        0x00,                               /* Will properties length */
        0x00, 0x00,                         /* empty Will Topic */
        0x00, 0x01, 'm'
    };
    MqttConnect dec;
    MqttMessage lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&lwt, 0, sizeof(lwt));
    dec.lwt_msg = &lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif

/* [MQTT-3.1.2-22] If the User Name Flag is 0, the Password Flag MUST be 0.
 * The encoder already enforces this; the decoder must too. Wire is
 * flags 0x42 = clean_session | password, with client_id "cid" followed
 * by a "secret" password field. Catches a regression that drops the
 * receive-side flag-pair check and silently accepts a password without
 * a user name. */
TEST(decode_connect_password_flag_without_username_flag_rejected)
{
    byte buf[] = {
        0x10, 0x17,                     /* CONNECT, remain_len = 23 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,                           /* protocol level = 4 (v3.1.1) */
        0x42,                           /* flags: clean_session|password */
        0x00, 0x3C,                     /* keep alive = 60 */
        0x00, 0x03, 'c', 'i', 'd',      /* client_id "cid" */
        0x00, 0x06, 's', 'e', 'c', 'r', /* password "secret" */
        'e', 't'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Single-byte trailing garbage (no flag fields beyond client_id) catches
 * an off-by-one form of the consumption check. The non-malformed case
 * (decode_connect_v311_no_credentials above) is the partner that prevents
 * a "reject everything" mutation. */
TEST(decode_connect_trailing_garbage_rejected)
{
    byte buf[] = {
        0x10, 0x10,                     /* CONNECT, remain_len = 16 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x04,
        0x02,
        0x00, 0x3C,
        0x00, 0x03, 'c', 'i', 'd',
        0xFF                            /* one trailing junk byte */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_V5
/* MQTT v5 has a different decode path than v3.1.1 (properties walked
 * before client_id, separate LWT properties), but the NUL rejection
 * lives inside MqttDecode_String and so applies uniformly. This pins
 * coverage on the v5 branch so a future refactor cannot quietly bypass
 * the check on one protocol level. */
TEST(decode_connect_v5_rejects_nul_in_client_id)
{
    byte buf[] = {
        0x10, 0x13,                         /* CONNECT, remain_len = 19 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05,                               /* protocol level v5 */
        0x02,                               /* flags: clean_session */
        0x00, 0x3C,                         /* keep alive */
        0x00,                               /* props_len = 0 (VBI) */
        0x00, 0x06, 'a', 'd', 0x00, 'm', 'i', 'n'  /* client_id with NUL */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    MqttProps_Free(dec.props);
}

/* MQTT v5 section 3.1.2.9 explicitly allows Password without User Name -
 * "This version of the protocol allows the sending of a Password with no
 * User Name, where MQTT v3.1.1 did not." Pins the protocol-level gate on
 * the [MQTT-3.1.2-22] check: a future change that drops the level guard
 * would reject this valid v5 wire and trip this test. The companion
 * negative case is decode_connect_password_flag_without_username_flag_-
 * rejected above (level=4). */
TEST(decode_connect_v5_password_without_username_accepted)
{
    byte buf[] = {
        0x10, 0x18,                     /* CONNECT, remain_len = 24 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05,                           /* protocol level = 5 */
        0x42,                           /* flags: clean_session|password */
        0x00, 0x3C,                     /* keep alive */
        0x00,                           /* properties length = 0 */
        0x00, 0x03, 'c', 'i', 'd',      /* client_id "cid" */
        0x00, 0x06, 's', 'e', 'c', 'r', /* password "secret" */
        'e', 't'
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(MQTT_CONNECT_PROTOCOL_LEVEL_5, dec.protocol_level);
    ASSERT_NULL(dec.username);
    ASSERT_NOT_NULL(dec.password);
    ASSERT_EQ(0, XMEMCMP(dec.password, "secret", 6));
    MqttProps_Free(dec.props);
}

/* Pins the goto-cleanup path: when a v5 CONNECT decode succeeds through
 * the Properties block but fails on a later field (here the client_id
 * trips the embedded-NUL check inside MqttDecode_String), the decoder
 * must free the already-allocated property list and null the pointer
 * before returning. A regression that drops the cleanup label and goes
 * back to bare returns would leak the User Property allocation - this
 * test alone won't see the leak (no valgrind in CI), but it does catch
 * the structural invariant: dec.props == NULL on error. */
TEST(decode_connect_v5_props_freed_on_client_id_error)
{
    byte buf[] = {
        0x10, 0x1A,                         /* CONNECT, remain_len = 26 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05,                               /* protocol level v5 */
        0x02,                               /* flags: clean_session */
        0x00, 0x3C,                         /* keep alive */
        0x07,                               /* props_len VBI = 7 */
        0x26,                               /* User Property */
        0x00, 0x01, 'k',                    /* key "k" */
        0x00, 0x01, 'v',                    /* value "v" */
        0x00, 0x06, 'a', 'd', 0x00, 'm', 'i', 'n'  /* client_id with NUL */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    /* Cleanup must have freed the props list and nulled the pointer. */
    ASSERT_NULL(dec.props);
}
#endif /* WOLFMQTT_V5 */
#endif /* WOLFMQTT_BROKER */

/* ============================================================================
 * MqttDecode_Subscribe (broker-side)
 * ============================================================================ */

#ifdef WOLFMQTT_BROKER
/* Build a v3.1.1 SUBSCRIBE (MQTT 3.1.1 section 3.8) or UNSUBSCRIBE (section
 * 3.10) with n one-letter Topic Filters and Packet Identifier 1. SUBSCRIBE
 * filters carry a Requested QoS byte of 0. Returns the frame length. */
static int build_v311_filter_packet(byte* out, int is_subscribe, int n)
{
    int pos = 0;
    int i;
    int remain = 2 + n * (is_subscribe ? 4 : 3);

    out[pos++] = is_subscribe ? 0x82 : 0xA2;
    pos += MqttEncode_Vbi(&out[pos], (word32)remain);
    out[pos++] = 0x00;
    out[pos++] = 0x01;
    for (i = 0; i < n; i++) {
        out[pos++] = 0x00;
        out[pos++] = 0x01;
        out[pos++] = (byte)('a' + i);
        if (is_subscribe) {
            out[pos++] = 0x00;
        }
    }
    return pos;
}

/* The decoder fills at most MAX_MQTT_TOPICS caller entries. One more filter
 * than that must fail without writing past them: the entry after the last
 * one is a 0xA5 sentinel that must survive. */
TEST(decode_subscribe_topic_count_bound)
{
    byte rx_buf[8 + (MAX_MQTT_TOPICS + 1) * 4];
    MqttTopic t[MAX_MQTT_TOPICS + 1];
    MqttSubscribe sub;
    byte sentinel[sizeof(MqttTopic)];
    int len;
    int rc;

    XMEMSET(sentinel, 0xA5, sizeof(sentinel));

    len = build_v311_filter_packet(rx_buf, 1, MAX_MQTT_TOPICS);
    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(t, 0, sizeof(t));
    XMEMSET(&t[MAX_MQTT_TOPICS], 0xA5, sizeof(t[MAX_MQTT_TOPICS]));
    sub.topics = t;
    rc = MqttDecode_Subscribe(rx_buf, len, &sub);
    ASSERT_EQ(len, rc);
    ASSERT_EQ(MAX_MQTT_TOPICS, sub.topic_count);
    ASSERT_MEM_EQ(sentinel, &t[MAX_MQTT_TOPICS], sizeof(sentinel));

    len = build_v311_filter_packet(rx_buf, 1, MAX_MQTT_TOPICS + 1);
    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(t, 0, sizeof(t));
    XMEMSET(&t[MAX_MQTT_TOPICS], 0xA5, sizeof(t[MAX_MQTT_TOPICS]));
    sub.topics = t;
    rc = MqttDecode_Subscribe(rx_buf, len, &sub);
    ASSERT_TRUE(rc < 0);
    ASSERT_TRUE(sub.topic_count <= MAX_MQTT_TOPICS);
    ASSERT_MEM_EQ(sentinel, &t[MAX_MQTT_TOPICS], sizeof(sentinel));
}

TEST(decode_unsubscribe_topic_count_bound)
{
    byte rx_buf[8 + (MAX_MQTT_TOPICS + 1) * 3];
    MqttTopic t[MAX_MQTT_TOPICS + 1];
    MqttUnsubscribe unsub;
    byte sentinel[sizeof(MqttTopic)];
    int len;
    int rc;

    XMEMSET(sentinel, 0xA5, sizeof(sentinel));

    len = build_v311_filter_packet(rx_buf, 0, MAX_MQTT_TOPICS);
    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(t, 0, sizeof(t));
    XMEMSET(&t[MAX_MQTT_TOPICS], 0xA5, sizeof(t[MAX_MQTT_TOPICS]));
    unsub.topics = t;
    rc = MqttDecode_Unsubscribe(rx_buf, len, &unsub);
    ASSERT_EQ(len, rc);
    ASSERT_EQ(MAX_MQTT_TOPICS, unsub.topic_count);
    ASSERT_MEM_EQ(sentinel, &t[MAX_MQTT_TOPICS], sizeof(sentinel));

    len = build_v311_filter_packet(rx_buf, 0, MAX_MQTT_TOPICS + 1);
    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(t, 0, sizeof(t));
    XMEMSET(&t[MAX_MQTT_TOPICS], 0xA5, sizeof(t[MAX_MQTT_TOPICS]));
    unsub.topics = t;
    rc = MqttDecode_Unsubscribe(rx_buf, len, &unsub);
    ASSERT_TRUE(rc < 0);
    ASSERT_TRUE(unsub.topic_count <= MAX_MQTT_TOPICS);
    ASSERT_MEM_EQ(sentinel, &t[MAX_MQTT_TOPICS], sizeof(sentinel));
}
#endif /* WOLFMQTT_BROKER */

#ifdef WOLFMQTT_BROKER
/* Hand-built v3.1.1 SUBSCRIBE wire buffer serves as an independent oracle.
 * Wire: type|flags=0x82, remaining=6, packet_id=0x0001, topic_len=0x0001,
 *       "a", options=0x01 (QoS 1). */
TEST(decode_subscribe_v311_single_topic)
{
    byte rx_buf[] = {
        0x82, 0x06,
        0x00, 0x01,
        0x00, 0x01,
        0x61,
        0x01
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(1, sub.packet_id);
    ASSERT_EQ(1, sub.topic_count);
    ASSERT_EQ(MQTT_QOS_1, topic_arr[0].qos);
    ASSERT_NOT_NULL(topic_arr[0].topic_filter);
    ASSERT_EQ(0, XMEMCMP(topic_arr[0].topic_filter, "a", 1));
}

/* MQTT 3.1.1 section 3.8.3.1: Requested QoS bits (0-1) = 0b11 is reserved and
 * MUST be rejected. Pre-fix the decoder forwarded the raw value and
 * relied on the broker's defensive QoS cap; the broker cap is now dead
 * code on the decoded path but kept for safety. */
TEST(decode_subscribe_v311_qos3_rejected)
{
    byte rx_buf[] = {
        0x82, 0x06,
        0x00, 0x01,
        0x00, 0x01,
        0x61,
        0x03
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* MQTT 3.1.1 section 3.8.3.1: bits 2-7 of the options byte are reserved and
 * MUST be 0. Wire has the high six bits set (0xFC) with low bits = QoS
 * 0. The unmasked v3.x decoder used to drop the reserved bits and
 * accept QoS 0 silently. */
TEST(decode_subscribe_v311_options_reserved_bits_qos0_rejected)
{
    byte rx_buf[] = {
        0x82, 0x06,
        0x00, 0x01,
        0x00, 0x01,
        0x61,
        0xFC
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Same as above, but with low bits = QoS 1. Pairs with the QoS-0 case to
 * pin the reserved-bit check independently of the QoS check. */
TEST(decode_subscribe_v311_options_reserved_bits_qos1_rejected)
{
    byte rx_buf[] = {
        0x82, 0x06,
        0x00, 0x01,
        0x00, 0x01,
        0x61,
        0xFD
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-2] / [MQTT-4.7.3-2]: a topic filter containing U+0000 must
 * be rejected. Without this check, a stored filter "a\0b" would match
 * topic "a" once iteration hits the embedded NUL in BrokerTopicMatch. */
TEST(decode_subscribe_rejects_nul_in_filter)
{
    byte rx_buf[] = {
        0x82, 0x08,
        0x00, 0x01,                    /* packet_id */
        0x00, 0x03, 'a', 0x00, 'b',    /* filter "a\0b" */
        0x00                           /* options: QoS 0 */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.8.3-3] The payload of a SUBSCRIBE packet MUST contain at least
 * one Topic Filter / QoS pair. Wire is exactly the issue's repro: type
 * byte 0x82, remain_len=2, just the Packet Identifier with no topic
 * elements. Without the fix the decoder returned 4 (the packet length)
 * with topic_count=0. */
TEST(decode_subscribe_empty_payload_rejected)
{
    byte rx_buf[] = {
        0x82, 0x02,
        0x00, 0x01                     /* packet_id only - no topics */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_V5
/* v5 section 3.8.3 carries the same minimum-cardinality requirement as
 * [MQTT-3.8.3-3]. The v5 path is distinct: it consumes a Properties VBI
 * before reaching the topic loop. Wire is remain_len=3 = packet_id +
 * props_len=0, so the topic loop runs zero iterations. Without this
 * test, a future refactor of the v5 properties block could silently stop
 * the empty-payload guard from firing on v5 while v3.1.1 stays covered. */
TEST(decode_subscribe_v5_empty_payload_rejected)
{
    byte rx_buf[] = {
        0x82, 0x03,
        0x00, 0x01,                    /* packet_id */
        0x00                           /* properties length = 0 */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* A v5 SUBSCRIBE whose Properties block decodes cleanly but whose topic
 * filter is malformed must not leak the decoded property list. The decoder
 * fails on the bad filter after allocating the User Property; without the
 * cleanup the broker caller returns before freeing props. Catches the
 * structural invariant: sub.props == NULL on error. */
TEST(decode_subscribe_v5_props_freed_on_bad_filter)
{
    byte rx_buf[] = {
        0x82, 0x0F,                        /* SUBSCRIBE, remain_len = 15 */
        0x00, 0x01,                        /* packet_id */
        0x07,                              /* props_len VBI = 7 */
        0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v', /* User Property k=v */
        0x00, 0x02, 'a', '#',              /* bad filter "a#" */
        0x00                               /* options */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(sub.props);
}

TEST(decode_subscribe_null_topics_allocates_no_props)
{
    byte rx_buf[] = {
        0x82, 0x0E,                        /* SUBSCRIBE, remain_len = 14 */
        0x00, 0x01,                        /* packet_id */
        0x07,                              /* props_len VBI = 7 */
        0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v', /* User Property k=v */
        0x00, 0x01, 'a',                   /* topic filter "a" */
        0x00                               /* options */
    };
    MqttSubscribe sub;
    MqttProp* leaked;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    leaked = sub.props;
    if (sub.props != NULL) {
        MqttProps_Free(sub.props);
        sub.props = NULL;
    }
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_NULL(leaked);
}
#endif /* WOLFMQTT_V5 */

/* [MQTT-4.7.3-1] / [MQTT-4.7.1-2] / [MQTT-4.7.1-3] Topic Filter syntax
 * pinned at the helper level so the rules stay table-checked across
 * future refactors. Every entry maps directly to a spec-cited example. */
TEST(topic_filter_valid_helper_table)
{
    /* Empty filter is invalid [MQTT-4.7.3-1]. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid(NULL, 0));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("", 0));

    /* '#' alone is the canonical multi-level wildcard. */
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("#", 1));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("sport/#", 7));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("sport/tennis/#", 14));
    /* Spec non-normative invalid examples. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("sport/tennis#", 13));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("sport/#/ranking", 15));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("a#", 2));

    /* '+' single-level wildcard placement. */
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("+", 1));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("+/tennis/#", 10));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("sport/+", 7));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("sport/+/player1", 15));
    /* Spec non-normative invalid examples. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("sport+", 6));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("sport+/player1", 14));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("a+b", 3));
    /* '+' at a valid level-start but followed by a non-'/' byte is malformed
     * [MQTT-4.7.1-3]. These isolate the follow-character check (filter[i+1]
     * != '/'); the preceding-character check does not reject them. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("+a", 2));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid("a/+b", 4));

    /* Plain non-wildcard topics. */
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("a", 1));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("sport/tennis", 12));
}

/* [MQTT-4.8.2] v5 shared-subscription filters take the form
 * '$share/{ShareName}/{filter}': the ShareName must be non-empty and free of
 * '/', '+' and '#', followed by a non-empty well-formed filter. An empty
 * ShareName ('$share//topic') is malformed. Under v3.1.1 '$share/' carries no
 * special meaning, so the same bytes are an ordinary filter with an empty topic
 * level, which the spec permits, and must still pass. */
TEST(topic_filter_valid_shared_subscription)
{
#ifdef WOLFMQTT_V5
    /* Well-formed shared filters are accepted. */
    ASSERT_EQ(1, MqttPacket_TopicFilterValid_ex("$share/g/sport", 14,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid_ex("$share/g/sport/#", 16,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid_ex("$share/g/sport/+/x", 18,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));

    /* Empty ShareName ('$share//...') is malformed. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid_ex("$share//sport", 13,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    /* No '/' after ShareName means there is no trailing filter. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid_ex("$share/g", 8,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    /* Empty trailing filter. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid_ex("$share/g/", 9,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    /* A wildcard inside the ShareName is malformed. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid_ex("$share/a+b/x", 12,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    ASSERT_EQ(0, MqttPacket_TopicFilterValid_ex("$share/a#/x", 11,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
    /* The trailing filter itself must be well-formed. */
    ASSERT_EQ(0, MqttPacket_TopicFilterValid_ex("$share/g/a#b", 12,
        MQTT_CONNECT_PROTOCOL_LEVEL_5));
#endif

    /* v3.1.1: '$share/' is not special; '$share//sport' is an ordinary filter
     * with an empty level, which is permitted, so it must pass. */
    ASSERT_EQ(1, MqttPacket_TopicFilterValid_ex("$share//sport", 13,
        MQTT_CONNECT_PROTOCOL_LEVEL_4));
    ASSERT_EQ(1, MqttPacket_TopicFilterValid("$share//sport", 13));
}

#ifdef WOLFMQTT_V5
/* [MQTT-3.8.3-4] The No Local option MUST NOT be set on a Shared Subscription.
 * A v5 SUBSCRIBE encoder given No Local on a '$share/...' filter must reject the
 * packet instead of putting the illegal combination on the wire. */
TEST(encode_subscribe_shared_no_local_rejected)
{
    byte tx_buf[64];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "$share/g/sport";
    topic.qos = MQTT_QOS_0;
    topic.sub_options = MQTT_SUBSCRIBE_NO_LOCAL;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Positive control: No Local on an ordinary (non-shared) filter is legal and
 * must still encode, so the shared-subscription guard does not over-reject. */
TEST(encode_subscribe_no_local_non_shared_accepted)
{
    byte tx_buf[64];
    MqttSubscribe sub;
    MqttTopic topic;
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "sport/tennis";
    topic.qos = MQTT_QOS_0;
    topic.sub_options = MQTT_SUBSCRIBE_NO_LOCAL;
    sub.topics = &topic;
    sub.topic_count = 1;
    sub.packet_id = 1;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf), &sub);
    ASSERT_TRUE(rc > 0);
}

/* Broker decode side of [MQTT-3.8.3-4]: a v5 SUBSCRIBE reaching the broker with
 * No Local set on a '$share/...' filter must be rejected as a Protocol Error,
 * not accepted. */
TEST(decode_subscribe_shared_no_local_rejected)
{
    /* v5 SUBSCRIBE: type=0x82, remain=0x10, packet_id=1, prop_len=0,
     * filter "$share/g/x" (len 10), options=0x04 (No Local). */
    byte rx_buf[] = {
        0x82, 0x10,
        0x00, 0x01,
        0x00,
        0x00, 0x0A, '$', 's', 'h', 'a', 'r', 'e', '/', 'g', '/', 'x',
        0x04
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_V5 */

/* [MQTT-4.7.3-1] zero-length Topic Filter rejected by SUBSCRIBE decoder. */
TEST(decode_subscribe_empty_topic_filter_rejected)
{
    byte rx_buf[] = {
        0x82, 0x05,
        0x00, 0x01,                    /* packet_id */
        0x00, 0x00,                    /* topic_len = 0 */
        0x00                           /* options */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-4.7.1-2] '#' must be solo or follow '/' and be the last char. */
TEST(decode_subscribe_bad_hash_placement_rejected)
{
    /* "a#" - '#' embedded in a level. */
    byte rx_buf[] = {
        0x82, 0x07,
        0x00, 0x01,
        0x00, 0x02, 'a', '#',
        0x00
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_subscribe_hash_not_last_rejected)
{
    /* "sp/#/r" - '#' is not the final character. */
    byte rx_buf[] = {
        0x82, 0x0B,
        0x00, 0x01,
        0x00, 0x06, 's', 'p', '/', '#', '/', 'r',
        0x00
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-4.7.1-3] '+' must occupy an entire topic level. */
TEST(decode_subscribe_bad_plus_placement_rejected)
{
    /* "a+b" - '+' embedded in a level (preceding-character check). */
    byte rx_buf[] = {
        0x82, 0x08,
        0x00, 0x01,
        0x00, 0x03, 'a', '+', 'b',
        0x00
    };
    /* "a/+b" - '+' at a valid level-start but trailed by a non-'/' byte
     * (follow-character check). */
    byte rx_buf2[] = {
        0x82, 0x09,
        0x00, 0x01,
        0x00, 0x04, 'a', '/', '+', 'b',
        0x00
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf2, (int)sizeof(rx_buf2), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-2.3.1-1] SUBSCRIBE must carry a non-zero Packet Identifier on the
 * receive path as well as the transmit path. */
TEST(decode_subscribe_packet_id_zero_rejected)
{
    byte rx_buf[] = {
        0x82, 0x06,
        0x00, 0x00,                    /* packet_id = 0 */
        0x00, 0x01,
        0x61,
        0x01
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}


#ifdef WOLFMQTT_V5
/* [MQTT-3.8.3] v5 SUBSCRIBE options byte carries QoS (bits 0-1), No Local
 * (bit 2), Retain As Published (bit 3), and Retain Handling (bits 4-5).
 * Hand-built wire with options = 0x2D (RH=2, RAP=1, NL=1, QoS=1). The
 * decoder must accept the packet and surface QoS. */
TEST(decode_subscribe_v5_options_byte_qos_extracted)
{
    /* Wire: type|flags=0x82, remaining=7, packet_id=0x0001, props_len=0x00,
     *       topic_len=0x0001, "a", options=0x2D. */
    byte rx_buf[] = {
        0x82, 0x07,
        0x00, 0x01,
        0x00,
        0x00, 0x01,
        0x61,
        0x2D
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(1, sub.packet_id);
    ASSERT_EQ(1, sub.topic_count);
    ASSERT_EQ(MQTT_QOS_1, topic_arr[0].qos);
}

/* MQTT v5 section 3.8.3.1: Requested QoS = 3 is reserved. The v3.1.1 test
 * above takes a different branch (protocol_level = 0), so without this
 * test the v5 `(options & 0x03) > MQTT_QOS_2` clause is only covered
 * transitively through the broader options-byte check. A refactor that
 * dropped the v5 QoS check on the assumption that the reserved-bits or
 * Retain-Handling checks subsume it would slip past CI silently. */
TEST(decode_subscribe_v5_qos3_rejected)
{
    byte rx_buf[] = {
        0x82, 0x07,
        0x00, 0x01,
        0x00,
        0x00, 0x01,
        0x61,
        0x03                            /* QoS = 3, other bits clear */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* MQTT v5 section 3.8.3.1: Retain Handling = 3 is reserved and MUST be
 * rejected. Bits 4-5 = 0b11 sets that condition. */
TEST(decode_subscribe_v5_retain_handling_3_rejected)
{
    byte rx_buf[] = {
        0x82, 0x07,
        0x00, 0x01,
        0x00,
        0x00, 0x01,
        0x61,
        0x30                            /* Retain Handling = 0b11 */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* MQTT v5 section 3.8.3.1: bits 6-7 of the options byte are reserved and MUST
 * be 0. Bits 0-5 are otherwise valid (QoS 0, RH=0, RAP=0, NL=0). */
TEST(decode_subscribe_v5_options_reserved_bits_rejected)
{
    byte rx_buf[] = {
        0x82, 0x07,
        0x00, 0x01,
        0x00,
        0x00, 0x01,
        0x61,
        0xC0                            /* reserved bits 6-7 set */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* The v5 SUBSCRIBE options byte carries No Local, Retain As Published and
 * Retain Handling (bits 2-5) alongside QoS (bits 0-1). Encode then decode
 * must preserve the full options byte via MqttTopic.sub_options. Covers
 * every valid combination: QoS 0-2 x NL x RAP x Retain Handling 0-2. */
TEST(subscribe_v5_options_roundtrip_all_combos)
{
    static const byte rh_vals[] = {
        MQTT_SUBSCRIBE_RETAIN_HANDLING_0,
        MQTT_SUBSCRIBE_RETAIN_HANDLING_1,
        MQTT_SUBSCRIBE_RETAIN_HANDLING_2
    };
    byte tx_buf[64];
    MqttSubscribe sub;
    MqttTopic topic;
    MqttSubscribe dec;
    MqttTopic dec_topic[1];
    int qos, nl, rap, rh_i;
    int enc_len, dec_len;
    byte want_opts;

    for (qos = MQTT_QOS_0; qos <= MQTT_QOS_2; qos++) {
        for (nl = 0; nl <= 1; nl++) {
            for (rap = 0; rap <= 1; rap++) {
                for (rh_i = 0;
                     rh_i < (int)(sizeof(rh_vals) / sizeof(rh_vals[0]));
                     rh_i++) {
                    want_opts = (byte)(
                        (nl  ? MQTT_SUBSCRIBE_NO_LOCAL : 0) |
                        (rap ? MQTT_SUBSCRIBE_RETAIN_AS_PUBLISHED : 0) |
                        rh_vals[rh_i]);

                    XMEMSET(&sub, 0, sizeof(sub));
                    XMEMSET(&topic, 0, sizeof(topic));
                    topic.topic_filter = "a";
                    topic.qos = (MqttQoS)qos;
                    topic.sub_options = want_opts;
                    sub.topics = &topic;
                    sub.topic_count = 1;
                    sub.packet_id = 1;
                    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

                    enc_len = MqttEncode_Subscribe(tx_buf, (int)sizeof(tx_buf),
                        &sub);
                    ASSERT_TRUE(enc_len > 0);
                    /* Last byte is the options byte: QoS (bits 0-1) plus the
                     * v5 option bits 2-5. */
                    ASSERT_EQ((int)((byte)qos | want_opts),
                        (int)tx_buf[enc_len - 1]);

                    XMEMSET(&dec, 0, sizeof(dec));
                    XMEMSET(dec_topic, 0, sizeof(dec_topic));
                    dec.topics = dec_topic;
                    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                    dec_len = MqttDecode_Subscribe(tx_buf, enc_len, &dec);
                    ASSERT_TRUE(dec_len > 0);
                    ASSERT_EQ(1, dec.topic_count);
                    ASSERT_EQ((int)qos, (int)dec_topic[0].qos);
                    ASSERT_EQ((int)want_opts, (int)dec_topic[0].sub_options);
                }
            }
        }
    }
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * MqttDecode_Unsubscribe (broker-side)
 * ============================================================================ */

/* [MQTT-1.5.3-2] / [MQTT-4.7.3-2]: a topic filter containing U+0000 in an
 * UNSUBSCRIBE must be rejected - MqttDecode_Unsubscribe shares the same
 * MqttDecode_String chokepoint that SUBSCRIBE uses. */
TEST(decode_unsubscribe_rejects_nul_in_filter)
{
    byte rx_buf[] = {
        0xA2, 0x07,
        0x00, 0x01,                    /* packet_id */
        0x00, 0x03, 'a', 0x00, 'b'     /* filter "a\0b" */
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.10.3-2] The Payload of an UNSUBSCRIBE packet MUST contain at
 * least one Topic Filter. Wire matches the issue's repro: type byte
 * 0xA2, remain_len=2, just the Packet Identifier with no topic elements.
 * Without the fix the decoder returned 4 with topic_count=0. */
TEST(decode_unsubscribe_empty_payload_rejected)
{
    byte rx_buf[] = {
        0xA2, 0x02,
        0x00, 0x01                     /* packet_id only - no topics */
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_V5
/* v5 section 3.10.3 carries the same minimum-cardinality requirement as
 * [MQTT-3.10.3-2]. Wire is remain_len=3 = packet_id + props_len=0. */
TEST(decode_unsubscribe_v5_empty_payload_rejected)
{
    byte rx_buf[] = {
        0xA2, 0x03,
        0x00, 0x01,                    /* packet_id */
        0x00                           /* properties length = 0 */
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    unsub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* A v5 UNSUBSCRIBE whose Properties block decodes cleanly but whose topic
 * filter is malformed must not leak the decoded property list. Mirrors the
 * SUBSCRIBE case: catches the invariant unsub.props == NULL on error. */
TEST(decode_unsubscribe_v5_props_freed_on_bad_filter)
{
    byte rx_buf[] = {
        0xA2, 0x0E,                        /* UNSUBSCRIBE, remain_len = 14 */
        0x00, 0x01,                        /* packet_id */
        0x07,                              /* props_len VBI = 7 */
        0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v', /* User Property k=v */
        0x00, 0x02, 'a', '#'               /* bad filter "a#" */
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    unsub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(unsub.props);
}

TEST(decode_unsubscribe_null_topics_allocates_no_props)
{
    byte rx_buf[] = {
        0xA2, 0x0D,                        /* UNSUBSCRIBE, remain_len = 13 */
        0x00, 0x01,                        /* packet_id */
        0x07,                              /* props_len VBI = 7 */
        0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v', /* User Property k=v */
        0x00, 0x01, 'a'                    /* topic filter "a" */
    };
    MqttUnsubscribe unsub;
    MqttProp* leaked;
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    unsub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    leaked = unsub.props;
    if (unsub.props != NULL) {
        MqttProps_Free(unsub.props);
        unsub.props = NULL;
    }
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_NULL(leaked);
}
#endif /* WOLFMQTT_V5 */

/* UNSUBSCRIBE shares the same Topic Filter syntax rules as SUBSCRIBE
 * ([MQTT-4.7.3-1], [MQTT-4.7.1-2], [MQTT-4.7.1-3]). The decoder uses
 * the same MqttPacket_TopicFilterValid helper so a single sample per
 * rule is enough - exhaustive coverage lives in the helper table test. */
TEST(decode_unsubscribe_empty_topic_filter_rejected)
{
    byte rx_buf[] = {
        0xA2, 0x04,
        0x00, 0x01,                    /* packet_id */
        0x00, 0x00                     /* topic_len = 0 */
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_unsubscribe_bad_plus_placement_rejected)
{
    /* "a+b" - '+' embedded in a level. */
    byte rx_buf[] = {
        0xA2, 0x07,
        0x00, 0x01,
        0x00, 0x03, 'a', '+', 'b'
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-2.3.1-1] UNSUBSCRIBE must carry a non-zero Packet Identifier on
 * the receive path as well as the transmit path. */
TEST(decode_unsubscribe_packet_id_zero_rejected)
{
    byte rx_buf[] = {
        0xA2, 0x05,
        0x00, 0x00,                    /* packet_id = 0 */
        0x00, 0x01, 'a'
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    unsub.topics = topic_arr;
    rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}
#endif /* WOLFMQTT_BROKER */

/* ============================================================================
 * QoS 2 next-ack arithmetic (PUBLISH_REC -> REL -> COMP)
 * ============================================================================ */

TEST(qos2_ack_arithmetic)
{
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REL,
              MQTT_PACKET_TYPE_PUBLISH_REC + 1);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_COMP,
              MQTT_PACKET_TYPE_PUBLISH_REL + 1);
    ASSERT_EQ(5, MQTT_PACKET_TYPE_PUBLISH_REC);
    ASSERT_EQ(6, MQTT_PACKET_TYPE_PUBLISH_REL);
    ASSERT_EQ(7, MQTT_PACKET_TYPE_PUBLISH_COMP);
}

/* ============================================================================
 * MqttDecode_SubscribeAck
 * ============================================================================ */

/* [MQTT-2.3.1-1] SUBACK and UNSUBACK echo the non-zero Packet Identifier of
 * the request they answer, so an identifier of 0 is a protocol violation.
 * v3.1.1 wire: SUBACK id 0 granting QoS 0; UNSUBACK id 0. */
TEST(decode_suback_unsuback_packet_id_zero_rejected)
{
    byte suback[] = { 0x90, 0x03, 0x00, 0x00, 0x00 };
    byte unsuback[] = { 0xB0, 0x02, 0x00, 0x00 };
    MqttSubscribeAck sub_ack;
    MqttUnsubscribeAck unsub_ack;

    XMEMSET(&sub_ack, 0, sizeof(sub_ack));
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, MqttDecode_SubscribeAck(suback,
        (int)sizeof(suback), &sub_ack));
    XMEMSET(&unsub_ack, 0, sizeof(unsub_ack));
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, MqttDecode_UnsubscribeAck(unsuback,
        (int)sizeof(unsuback), &unsub_ack));
}

TEST(decode_suback_valid)
{
    byte buf[5];
    MqttSubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    buf[1] = 3;
    buf[2] = 0;
    buf[3] = 1;
    buf[4] = MQTT_QOS_2;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_SubscribeAck(buf, 5, &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(1, ack.packet_id);
    ASSERT_EQ(MQTT_QOS_2, ack.return_codes[0]);
}

/* [MQTT-3.9.3-1] A SUBACK carries one return code per Topic Filter, and the
 * ack stores at most MAX_MQTT_TOPICS of them. A SUBACK with more must be
 * refused, as an UNSUBACK is, not truncated with the extra codes (here a
 * trailing 0x80 Failure) left unchecked. Wire: v3.1.1 SUBACK, Packet
 * Identifier 1, MAX_MQTT_TOPICS granted QoS 0 codes then one 0x80. */
TEST(decode_suback_more_codes_than_max_topics_rejected)
{
    byte buf[2 + 2 + MAX_MQTT_TOPICS + 1];
    MqttSubscribeAck ack;
    int rc;

    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    buf[1] = (byte)(2 + MAX_MQTT_TOPICS + 1);
    buf[2] = 0;
    buf[3] = 1;
    buf[sizeof(buf) - 1] = MQTT_SUBSCRIBE_ACK_CODE_FAILURE;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_SubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

TEST(decode_suback_multiple_return_codes)
{
    byte buf[7];
    MqttSubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    buf[1] = 5;
    buf[2] = 0;
    buf[3] = 1;
    buf[4] = MQTT_QOS_1;
    buf[5] = MQTT_QOS_2;
    buf[6] = MQTT_SUBSCRIBE_ACK_CODE_FAILURE;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_SubscribeAck(buf, 7, &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(1, ack.packet_id);
    ASSERT_EQ(MQTT_QOS_1, ack.return_codes[0]);
    ASSERT_EQ(MQTT_QOS_2, ack.return_codes[1]);
    ASSERT_EQ(MQTT_SUBSCRIBE_ACK_CODE_FAILURE, ack.return_codes[2]);
    ASSERT_EQ(3, ack.return_code_count);
}

TEST(decode_suback_malformed_remain_len_zero)
{
    byte buf[2];
    MqttSubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    buf[1] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_SubscribeAck(buf, 2, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_suback_malformed_remain_len_one)
{
    byte buf[3];
    MqttSubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    buf[1] = 1;
    buf[2] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_SubscribeAck(buf, 3, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-3.9.3-2] v3.1.1 SUBACK return codes are restricted to
 * {0x00, 0x01, 0x02, 0x80}. Wire carries a reserved value
 * (0x03 / 0x7F) in the payload. */
static void decode_suback_v311_reserved_helper(byte reserved_code)
{
    byte buf[5];
    MqttSubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    buf[1] = 3;
    buf[2] = 0;
    buf[3] = 1;
    buf[4] = reserved_code;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_SubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_suback_v311_reserved_code_0x03_rejected)
{
    decode_suback_v311_reserved_helper(0x03);
}

TEST(decode_suback_v311_reserved_code_0x7F_rejected)
{
    decode_suback_v311_reserved_helper(0x7F);
}

/* Pins all four spec-allowed v3.1.1 codes via MqttPacket_SubAckReturnCodeValid
 * so a future change to the helper's table catches every entry. */
TEST(suback_return_code_v311_allowed_set)
{
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x00, 0));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x01, 0));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x02, 0));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x80, 0));
    /* Reserved values out of the v3.1.1 set */
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0x03, 0));
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0x04, 0));
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0x7F, 0));
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0x81, 0));
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0xFF, 0));
}

#ifdef WOLFMQTT_V5
/* v5 section 3.9.3: SUBACK Reason Code set is broader. The decoder must accept
 * v5 reason codes that are not in the v3.1.1 set when protocol_level=5. */
TEST(decode_suback_v5_not_authorized_accepted)
{
    /* Wire: SUBACK type 0x90, remain_len = 4 (packet_id + props_len(0)
     * + 1 reason byte), packet_id=1, props_len=0, reason=0x87. */
    byte buf[] = { 0x90, 0x04, 0x00, 0x01, 0x00, 0x87 };
    MqttSubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_SubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0x87, ack.return_codes[0]);
}

/* A late OUT_OF_BUFFER return in the return-code payload block (payload_len >
 * buf_remain) reached after the v5 property block was already decoded must
 * release and NULL subscribe_ack->props. Wire: SUBACK remain_len=12 (claims a
 * 2-byte return-code payload) but the buffer ends right after a USER_PROPERTY,
 * so the declared payload overruns the supplied buffer. */
TEST(decode_suback_v5_props_freed_on_payload_overrun)
{
    byte buf[] = { 0x90, 0x0C, 0x00, 0x01, 0x07,
                   0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v' };
    MqttSubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_SubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_NULL(ack.props);
}

/* MQTT 5.0 section 3.9.2: the v5 SUBACK variable header is the Packet
 * Identifier followed by the Property Length, which is mandatory even when
 * zero (section 2.2.2.1). A packet carrying only the Packet Identifier is
 * malformed and must not decode as a SUBACK with zero reason codes. */
TEST(decode_suback_v5_missing_props_len_rejected)
{
    byte buf[] = {
        0x90, 0x02,                        /* SUBACK, remain_len = 2 */
        0x00, 0x01                         /* packet_id, nothing after it */
    };
    MqttSubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_SubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Pin v5's broadened set via the helper. */
TEST(suback_return_code_v5_allowed_set)
{
    byte v5 = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    /* QoS 0/1/2 and the spec-defined v5 reason codes. */
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x00, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x80, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x83, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x87, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x8F, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x91, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x97, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0x9E, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0xA1, v5));
    ASSERT_TRUE(MqttPacket_SubAckReturnCodeValid(0xA2, v5));
    /* Codes that aren't in the v5 SUBACK set either. */
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0x03, v5));
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0x81, v5));
    ASSERT_FALSE(MqttPacket_SubAckReturnCodeValid(0xFF, v5));
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * MqttDecode_PublishResp
 * ============================================================================ */

TEST(decode_publish_resp_valid)
{
    byte buf[4];
    MqttPublishResp resp;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_PUBLISH_ACK);
    buf[1] = 2;
    buf[2] = 0;
    buf[3] = 1;
    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, 4, MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(1, resp.packet_id);
}

TEST(decode_publish_resp_malformed_remain_len_zero)
{
    byte buf[2];
    MqttPublishResp resp;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_PUBLISH_ACK);
    buf[1] = 0;
    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, 2, MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_publish_resp_malformed_remain_len_one)
{
    byte buf[3];
    MqttPublishResp resp;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_PUBLISH_ACK);
    buf[1] = 1;
    buf[2] = 0;
    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, 3, MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* VBI continuation bit set on the last available buffer byte.
 * MqttDecode_FixedHeader is static, so exercise it via PUBCOMP. The VBI
 * decoder must be told it has rx_buf_len-1 bytes (header->len points at
 * rx_buf+1), otherwise it reads one byte past the end of the buffer. */
TEST(decode_publish_resp_vbi_continuation_oob)
{
    byte buf[2];
    MqttPublishResp resp;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_PUBLISH_COMP);
    buf[1] = 0x80;  /* VBI continuation bit set, no further bytes available */
    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* MQTT 3.1.1 sections 3.4-3.7: PUBACK/PUBREC/PUBREL/PUBCOMP have a fixed
 * Remaining Length of 2 (the Packet Identifier only). Any extra byte
 * after the Packet Identifier is malformed in v3.x. v5 sections 3.4-3.7
 * relaxes this with an optional Reason Code and Properties; the
 * `protocol_level` field on the response struct selects between the
 * strict and relaxed decoders. The wire carries an extra trailing
 * zero byte after the Packet Identifier. */
TEST(decode_puback_v311_extra_payload_rejected)
{
    byte buf[] = { 0x40, 0x03, 0x00, 0x07, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_pubrec_v311_extra_payload_rejected)
{
    byte buf[] = { 0x50, 0x03, 0x00, 0x07, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_REC, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_pubrel_v311_extra_payload_rejected)
{
    byte buf[] = { 0x62, 0x03, 0x00, 0x07, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_pubcomp_v311_extra_payload_rejected)
{
    byte buf[] = { 0x70, 0x03, 0x00, 0x07, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Positive cases for PUBREC/PUBREL/PUBCOMP - decode_publish_resp_valid
 * already covers PUBACK. Without these, a regression that flips the
 * length check into "always reject" would still leave 3/4 packet types
 * silently broken with only PUBACK signalling failure. */
TEST(decode_pubrec_v311_valid)
{
    byte buf[] = { 0x50, 0x02, 0x00, 0x07 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_REC, &resp);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(7, resp.packet_id);
}

TEST(decode_pubrel_v311_valid)
{
    byte buf[] = { 0x62, 0x02, 0x00, 0x07 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(7, resp.packet_id);
}

TEST(decode_pubcomp_v311_valid)
{
    byte buf[] = { 0x70, 0x02, 0x00, 0x07 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(7, resp.packet_id);
}

/* [MQTT-2.3.1-1] requires the Packet Identifier of a QoS > 0 PUBLISH to be
 * non-zero, and a publish response echoes the identifier of the PUBLISH it
 * acknowledges (sections 3.4.2, 3.5.2, 3.6.2, 3.7.2). A zero identifier can
 * therefore never name an in-flight exchange: it is a protocol violation, and
 * [MQTT-4.8.0-1] requires the receiver to close the Network Connection rather
 * than discard the packet as spurious.
 *
 * Wire layout, hand-built from section 3.4:
 *   0x40        fixed header, type 4 (PUBACK), reserved flags 0
 *   0x02        Remaining Length = 2
 *   0x00 0x00   Packet Identifier = 0, which the spec forbids
 */
TEST(decode_puback_packet_id_zero_rejected)
{
    byte buf[] = { 0x40, 0x02, 0x00, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

/* PUBREC, section 3.5: type 5, reserved flags 0. */
TEST(decode_pubrec_packet_id_zero_rejected)
{
    byte buf[] = { 0x50, 0x02, 0x00, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_REC, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

/* PUBREL, section 3.6: type 6, and [MQTT-3.6.1-1] fixes its reserved flags
 * at 0010, hence 0x62 rather than 0x60. */
TEST(decode_pubrel_packet_id_zero_rejected)
{
    byte buf[] = { 0x62, 0x02, 0x00, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

/* PUBCOMP, section 3.7: type 7, reserved flags 0. */
TEST(decode_pubcomp_packet_id_zero_rejected)
{
    byte buf[] = { 0x70, 0x02, 0x00, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
}

/* Positive control: Packet Identifier 1 is the smallest legal value and must
 * still decode, so the guard rejects only zero. */
TEST(decode_puback_packet_id_one_accepted)
{
    byte buf[] = { 0x40, 0x02, 0x00, 0x01 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(4, rc);
    ASSERT_EQ(1, resp.packet_id);
}

/* publish_resp == NULL takes the strict-length path even under
 * WOLFMQTT_V5: with no struct to consume reason_code/props, anything
 * beyond the Packet Identifier is unreachable extra payload. Pins the
 * `publish_resp == NULL` arm of the gate so a refactor that narrows the
 * predicate to `protocol_level < 5` cannot regress NULL callers. */
TEST(decode_puback_null_resp_extra_payload_rejected)
{
    byte buf[] = { 0x40, 0x03, 0x00, 0x07, 0x00 };
    int rc;

    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#ifdef WOLFMQTT_V5
/* v5 sections 3.4-3.7 explicitly allow longer PUBACK/PUBREC/PUBREL/PUBCOMP with
 * a Reason Code (1 byte) and a Properties block. Pins the v5 gate so the
 * v3.x exact-length check doesn't regress onto v5 - the wire is
 * remain_len = 4 = packet_id + reason_code + props_len(0). */
TEST(decode_puback_v5_with_reason_code_accepted)
{
    byte buf[] = { 0x40, 0x04, 0x00, 0x07, 0x00, 0x00 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(7, resp.packet_id);
    ASSERT_EQ(0, resp.reason_code);
    MqttProps_Free(resp.props);
}

/* MQTT 5.0 sections 3.4.2.1 and 3.7.2.1 list the Reason Codes each publish
 * response may carry; any other value is a Malformed Packet. 0x01 is not
 * defined for PUBACK, and 0x10 (No matching subscribers) is a PUBACK/PUBREC
 * code that PUBCOMP may not carry. */
TEST(decode_publish_resp_v5_undefined_reason_code_rejected)
{
    /* PUBACK, Remaining Length 3, Packet Identifier 7, Reason Code 0x01 */
    byte puback[] = { 0x40, 0x03, 0x00, 0x07, 0x01 };
    /* PUBCOMP, Remaining Length 3, Packet Identifier 7, Reason Code 0x10 */
    byte pubcomp[] = { 0x70, 0x03, 0x00, 0x07, 0x10 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_PublishResp(puback, (int)sizeof(puback),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(resp.props);

    XMEMSET(&resp, 0, sizeof(resp));
    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_PublishResp(pubcomp, (int)sizeof(pubcomp),
        MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(resp.props);
}

/* Remaining Length advertises a Reason Code but the supplied buffer stops
 * right after the Packet Identifier. The decoder must reject the short frame
 * instead of reading the reason-code byte out of bounds. */
TEST(decode_puback_v5_reason_code_past_buf_rejected)
{
    byte buf[4] = { 0x40, 0x03, 0x00, 0x05 };
    MqttPublishResp resp;
    int rc;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_PublishResp(buf, (int)sizeof(buf),
        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * MqttEncode_PublishResp fixed-header QoS bits
 *
 * MQTT-3.6.1-1: PUBREL fixed header reserved flags MUST be 0010 (QoS 1 bit).
 * All other publish response types (PUBACK/PUBREC/PUBCOMP) use QoS 0 flags.
 * ============================================================================ */

TEST(encode_publish_rel_has_qos1_flag)
{
    byte buf[8];
    MqttPublishResp resp;
    int enc_len;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.packet_id = 1;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    ASSERT_TRUE(enc_len > 0);

    /* Fixed header: packet type PUBREL (6) in upper nibble, QoS 1 in flags */
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REL,
              MQTT_PACKET_TYPE_GET(buf[0]));
    ASSERT_EQ(0x02, buf[0] & MQTT_PACKET_FLAG_QOS_MASK);
}

TEST(encode_publish_ack_has_qos0_flag)
{
    byte buf[8];
    MqttPublishResp resp;
    int enc_len;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.packet_id = 1;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
    ASSERT_TRUE(enc_len > 0);

    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_ACK,
              MQTT_PACKET_TYPE_GET(buf[0]));
    ASSERT_EQ(0x00, buf[0] & MQTT_PACKET_FLAG_QOS_MASK);
}

TEST(encode_publish_rec_has_qos0_flag)
{
    byte buf[8];
    MqttPublishResp resp;
    int enc_len;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.packet_id = 1;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_REC, &resp);
    ASSERT_TRUE(enc_len > 0);

    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REC,
              MQTT_PACKET_TYPE_GET(buf[0]));
    ASSERT_EQ(0x00, buf[0] & MQTT_PACKET_FLAG_QOS_MASK);
}

TEST(encode_publish_comp_has_qos0_flag)
{
    byte buf[8];
    MqttPublishResp resp;
    int enc_len;

    XMEMSET(&resp, 0, sizeof(resp));
    resp.packet_id = 1;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    ASSERT_TRUE(enc_len > 0);

    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_COMP,
              MQTT_PACKET_TYPE_GET(buf[0]));
    ASSERT_EQ(0x00, buf[0] & MQTT_PACKET_FLAG_QOS_MASK);
}

/* ============================================================================
 * MqttDecode_UnsubscribeAck
 * ============================================================================ */

TEST(decode_unsuback_valid)
{
    byte buf[4];
    MqttUnsubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK);
    buf[1] = 2;
    buf[2] = 0;
    buf[3] = 1;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_UnsubscribeAck(buf, 4, &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(1, ack.packet_id);
}

TEST(decode_unsuback_malformed_remain_len_zero)
{
    byte buf[2];
    MqttUnsubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK);
    buf[1] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_UnsubscribeAck(buf, 2, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_unsuback_malformed_remain_len_one)
{
    byte buf[3];
    MqttUnsubscribeAck ack;
    int rc;

    buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK);
    buf[1] = 1;
    buf[2] = 0;
    XMEMSET(&ack, 0, sizeof(ack));
    rc = MqttDecode_UnsubscribeAck(buf, 3, &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* A broker advertising a Remaining Length larger than the bytes actually
 * received must be rejected, not decoded - otherwise reason_code_count would
 * span past the buffer and the client's rejection scan reads out of bounds. */
TEST(decode_unsuback_truncated_remain_len_rejected)
{
    /* Remaining Length = 10, but only 3 bytes follow the 2-byte header. */
    byte buf[] = { 0xB0, 0x0A, 0x00, 0x01, 0x00 };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* Packet Identifier carried by the UNSUBACK length fixtures below. */
#define TEST_UNSUBACK_PACKET_ID 0x07
/* Remaining Length of the malformed fixture: the Packet Identifier plus one
 * payload byte that MQTT 3.1.1 section 3.11.3 does not allow. */
#define TEST_UNSUBACK_BAD_REMAIN_LEN (MQTT_DATA_LEN_SIZE + 1)

/* MQTT 3.1.1 section 3.11.1: UNSUBACK Remaining Length is fixed at 2 (the
 * Packet Identifier) and section 3.11.3: there is no payload. A trailing byte
 * is malformed and must not be swallowed as part of the packet. */
TEST(decode_unsuback_v311_extra_byte_rejected)
{
    byte buf[] = {
        MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK),
        TEST_UNSUBACK_BAD_REMAIN_LEN,
        0x00, TEST_UNSUBACK_PACKET_ID,
        0x00                               /* payload byte: not allowed */
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* Positive control for the exact-length rule: the same UNSUBACK without the
 * trailing byte decodes, and its length is the fixed header plus the Packet
 * Identifier and nothing else. */
TEST(decode_unsuback_v311_exact_len_accepted)
{
    byte buf[] = {
        MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK),
        MQTT_DATA_LEN_SIZE,
        0x00, TEST_UNSUBACK_PACKET_ID
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_PACKET_HEADER_MIN_SIZE + MQTT_DATA_LEN_SIZE, rc);
    ASSERT_EQ(TEST_UNSUBACK_PACKET_ID, ack.packet_id);
}

#ifdef WOLFMQTT_V5
/* The exact-length rule is v3.1.1-only: at protocol level 5 the bytes after
 * the Packet Identifier are the Property Length and the Reason Codes. */
TEST(decode_unsuback_v5_longer_body_still_accepted)
{
    byte buf[] = {
        MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK),
        MQTT_DATA_LEN_SIZE + 2,            /* packet_id, props_len, 1 reason */
        0x00, TEST_UNSUBACK_PACKET_ID,
        0x00,                              /* props_len = 0 */
        MQTT_REASON_SUCCESS                /* one reason code per filter */
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    /* The whole packet is consumed, unlike the v3.1.1 case above. */
    ASSERT_EQ((int)sizeof(buf), rc);
    ASSERT_EQ(TEST_UNSUBACK_PACKET_ID, ack.packet_id);
    ASSERT_EQ(1, ack.reason_code_count);
    ASSERT_EQ(MQTT_REASON_SUCCESS, ack.reason_codes[0]);
}

/* A v5 UNSUBACK carries one reason code per topic filter after the
 * properties block. The decoder must expose the count and bytes so the
 * client can detect a rejection (high-bit code), mirroring SUBSCRIBE. */
TEST(decode_unsuback_v5_reason_codes)
{
    byte buf[] = {
        0xB0, 0x05,                        /* UNSUBACK, remain_len = 5 */
        0x00, 0x01,                        /* packet_id */
        0x00,                              /* props_len = 0 */
        0x00, 0x87                         /* success, NOT_AUTHORIZED */
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(2, ack.reason_code_count);
    ASSERT_TRUE(ack.reason_codes != NULL);
    ASSERT_EQ(0x00, ack.reason_codes[0]);
    ASSERT_EQ(0x87, ack.reason_codes[1]);
}

/* The decoded UNSUBACK reason codes belong to the ack object, as the SUBACK
 * return codes do. In multithread builds another thread may read the next
 * packet into the shared rx_buf before the unsubscribing thread inspects
 * them, so they must not point into the receive buffer. */
/* The ack keeps at most MAX_MQTT_TOPICS reason codes, so an UNSUBACK with
 * more must be rejected rather than report a reason_code_count larger than
 * the stored codes. Wire: UNSUBACK, packet id 1, props_len 0, then
 * MAX_MQTT_TOPICS + 1 Success codes. */
TEST(decode_unsuback_v5_too_many_reason_codes_rejected)
{
    byte buf[2 + 3 + MAX_MQTT_TOPICS + 1];
    MqttUnsubscribeAck ack;

    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = 0xB0;
    buf[1] = (byte)(3 + MAX_MQTT_TOPICS + 1);  /* remain_len < 128 */
    buf[3] = 0x01;                             /* packet_id = 1 */
    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, MqttDecode_UnsubscribeAck(buf,
        (int)sizeof(buf), &ack));
    ASSERT_NULL(ack.props);
}

/* MQTT 5.0 section 3.11.3: one reason code per Topic Filter. A count of
 * 65537 must be rejected as too many, not narrowed to 16 bits (1) and
 * accepted. Wire: UNSUBACK, Remaining Length 65540 (VBI 0x84 0x80 0x04),
 * packet id 1, props_len 0, then 65537 Success codes. */
TEST(decode_unsuback_v5_reason_code_count_not_truncated)
{
    static byte buf[1 + 3 + 3 + 65537];
    MqttUnsubscribeAck ack;
    int pos = 0;
    int vbi;

    XMEMSET(buf, 0, sizeof(buf));
    buf[pos++] = 0xB0;
    vbi = MqttEncode_Vbi(&buf[pos], 3 + 65537);
    ASSERT_EQ(3, vbi);
    pos += vbi;
    buf[pos++] = 0x00;
    buf[pos++] = 0x01;                         /* packet_id = 1 */
    buf[pos++] = 0x00;                         /* props_len = 0 */
    pos += 65537;                              /* Success codes */
    ASSERT_EQ((int)sizeof(buf), pos);

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, MqttDecode_UnsubscribeAck(buf,
        (int)sizeof(buf), &ack));
    ASSERT_NULL(ack.props);
}

TEST(decode_unsuback_v5_reason_codes_survive_rx_buf_reuse)
{
    byte buf[] = {
        0xB0, 0x05,                        /* UNSUBACK, remain_len = 5 */
        0x00, 0x01,                        /* packet_id */
        0x00,                              /* props_len = 0 */
        0x00, 0x87                         /* success, NOT_AUTHORIZED */
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(2, ack.reason_code_count);

    /* The next inbound packet lands in the same buffer */
    XMEMSET(buf, 0xA5, sizeof(buf));
    ASSERT_TRUE(ack.reason_codes != NULL);
    ASSERT_EQ(0x00, ack.reason_codes[0]);
    ASSERT_EQ(0x87, ack.reason_codes[1]);
}

/* A v5 UNSUBACK whose property length runs past its own Remaining Length must
 * be rejected even when the caller buffer holds trailing bytes from the next
 * packet: consuming them would push past the packet and underflow
 * reason_code_count. props_len=3 but only one packet byte follows it. */
TEST(decode_unsuback_v5_props_past_remain_len_rejected)
{
    byte buf[] = {
        0xB0, 0x04,                        /* UNSUBACK, remain_len = 4 */
        0x00, 0x01,                        /* packet_id */
        0x03,                              /* props_len = 3 (overruns packet) */
        0x1F,                              /* last byte inside Remaining Length */
        0x00, 0x00                         /* trailing bytes from next packet */
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* MQTT 5.0 section 3.11.2: the v5 UNSUBACK variable header is the Packet
 * Identifier followed by the mandatory Property Length (section 2.2.2.1). A
 * packet carrying only the Packet Identifier is malformed. */
TEST(decode_unsuback_v5_missing_props_len_rejected)
{
    byte buf[] = {
        0xB0, 0x02,                        /* UNSUBACK, remain_len = 2 */
        0x00, 0x01                         /* packet_id, nothing after it */
    };
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_V5 */

#ifdef WOLFMQTT_BROKER
/* [MQTT-2.3.1-1] An UNSUBACK Packet Identifier must be non-zero. */
TEST(encode_unsuback_packet_id_zero_rejected)
{
    byte buf[16];
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    XMEMSET(buf, 0xA5, sizeof(buf));
    rc = MqttEncode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(0xA5, buf[0]);
}
#endif /* WOLFMQTT_BROKER */

#if defined(WOLFMQTT_BROKER) && defined(WOLFMQTT_V5)
/* [MQTT-4.8.0-1] An UNSUBACK Reason Code outside the set in MQTT 5.0
 * section 3.11.3 must not be serialized. */
TEST(encode_unsuback_v5_reserved_reason_code_rejected)
{
    byte buf[16];
    byte reason_code = MQTT_REASON_GRANTED_QOS_1;
    MqttUnsubscribeAck ack;
    int rc;

    XMEMSET(&ack, 0, sizeof(ack));
    XMEMSET(buf, 0xA5, sizeof(buf));
    ack.packet_id = 1;
    ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    ack.reason_codes = &reason_code;
    ack.reason_code_count = 1;

    rc = MqttEncode_UnsubscribeAck(buf, (int)sizeof(buf), &ack);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0xA5, buf[0]);
}
#endif /* WOLFMQTT_BROKER && WOLFMQTT_V5 */

/* ============================================================================
 * MqttDecode_Ping (PINGRESP) and MqttDecode_Disconnect length validation
 *
 * MQTT 3.1.1 section 3.13 / section 3.14 and v5 section 3.13: PINGRESP has no variable header
 * and no payload. v3.1.1 section 3.14: DISCONNECT also has none. The decoders
 * must reject Remaining Length != 0; otherwise a peer can smuggle in
 * trailing bytes that downstream code silently drops.
 * ============================================================================ */

TEST(decode_pingresp_valid)
{
    byte buf[] = { 0xD0, 0x00 };
    MqttPing ping;
    int rc;

    XMEMSET(&ping, 0, sizeof(ping));
    rc = MqttDecode_Ping(buf, (int)sizeof(buf), &ping);
    ASSERT_EQ(2, rc);
}

/* PINGRESP with one trailing byte - must be rejected as malformed.
 * Without the fix the decoder returned 3 (the packet length). */
TEST(decode_pingresp_nonzero_remain_len_rejected)
{
    byte buf[] = { 0xD0, 0x01, 0x00 };
    MqttPing ping;
    int rc;

    XMEMSET(&ping, 0, sizeof(ping));
    rc = MqttDecode_Ping(buf, (int)sizeof(buf), &ping);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

#if defined(WOLFMQTT_BROKER) && !defined(WOLFMQTT_V5)
TEST(decode_disconnect_v311_valid)
{
    byte buf[] = { 0xE0, 0x00 };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_EQ(2, rc);
}

/* v3.1.1 DISCONNECT with one trailing byte must be rejected as
 * malformed. The v3.1.1 spec defines DISCONNECT as fixed-header-only;
 * the WOLFMQTT_V5 decoder below legitimately accepts a Reason Code and
 * Properties. */
TEST(decode_disconnect_v311_nonzero_remain_len_rejected)
{
    byte buf[] = { 0xE0, 0x01, 0x00 };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* MQTT 3.1.1 section 3.14.1 / [MQTT-2.2.2-2]: DISCONNECT fixed-header low
 * nibble MUST be 0000. Wire 0xE1 sets bit 0 of the reserved nibble.
 * The check fires inside MqttDecode_FixedHeader via
 * MqttPacket_FixedHeaderFlagsValid; this test pins the per-decoder
 * surface so a future caller that builds its own header path can't
 * silently accept a malformed disconnect. */
TEST(decode_disconnect_v311_invalid_fixed_header_flags_rejected)
{
    byte buf[] = { 0xE1, 0x00 };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}
#endif /* WOLFMQTT_BROKER && !WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* v5 section 3.14 keeps the same fixed-header reserved-flag rule. Pins the v5
 * decoder against the same regression on its independent code path. */
TEST(decode_disconnect_v5_invalid_fixed_header_flags_rejected)
{
    byte buf[] = { 0xE1, 0x00 };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* v5 section 3.14: DISCONNECT may carry an optional Reason Code (1 byte) and a
 * Properties block. Pins the v5 decoder against a regression that would
 * tighten the v3.1.1 remain_len rule onto v5 by mistake. Wire is
 * remain_len = 2 = reason_code + props_len=0. */
TEST(decode_disconnect_v5_with_reason_code_accepted)
{
    byte buf[] = {
        0xE0, 0x02,
        0x00,                           /* reason code = Normal Disc */
        0x00                            /* properties length = 0 */
    };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_TRUE(rc > 0);
    ASSERT_EQ(0, disc.reason_code);
    MqttProps_Free(disc.props);
}

/* [MQTT-3.14.2-1] A DISCONNECT Reason Code must be one of Table 3-10; 0x05
 * is not defined there. */
TEST(decode_disconnect_v5_undefined_reason_code_rejected)
{
    byte buf[] = {
        0xE0, 0x02,
        0x05,                           /* undefined reason code */
        0x00                            /* properties length = 0 */
    };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(disc.props);
}

/* Remaining Length advertises a Reason Code but the supplied buffer is only
 * the fixed header. The decoder must reject the short frame instead of
 * reading the reason-code byte out of bounds. */
TEST(decode_disconnect_v5_reason_code_past_buf_rejected)
{
    byte buf[2] = { 0xE0, 0x01 };
    MqttDisconnect disc;
    int rc;

    XMEMSET(&disc, 0, sizeof(disc));
    rc = MqttDecode_Disconnect(buf, (int)sizeof(buf), &disc);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
}

/* [MQTT-3.14.2-1] Table 3-10 is the complete DISCONNECT Reason Code
 * allow-list. Each nonzero code is encoded as the sole variable-header byte. */
TEST(encode_disconnect_v5_reason_code_allowed_set)
{
    static const byte allowed[] = {
        MQTT_REASON_SUCCESS,
        MQTT_REASON_DISCONNECT_W_WILL_MSG,
        MQTT_REASON_UNSPECIFIED_ERR,
        MQTT_REASON_MALFORMED_PACKET,
        MQTT_REASON_PROTOCOL_ERR,
        MQTT_REASON_IMPL_SPECIFIC_ERR,
        MQTT_REASON_NOT_AUTHORIZED,
        MQTT_REASON_SERVER_BUSY,
        MQTT_REASON_SERVER_SHUTTING_DOWN,
        MQTT_REASON_KEEP_ALIVE_TIMEOUT,
        MQTT_REASON_SESSION_TAKEN_OVER,
        MQTT_REASON_TOPIC_FILTER_INVALID,
        MQTT_REASON_TOPIC_NAME_INVALID,
        MQTT_REASON_RX_MAX_EXCEEDED,
        MQTT_REASON_TOPIC_ALIAS_INVALID,
        MQTT_REASON_PACKET_TOO_LARGE,
        MQTT_REASON_MSG_RATE_TOO_HIGH,
        MQTT_REASON_QUOTA_EXCEEDED,
        MQTT_REASON_ADMIN_ACTION,
        MQTT_REASON_PAYLOAD_FORMAT_INVALID,
        MQTT_REASON_RETAIN_NOT_SUPPORTED,
        MQTT_REASON_QOS_NOT_SUPPORTED,
        MQTT_REASON_USE_ANOTHER_SERVER,
        MQTT_REASON_SERVER_MOVED,
        MQTT_REASON_SS_NOT_SUPPORTED,
        MQTT_REASON_CON_RATE_EXCEED,
        MQTT_REASON_MAX_CON_TIME,
        MQTT_REASON_SUB_ID_NOT_SUP,
        MQTT_REASON_WILDCARD_SUB_NOT_SUP
    };
    MqttDisconnect disc;
    byte buf[16];
    size_t i;

    for (i = 0; i < sizeof(allowed); i++) {
        int rc;

        XMEMSET(&disc, 0, sizeof(disc));
        XMEMSET(buf, 0xA5, sizeof(buf));
        disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        disc.reason_code = allowed[i];
        rc = MqttEncode_Disconnect(buf, (int)sizeof(buf), &disc);
        ASSERT_EQ(MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_DISCONNECT), buf[0]);
        if (allowed[i] == MQTT_REASON_SUCCESS) {
            ASSERT_EQ(2, rc);
            ASSERT_EQ(0, buf[1]);
        }
        else {
            ASSERT_EQ(3, rc);
            ASSERT_EQ(1, buf[1]);
            ASSERT_EQ(allowed[i], buf[2]);
        }
    }
}

/* [MQTT-3.14.2-1] Values assigned only to other packet types are reserved
 * for DISCONNECT and must not be emitted. */
TEST(encode_disconnect_v5_reason_code_out_of_table_rejected)
{
    static const byte invalid[] = {
        MQTT_REASON_GRANTED_QOS_1,
        MQTT_REASON_CONT_AUTH,
        MQTT_REASON_BAD_AUTH_METHOD,
        MQTT_REASON_PACKET_ID_NOT_FOUND,
        0xFF
    };
    MqttDisconnect disc;
    byte buf[16];
    size_t i;

    for (i = 0; i < sizeof(invalid); i++) {
        int rc;

        XMEMSET(&disc, 0, sizeof(disc));
        XMEMSET(buf, 0xA5, sizeof(buf));
        disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        disc.reason_code = invalid[i];
        rc = MqttEncode_Disconnect(buf, (int)sizeof(buf), &disc);
        ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
        ASSERT_EQ(0xA5, buf[0]);
    }
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * Fixed-header reserved-flag validation [MQTT-2.2.2-2]
 *
 * The first byte of every MQTT packet packs the type (high nibble) and a
 * reserved-flag nibble. Most packet types fix that nibble to a single
 * required value; PUBLISH carries DUP/QoS/RETAIN. Invalid values MUST be
 * treated as malformed and cause the receiver to close the connection.
 *
 * MqttPacket_FixedHeaderFlagsValid is the single source of truth used by
 * MqttDecode_FixedHeader (covers SUBSCRIBE, UNSUBSCRIBE, PUBREL, etc.) and
 * by the broker dispatch (covers types with no decoder: PUBACK, PUBCOMP,
 * PINGREQ, DISCONNECT). These tests pin both surfaces.
 * ============================================================================ */

TEST(fixed_header_flags_valid_canonical_values)
{
    /* Canonical first-byte values for each fixed-flag packet type. */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x10)); /* CONNECT */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x20)); /* CONNACK */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x40)); /* PUBACK */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x50)); /* PUBREC */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x62)); /* PUBREL */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x70)); /* PUBCOMP */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x82)); /* SUBSCRIBE */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x90)); /* SUBACK */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0xA2)); /* UNSUBSCRIBE */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0xB0)); /* UNSUBACK */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0xC0)); /* PINGREQ */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0xD0)); /* PINGRESP */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0xE0)); /* DISCONNECT */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0xF0)); /* AUTH (v5) */
}

/* Type 0 (RESERVED) is not a defined MQTT packet type. The helper must
 * reject it so callers - including the broker pre-dispatch check - can
 * treat any accepted byte as a known type. */
TEST(fixed_header_flags_valid_reserved_type_rejected)
{
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x00));
    /* Every flag-nibble combination on the reserved type must be
     * rejected - the type itself is the failure, not the nibble. */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x01));
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x0F));
}

#ifdef WOLFMQTT_BROKER
/* Reserved-type packet on the wire - broker pre-dispatch must reject
 * via the FixedHeaderFlagsValid gate. Exercises the decoder boundary
 * separately from the helper unit test above. */
TEST(decode_fixed_header_reserved_type_rejected)
{
    /* SUBSCRIBE wire shape but type byte set to RESERVED (0x00).
     * MqttDecode_Subscribe runs MqttDecode_FixedHeader with the
     * expected type SUBSCRIBE, so the type-mismatch path returns
     * MQTT_CODE_ERROR_PACKET_TYPE first; that is correct on this
     * decoder path. The broker dispatch path uses
     * MqttPacket_FixedHeaderFlagsValid directly and is covered by the
     * helper test above. */
    byte rx_buf[] = {
        0x00, 0x06,
        0x00, 0x01,
        0x00, 0x01, 'a',
        0x01
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_TRUE(rc < 0);
}
#endif /* WOLFMQTT_BROKER */

TEST(fixed_header_flags_valid_zero_required_rejects_nonzero)
{
    /* Types whose reserved nibble MUST be 0000. Each non-zero permutation
     * is malformed. */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x11)); /* CONNECT */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x18));
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x21)); /* CONNACK */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x42)); /* PUBACK */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x52)); /* PUBREC */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x72)); /* PUBCOMP */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x91)); /* SUBACK */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0xB2)); /* UNSUBACK */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0xC1)); /* PINGREQ */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0xD1)); /* PINGRESP */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0xE2)); /* DISCONNECT */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0xFF)); /* AUTH */
}

TEST(fixed_header_flags_valid_two_required_rejects_other)
{
    /* [MQTT-3.6.1-1] PUBREL, [MQTT-3.8.1-1] SUBSCRIBE, [MQTT-3.10.1-1]
     * UNSUBSCRIBE all require the low nibble = 0010. Any other value is
     * malformed. */
    int v;
    for (v = 0x60; v <= 0x6F; v++) {
        if (v == 0x62) continue;
        ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid((byte)v));
    }
    for (v = 0x80; v <= 0x8F; v++) {
        if (v == 0x82) continue;
        ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid((byte)v));
    }
    for (v = 0xA0; v <= 0xAF; v++) {
        if (v == 0xA2) continue;
        ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid((byte)v));
    }
}

TEST(fixed_header_flags_valid_publish_qos_and_dup)
{
    /* PUBLISH carries DUP/QoS/RETAIN: 0x3X where X = DUP|QoS|RETAIN. */
    /* QoS 0..2 with DUP=0 are all legal regardless of RETAIN. */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x30)); /* QoS0, no DUP */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x31)); /* QoS0, RETAIN */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x32)); /* QoS1 */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x33)); /* QoS1, RETAIN */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x34)); /* QoS2 */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x35)); /* QoS2, RETAIN */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x3A)); /* QoS1, DUP */
    ASSERT_EQ(1, MqttPacket_FixedHeaderFlagsValid(0x3C)); /* QoS2, DUP */

    /* [MQTT-3.3.1-4] QoS = 3 (bits 1-2 = 11) is reserved/malformed. */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x36));
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x37));
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x3E));
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x3F));

    /* [MQTT-3.3.1-2] DUP MUST be 0 when QoS = 0. */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x38)); /* QoS0, DUP=1 */
    ASSERT_EQ(0, MqttPacket_FixedHeaderFlagsValid(0x39)); /* QoS0, DUP, RET */
}

/* End-to-end: the SUBSCRIBE decoder rejects each invalid first-byte
 * variant cited in the issue report (0x80, 0x81, 0x83) and the broker's
 * dispatch uses the same helper, so both surfaces close the connection. */
#ifdef WOLFMQTT_BROKER
TEST(decode_subscribe_invalid_fixed_header_flags)
{
    /* Body matches the valid SUBSCRIBE wire from decode_subscribe_v311_
     * single_topic; only the leading type+flags byte varies. */
    byte rx_buf[] = {
        0x82, 0x06,
        0x00, 0x01,
        0x00, 0x01,
        0x61,
        0x01
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;
    byte invalid[] = { 0x80, 0x81, 0x83, 0x84, 0x86, 0x88, 0x8F };
    size_t i;

    for (i = 0; i < sizeof(invalid); i++) {
        rx_buf[0] = invalid[i];
        XMEMSET(&sub, 0, sizeof(sub));
        XMEMSET(topic_arr, 0, sizeof(topic_arr));
        sub.topics = topic_arr;
        rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
        ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    }
}

TEST(decode_unsubscribe_invalid_fixed_header_flags)
{
    /* Wire: type|flags=0xA2, remaining=5, packet_id=0x0001, topic_len=0x0001,
     * "a". Per [MQTT-3.10.1-1] only 0xA2 is legal. */
    byte rx_buf[] = {
        0xA2, 0x05,
        0x00, 0x01,
        0x00, 0x01,
        0x61
    };
    MqttUnsubscribe unsub;
    MqttTopic topic_arr[1];
    int rc;
    byte invalid[] = { 0xA0, 0xA1, 0xA3, 0xA4, 0xA6, 0xA8, 0xAF };
    size_t i;

    for (i = 0; i < sizeof(invalid); i++) {
        rx_buf[0] = invalid[i];
        XMEMSET(&unsub, 0, sizeof(unsub));
        XMEMSET(topic_arr, 0, sizeof(topic_arr));
        unsub.topics = topic_arr;
        rc = MqttDecode_Unsubscribe(rx_buf, (int)sizeof(rx_buf), &unsub);
        ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    }
}
#endif /* WOLFMQTT_BROKER */

TEST(decode_pubrel_invalid_fixed_header_flags)
{
    /* Wire: type|flags=0x62, remain=2, packet_id=0x0001. */
    byte rx_buf[] = { 0x62, 0x02, 0x00, 0x01 };
    MqttPublishResp resp;
    int rc;

    rx_buf[0] = 0x60; /* PUBREL with reserved nibble = 0000 */
    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(rx_buf, (int)sizeof(rx_buf),
            MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);

    rx_buf[0] = 0x63;
    XMEMSET(&resp, 0, sizeof(resp));
    rc = MqttDecode_PublishResp(rx_buf, (int)sizeof(rx_buf),
            MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_publish_qos3_rejected)
{
    /* [MQTT-3.3.1-4] QoS 3 (reserved) MUST be treated as malformed. */
    byte buf[] = { 0x36, 7,
                   0x00, 0x03, 'a', '/', 'b',
                   'H', 'I' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

TEST(decode_publish_qos0_with_dup_rejected)
{
    /* [MQTT-3.3.1-2] DUP MUST be 0 when QoS = 0. */
    byte buf[] = { 0x38, 5,
                   0x00, 0x03, 'a', '/', 'b' };
    MqttPublish pub;
    int rc;

    XMEMSET(&pub, 0, sizeof(pub));
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* ============================================================================
 * MqttEncode/Decode_PublishResp v5 roundtrip
 * ============================================================================ */

#ifdef WOLFMQTT_V5
TEST(publish_resp_v5_success_with_props_roundtrip)
{
    byte buf[256];
    MqttPublishResp enc, dec;
    MqttProp prop;
    int enc_len, dec_len;
    char reason_str[] = "ok";

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_REASON_STR;
    prop.data_str.str = reason_str;
    prop.data_str.len = (word16)XSTRLEN(reason_str);
    prop.next = NULL;
    enc.packet_id = 1;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = MQTT_REASON_SUCCESS;
    enc.props = &prop;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    dec_len = MqttDecode_PublishResp(buf, enc_len,
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &dec);
    ASSERT_TRUE(dec_len > 0);
    ASSERT_EQ(1, dec.packet_id);
    ASSERT_EQ(MQTT_REASON_SUCCESS, dec.reason_code);
    if (dec.props) {
        MqttProps_Free(dec.props);
    }
}

TEST(publish_resp_v5_error_no_props_roundtrip)
{
    byte buf[256];
    MqttPublishResp enc, dec;
    int enc_len, dec_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.packet_id = 2;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = 0x80;  /* Unspecified error */
    enc.props = NULL;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    dec_len = MqttDecode_PublishResp(buf, enc_len,
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &dec);
    ASSERT_TRUE(dec_len > 0);
    ASSERT_EQ(0x80, dec.reason_code);
}

TEST(publish_resp_v5_success_no_props_roundtrip)
{
    byte buf[256];
    MqttPublishResp enc, dec;
    int enc_len, dec_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.packet_id = 3;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = MQTT_REASON_SUCCESS;
    enc.props = NULL;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    dec_len = MqttDecode_PublishResp(buf, enc_len,
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &dec);
    ASSERT_TRUE(dec_len > 0);
    ASSERT_EQ(MQTT_REASON_SUCCESS, dec.reason_code);
}

/* [MQTT-1.5.3-1] MqttEncode_Props must reject ill-formed UTF-8 in a STRING
 * property value before emitting, symmetric with MqttDecode_Props. Exercised
 * in the length-computation pass (buf == NULL), where the error propagates. */
TEST(encode_props_string_invalid_utf8_rejected)
{
    MqttProp prop;
    char bad[] = { 'a', (char)0x80, '\0' }; /* lone continuation byte */
    int rc;

    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_CONTENT_TYPE;
    prop.data_str.str = bad;
    prop.data_str.len = 2;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* [MQTT-1.5.3-1] Both members of a User Property (name and value) are MQTT
 * UTF-8 strings; ill-formed UTF-8 in either must be rejected. Covers each
 * member independently so validating only one would fail. */
TEST(encode_props_user_prop_invalid_utf8_rejected)
{
    MqttProp prop;
    char good[] = { 'k', '\0' };
    char bad[] = { (char)0x80, '\0' };      /* lone continuation byte */
    int rc;

    /* Ill-formed value, well-formed name. */
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_USER_PROP;
    prop.data_str.str = good;
    prop.data_str.len = 1;
    prop.data_str2.str = bad;
    prop.data_str2.len = 1;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);

    /* Ill-formed name, well-formed value. */
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_USER_PROP;
    prop.data_str.str = bad;
    prop.data_str.len = 1;
    prop.data_str2.str = good;
    prop.data_str2.len = 1;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
}

/* MQTT 5.0 section 2.2.2.2 permits repeated User Property and repeated
 * Subscription Identifier in PUBLISH; other properties are singletons. */
TEST(encode_props_duplicate_repeatability)
{
    MqttProp first;
    MqttProp second;
    char key[] = "key";
    char value[] = "value";
    int rc;

    XMEMSET(&first, 0, sizeof(first));
    XMEMSET(&second, 0, sizeof(second));
    first.type = MQTT_PROP_TOPIC_ALIAS;
    first.data_short = 1;
    first.next = &second;
    second.type = MQTT_PROP_TOPIC_ALIAS;
    second.data_short = 2;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &first, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    first.type = MQTT_PROP_SUBSCRIPTION_ID;
    first.data_int = 1;
    second.type = MQTT_PROP_SUBSCRIPTION_ID;
    second.data_int = 2;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_SUBSCRIBE, &first, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &first, NULL);
    ASSERT_TRUE(rc > 0);

    first.type = MQTT_PROP_USER_PROP;
    first.data_str.str = key;
    first.data_str.len = (word16)XSTRLEN(key);
    first.data_str2.str = value;
    first.data_str2.len = (word16)XSTRLEN(value);
    second.type = MQTT_PROP_USER_PROP;
    second.data_str.str = key;
    second.data_str.len = (word16)XSTRLEN(key);
    second.data_str2.str = value;
    second.data_str2.len = (word16)XSTRLEN(value);
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &first, NULL);
    ASSERT_TRUE(rc > 0);
}

/* Every MQTT 5 Byte property is Boolean-valued: its only legal values are 0 and
 * 1 (Maximum QoS uses the same {0,1} domain, absence signals QoS 2). The
 * encoder must reject any other value so it cannot emit a property a peer
 * treats as a Protocol Error. Exercised in the length pass (buf == NULL). */
TEST(encode_props_boolean_byte_out_of_range_rejected)
{
    MqttProp prop;
    int rc;

    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_REQ_RESP_INFO;
    prop.data_byte = 2;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_RETAIN_AVAIL;
    prop.data_byte = 2;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_MAX_QOS;
    prop.data_byte = 2;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    /* A legal value still encodes. */
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_RETAIN_AVAIL;
    prop.data_byte = 1;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK, &prop, NULL);
    ASSERT_TRUE(rc > 0);
}

/* MQTT 5.0 sections 3.1.2.11.3 and 3.2.2.3.3: a Receive Maximum of 0 is a
 * Protocol Error in both CONNECT and CONNACK. The encoder must refuse it in
 * the length pass (buf == NULL) and the output pass. */
TEST(encode_props_receive_max_zero_rejected)
{
    MqttProp prop;
    byte buf[8];
    /* Receive Maximum = 1: identifier 0x21, Two Byte Integer 0x0001
     * (MQTT 5.0 sections 2.2.2.2 and 1.5.2) */
    static const byte expect[] = { 0x21, 0x00, 0x01 };
    int rc;

    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_RECEIVE_MAX;
    prop.data_short = 0;
    prop.next = NULL;
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT, &prop, buf);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK, &prop, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT_ACK, &prop, buf);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);

    /* The smallest legal value still encodes. */
    prop.data_short = 1;
    XMEMSET(buf, 0, sizeof(buf));
    rc = MqttEncode_Props(MQTT_PACKET_TYPE_CONNECT, &prop, buf);
    ASSERT_EQ((int)sizeof(expect), rc);
    ASSERT_EQ(0, XMEMCMP(buf, expect, sizeof(expect)));
}

/* ============================================================================
 * MqttEncode/Decode_Auth roundtrip
 *
 * Every reason code accepted by MqttEncode_Auth must round-trip through
 * MqttDecode_Auth. MQTT 5.0 section 3.15.1 lists SUCCESS (0x00), CONT_AUTH
 * (0x18), and REAUTH (0x19) as valid AUTH reason codes.
 * ============================================================================ */

static void auth_roundtrip_with_method(byte reason_code)
{
    byte buf[256];
    MqttAuth enc, dec;
    MqttProp prop;
    int enc_len, dec_len;
    char auth_method[] = "SCRAM-SHA-256";

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_AUTH_METHOD;
    prop.data_str.str = auth_method;
    prop.data_str.len = (word16)XSTRLEN(auth_method);
    prop.next = NULL;
    enc.reason_code = reason_code;
    enc.props = &prop;

    enc_len = MqttEncode_Auth(buf, (int)sizeof(buf), &enc);
    ASSERT_TRUE(enc_len > 0);

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Auth(buf, enc_len, &dec);
    ASSERT_TRUE(dec_len > 0);
    ASSERT_EQ(enc_len, dec_len);
    ASSERT_EQ(reason_code, dec.reason_code);
    ASSERT_NOT_NULL(dec.props);
    ASSERT_EQ(MQTT_PROP_AUTH_METHOD, dec.props->type);
    if (dec.props) {
        MqttProps_Free(dec.props);
    }
}

TEST(auth_v5_cont_auth_roundtrip)
{
    auth_roundtrip_with_method(MQTT_REASON_CONT_AUTH);
}

TEST(auth_v5_reauth_roundtrip)
{
    auth_roundtrip_with_method(MQTT_REASON_REAUTH);
}

TEST(auth_v5_reauth_decodes_without_error)
{
    /* Decode a hand-built REAUTH packet to guard against encoder changes
     * masking a decoder-only regression. */
    byte buf[64];
    MqttAuth enc, dec;
    MqttProp prop;
    int enc_len, dec_len;
    char auth_method[] = "OAUTH";

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&prop, 0, sizeof(prop));
    prop.type = MQTT_PROP_AUTH_METHOD;
    prop.data_str.str = auth_method;
    prop.data_str.len = (word16)XSTRLEN(auth_method);
    prop.next = NULL;
    enc.reason_code = MQTT_REASON_REAUTH;
    enc.props = &prop;

    enc_len = MqttEncode_Auth(buf, (int)sizeof(buf), &enc);
    ASSERT_TRUE(enc_len > 0);
    ASSERT_EQ(MQTT_REASON_REAUTH, buf[2]);

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Auth(buf, enc_len, &dec);
    ASSERT_NE(MQTT_CODE_ERROR_MALFORMED_DATA, dec_len);
    ASSERT_TRUE(dec_len > 0);
    if (dec.props) {
        MqttProps_Free(dec.props);
    }
}

TEST(auth_v5_success_remaining_length_zero)
{
    /* Per MQTT 5.0 3.15.2, a Remaining Length of 0 means SUCCESS with no
     * properties. Build that wire form directly to guard the decoder against
     * encoder changes masking a decoder-only regression. */
    byte buf[2];
    MqttAuth dec;
    int dec_len;

    buf[0] = (byte)(MQTT_PACKET_TYPE_AUTH << 4);
    buf[1] = 0x00; /* Remaining Length */

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Auth(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(2, dec_len);
    ASSERT_EQ(MQTT_REASON_SUCCESS, dec.reason_code);
    ASSERT_NULL(dec.props);
}

/* [MQTT-3.15.2.2] A Success AUTH with no Properties must encode to the
 * Remaining Length 0 short form and round-trip through MqttDecode_Auth,
 * rather than emitting a 2-byte body the decoder rejects as malformed. */
TEST(auth_v5_success_no_props_roundtrip)
{
    byte buf[8];
    MqttAuth enc, dec;
    int enc_len, dec_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.reason_code = MQTT_REASON_SUCCESS;
    enc.props = NULL;

    enc_len = MqttEncode_Auth(buf, (int)sizeof(buf), &enc);
    /* Fixed header (2 bytes) + Remaining Length 0. */
    ASSERT_EQ(2, enc_len);
    ASSERT_EQ(0x00, buf[1]);

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Auth(buf, enc_len, &dec);
    ASSERT_EQ(enc_len, dec_len);
    ASSERT_EQ(MQTT_REASON_SUCCESS, dec.reason_code);
    ASSERT_NULL(dec.props);
}

/* MQTT 5.0 section 3.15.2.2.2: an AUTH that carries Properties must include
 * the Authentication Method; omitting it is a Protocol Error. The short form
 * of section 3.15.2.1 applies only to a Success AUTH with no Properties, so a
 * Success AUTH with only a Reason String must be refused, not encoded. */
TEST(encode_auth_v5_success_props_without_method_rejected)
{
    byte buf[32];
    MqttAuth enc;
    MqttProp prop;
    int rc;
    char reason[] = "ok";

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&prop, 0, sizeof(prop));
    XMEMSET(buf, 0xA5, sizeof(buf));
    prop.type = MQTT_PROP_REASON_STR;
    prop.data_str.str = reason;
    prop.data_str.len = (word16)XSTRLEN(reason);
    prop.next = NULL;
    enc.reason_code = MQTT_REASON_SUCCESS;
    enc.props = &prop;

    rc = MqttEncode_Auth(buf, (int)sizeof(buf), &enc);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0xA5, buf[0]);
}

TEST(auth_v5_invalid_reason_code_rejected)
{
    /* A reason code outside {SUCCESS, CONT_AUTH, REAUTH} must not decode
     * as a valid AUTH packet. Use 0x7F which is not assigned for AUTH. */
    byte buf[8];
    MqttAuth dec;
    int dec_len;

    buf[0] = (byte)(MQTT_PACKET_TYPE_AUTH << 4);
    buf[1] = 0x02; /* Remaining Length */
    buf[2] = 0x7F; /* Invalid reason code */
    buf[3] = 0x00; /* Property Length = 0 */

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Auth(buf, 4, &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, dec_len);
}

/* Remaining Length advertises a Reason Code but the supplied buffer is only
 * the fixed header. The decoder must reject the short frame instead of
 * reading the reason-code byte out of bounds. */
TEST(decode_auth_v5_reason_code_past_buf_rejected)
{
    byte buf[2];
    MqttAuth dec;
    int dec_len;

    buf[0] = (byte)(MQTT_PACKET_TYPE_AUTH << 4);
    buf[1] = 0x01; /* Remaining Length claims a reason-code byte */

    XMEMSET(&dec, 0, sizeof(dec));
    dec_len = MqttDecode_Auth(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, dec_len);
}
#endif /* WOLFMQTT_V5 */

#if defined(WOLFMQTT_BROKER) && defined(WOLFMQTT_V5)
/* [MQTT-2.2.2.2]: duplicate Subscription ID in SUBSCRIBE is a Protocol Error. */
TEST(decode_subscribe_v5_duplicate_subscription_id_rejected)
{
    byte rx_buf[] = {
        0x82, 0x0B,                        /* SUBSCRIBE, remain_len = 11 */
        0x00, 0x01,                        /* packet_id */
        0x04,                              /* props_len VBI = 4 */
        0x0B, 0x01,                        /* Subscription Identifier = 1 */
        0x0B, 0x01,                        /* Subscription Identifier = 1 (dup) */
        0x00, 0x01, 'a',                   /* filter "a" */
        0x00                               /* options */
    };
    MqttSubscribe sub;
    MqttTopic topic_arr[1];
    int rc;

    XMEMSET(&sub, 0, sizeof(sub));
    XMEMSET(topic_arr, 0, sizeof(topic_arr));
    sub.topics = topic_arr;
    sub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Subscribe(rx_buf, (int)sizeof(rx_buf), &sub);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(sub.props);
}

/* [MQTT-3.1.3.2]: a CONNECT-only property in Will Properties is rejected. */
TEST(decode_connect_v5_will_props_session_expiry_rejected)
{
    /* Hand-built v5 CONNECT: Will Properties contains Session Expiry Interval
     * (0x11, four-byte value 30), which is legal only in CONNECT Properties. */
    byte buf[] = {
        0x10, 0x24,                         /* CONNECT, Remaining Length 36 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',    /* Protocol Name */
        0x05, 0x04, 0x00, 0x00,            /* v5, Will Flag, Keep Alive */
        0x00,                               /* CONNECT Properties length */
        0x00, 0x03, 'c', 'i', 'd',         /* Client Identifier */
        0x05, 0x11, 0x00, 0x00, 0x00, 0x1E, /* invalid Will Property */
        0x00, 0x0A, 'w', 'i', 'l', 'l', '/', 't', 'o', 'p', 'i', 'c',
        0x00, 0x00                          /* empty Will Payload */
    };
    MqttConnect dec;
    MqttMessage dec_lwt;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&dec_lwt, 0, sizeof(dec_lwt));
    dec.lwt_msg = &dec_lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
}

/* [MQTT-3.1.3.2] Payload Format Indicator and Content Type are valid Will
 * Properties and must decode. */
TEST(decode_connect_v5_will_publish_properties_accepted)
{
    /* Hand-built v5 CONNECT, same layout as
     * encode_connect_v5_will_publish_properties_accepted. */
    byte buf[] = {
        0x10, 0x1C,                         /* CONNECT, Remaining Length 28 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',    /* Protocol Name */
        0x05, 0x04, 0x00, 0x00,            /* v5, Will Flag, Keep Alive */
        0x00,                               /* CONNECT Properties length */
        0x00, 0x03, 'c', 'i', 'd',         /* Client Identifier */
        0x06,                               /* Will Properties length 6 */
        0x01, 0x01,                         /* Payload Format Indicator 1 */
        0x03, 0x00, 0x01, 't',             /* Content Type "t" */
        0x00, 0x01, 'w',                   /* Will Topic */
        0x00, 0x00                          /* empty Will Payload */
    };
    MqttConnect dec;
    MqttMessage dec_lwt;
    MqttProp* prop;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&dec_lwt, 0, sizeof(dec_lwt));
    dec.lwt_msg = &dec_lwt;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ((int)sizeof(buf), rc);
    prop = dec_lwt.props;
    ASSERT_NOT_NULL(prop);
    ASSERT_EQ(MQTT_PROP_PAYLOAD_FORMAT_IND, prop->type);
    ASSERT_EQ(1, prop->data_byte);
    prop = prop->next;
    ASSERT_NOT_NULL(prop);
    ASSERT_EQ(MQTT_PROP_CONTENT_TYPE, prop->type);
    ASSERT_EQ(1, prop->data_str.len);
    ASSERT_EQ('t', prop->data_str.str[0]);
    ASSERT_NULL(prop->next);
    MqttProps_Free(dec_lwt.props);
    MqttProps_Free(dec.props);
}

/* MQTT 5.0 section 3.1.2.11: Message Expiry Interval (0x02) and Will Delay
 * Interval (0x18) are not CONNECT Properties. */
TEST(decode_connect_v5_will_only_properties_in_connect_rejected)
{
    byte buf[] = {
        0x10, 0x15,                         /* CONNECT, Remaining Length 21 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',    /* Protocol Name */
        0x05, 0x02, 0x00, 0x00,            /* v5, Clean Start, Keep Alive */
        0x05, 0x02, 0x00, 0x00, 0x00, 0x1E, /* Property, four byte value 30 */
        0x00, 0x03, 'c', 'i', 'd'          /* Client Identifier */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY_MISMATCH, rc);
    MqttProps_Free(dec.props);

    buf[13] = MQTT_PROP_WILL_DELAY_INTERVAL;
    XMEMSET(&dec, 0, sizeof(dec));
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY_MISMATCH, rc);
    MqttProps_Free(dec.props);
}
#endif /* WOLFMQTT_BROKER && WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* [MQTT-3.4.2.1]: 0x92 is valid for PUBREL/PUBCOMP, not PUBACK/PUBREC. */
TEST(encode_puback_v5_reason_code_out_of_table_rejected)
{
    byte buf[16];
    MqttPublishResp enc;
    int enc_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.packet_id = 1;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = MQTT_REASON_PACKET_ID_NOT_FOUND;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_ACK, &enc);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, enc_len);
}

/* Companion case: the same Reason Code IS valid for PUBREL, so the gate
 * must be per-packet-type rather than a single fixed set. */
TEST(encode_pubrel_v5_reason_code_packet_id_not_found_accepted)
{
    byte buf[16];
    MqttPublishResp enc;
    int enc_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.packet_id = 1;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = MQTT_REASON_PACKET_ID_NOT_FOUND;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_REL, &enc);
    ASSERT_TRUE(enc_len > 0);
}
#endif /* WOLFMQTT_V5 */

#if defined(WOLFMQTT_BROKER) && defined(WOLFMQTT_V5)
/* [MQTT-3.1.2.11.9/10]: Auth Data without Auth Method is a Protocol Error. */
TEST(decode_connect_v5_auth_data_without_auth_method_rejected)
{
    byte buf[] = {
        0x10, 0x14,                         /* CONNECT, remain_len = 20 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05,                               /* protocol level v5 */
        0x02,                               /* flags: clean_session */
        0x00, 0x3C,                         /* keep alive */
        0x04,                               /* props_len VBI = 4 */
        0x16, 0x00, 0x01, 'x',              /* Authentication Data = "x" */
        0x00, 0x03, 'c', 'i', 'd'           /* client_id "cid" */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(dec.props);
}

/* [MQTT-3.1.2.11.4] Maximum Packet Size, if present, MUST NOT be 0. Wire:
 * CONNECT, props_len=5, MAX_PACKET_SZ(39)=0x00000000, client_id "cid". */
TEST(decode_connect_v5_max_packet_size_zero_rejected)
{
    byte buf[] = {
        0x10, 0x15,                         /* CONNECT, remain_len = 21 */
        0x00, 0x04, 'M', 'Q', 'T', 'T',
        0x05,                               /* protocol level v5 */
        0x02,                               /* flags: clean_session */
        0x00, 0x3C,                         /* keep alive */
        0x05,                               /* props_len VBI = 5 */
        0x27, 0x00, 0x00, 0x00, 0x00,       /* Maximum Packet Size = 0 */
        0x00, 0x03, 'c', 'i', 'd'           /* client_id "cid" */
    };
    MqttConnect dec;
    int rc;

    XMEMSET(&dec, 0, sizeof(dec));
    dec.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Connect(buf, (int)sizeof(buf), &dec);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(dec.props);
}
#endif /* WOLFMQTT_BROKER && WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* [MQTT-3.6.2.1] 0x10 (No Matching Subscribers) is valid for PUBACK/PUBREC but
 * NOT for PUBREL; encoding it as PUBREL must be rejected. */
TEST(encode_pubrel_v5_reason_code_out_of_table_rejected)
{
    byte buf[16];
    MqttPublishResp enc;
    int enc_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.packet_id = 1;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = MQTT_REASON_NO_MATCH_SUB;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_REL, &enc);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, enc_len);
}

/* [MQTT-3.7.2.1] Same out-of-table Reason Code rejected for PUBCOMP. */
TEST(encode_pubcomp_v5_reason_code_out_of_table_rejected)
{
    byte buf[16];
    MqttPublishResp enc;
    int enc_len;

    XMEMSET(&enc, 0, sizeof(enc));
    enc.packet_id = 1;
    enc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    enc.reason_code = MQTT_REASON_NO_MATCH_SUB;

    enc_len = MqttEncode_PublishResp(buf, (int)sizeof(buf),
                  MQTT_PACKET_TYPE_PUBLISH_COMP, &enc);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, enc_len);
}

/* [MQTT-3.3.2.3.8] A Subscription Identifier MAY appear more than once in a
 * PUBLISH; the duplicate-property gate must allow it here (accept direction,
 * companion to decode_subscribe_v5_duplicate_subscription_id_rejected). Wire:
 * PUBLISH QoS 0, topic "t", props_len=4, SUB_ID=1, SUB_ID=2, payload "x". */
TEST(decode_publish_v5_duplicate_subscription_id_accepted)
{
    byte buf[] = {
        0x30, 0x09, 0x00, 0x01, 't', 0x04,
        0x0B, 0x01, 0x0B, 0x02, 'x'
    };
    MqttPublish pub;
    MqttProp* prop;
    int rc, count = 0;

    XMEMSET(&pub, 0, sizeof(pub));
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = MqttDecode_Publish(buf, (int)sizeof(buf), &pub);
    ASSERT_TRUE(rc > 0);
    for (prop = pub.props; prop != NULL; prop = prop->next) {
        if (prop->type == MQTT_PROP_SUBSCRIPTION_ID) {
            count++;
        }
    }
    ASSERT_EQ(2, count);
    MqttProps_Free(pub.props);
}

/* [MQTT-3.1.2.11.4] Maximum Packet Size 0 is a Protocol Error. Today only the
 * CONNECT direction is exercised; the check lives in MqttDecode_Props and must
 * fire for the CONNACK direction too. Wire: MAX_PACKET_SZ(0x27)=0. */
TEST(decode_props_connack_max_packet_size_zero_rejected)
{
    byte buf[] = { 0x27, 0x00, 0x00, 0x00, 0x00 };
    MqttProp* props = NULL;
    int rc;

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_CONNECT_ACK, &props, buf,
            (word32)sizeof(buf), (word32)sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(props);
}

/* MQTT 5.0 section 2.2.2.2: the property Identifier is a Variable Byte
 * Integer, so a peer can send any value. Identifiers past the property table
 * (44 and up) must be rejected before they index it; 43 is the table's
 * sentinel row and is rejected as a type mismatch. */
TEST(decode_props_identifier_out_of_table_rejected)
{
    byte id44[] = { 0x2C, 0x00 };
    byte id127[] = { 0x7F, 0x00 };
    byte id_max_vbi[] = { 0xFF, 0xFF, 0xFF, 0x7F };
    byte id43[] = { 0x2B, 0x00 };
    MqttProp* props = NULL;
    int rc;

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &props, id44,
            (word32)sizeof(id44), (word32)sizeof(id44));
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(props);

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &props, id127,
            (word32)sizeof(id127), (word32)sizeof(id127));
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(props);

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &props, id_max_vbi,
            (word32)sizeof(id_max_vbi), (word32)sizeof(id_max_vbi));
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(props);

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &props, id43,
            (word32)sizeof(id43), (word32)sizeof(id43));
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY_MISMATCH, rc);
    ASSERT_NULL(props);
}

/* [MQTT-3.1.2.11.9/10] Auth Data without Auth Method is a Protocol Error. Today
 * only the CONNECT direction is exercised; the check lives in MqttDecode_Props
 * and must fire for the AUTH direction too. Wire: AUTH_DATA(0x16)="x". */
TEST(decode_props_auth_data_without_method_rejected)
{
    byte buf[] = { 0x16, 0x00, 0x01, 'x' };
    MqttProp* props = NULL;
    int rc;

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_AUTH, &props, buf,
            (word32)sizeof(buf), (word32)sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_NULL(props);
}

/* MQTT 5.0 section 2.2.2.1: the Property Length counts every byte of the
 * properties, and section 2.2.2.2 encodes each Identifier as a Variable Byte
 * Integer. An Identifier whose encoding runs past the declared Property
 * Length is a Malformed Packet, and must be rejected before the remaining
 * length is charged for it. Wire: Property Length 1, Identifier 0x80 0x01
 * (two bytes, value 128). */
/* MQTT 5.0 section 2.2.2.2: 0 is not a Property Identifier. It is also the
 * static pool's free-slot marker, so it must be rejected without being stored
 * in a node linked into the caller's list. Wire: Identifier 0x00 followed by
 * one byte, Property Length 2. */
TEST(decode_props_identifier_zero_rejected)
{
    byte buf[] = { 0x00, 0x01 };
    MqttProp* props = NULL;
    int rc;

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &props, buf,
            (word32)sizeof(buf), (word32)sizeof(buf));
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY_MISMATCH, rc);
    ASSERT_NULL(props);
}

TEST(decode_props_identifier_past_prop_len_rejected)
{
    byte buf[] = { 0x80, 0x01 };
    MqttProp* props = NULL;
    int rc;

    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &props, buf,
            (word32)sizeof(buf), 1);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_NULL(props);
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * Test Suite Runner
 * ============================================================================ */

void run_mqtt_packet_tests(void)
{
#ifdef WOLFMQTT_V5
    MqttProps_Init();
#endif

    TEST_SUITE_BEGIN("mqtt_packet", setup, teardown);

    /* MqttEncode_Num / MqttDecode_Num */
    RUN_TEST(encode_num_basic);
    RUN_TEST(encode_num_zero);
    RUN_TEST(encode_num_max);
    RUN_TEST(encode_num_null_buf);
    RUN_TEST(decode_num_basic);
    RUN_TEST(decode_num_zero);
    RUN_TEST(decode_num_max);
    RUN_TEST(decode_num_buffer_too_small);
    RUN_TEST(encode_decode_num_roundtrip);

    /* MqttEncode_Vbi / MqttDecode_Vbi */
    RUN_TEST(encode_vbi_one_byte);
    RUN_TEST(encode_vbi_two_bytes);
    RUN_TEST(encode_vbi_three_bytes);
    RUN_TEST(encode_vbi_four_bytes);
    RUN_TEST(encode_vbi_null_buf);
    RUN_TEST(encode_vbi_overflow_above_max);
    RUN_TEST(encode_vbi_overflow_u32_max);
    RUN_TEST(encode_vbi_overflow_null_buf);
    RUN_TEST(decode_vbi_one_byte_zero);
    RUN_TEST(decode_vbi_one_byte_max);
    RUN_TEST(decode_vbi_two_bytes_min);
    RUN_TEST(decode_vbi_two_bytes_max);
    RUN_TEST(decode_vbi_three_bytes_max);
    RUN_TEST(decode_vbi_four_bytes_max);
    RUN_TEST(decode_vbi_five_byte_malformed);
    RUN_TEST(decode_vbi_buffer_too_small);
    RUN_TEST(decode_vbi_overlong_2byte_zero);
    RUN_TEST(decode_vbi_overlong_3byte_zero);
    RUN_TEST(decode_vbi_overlong_4byte_zero);
    RUN_TEST(decode_vbi_overlong_2byte_127);
    RUN_TEST(encode_decode_vbi_roundtrip);
    RUN_TEST(packet_read_rejects_buffer_shorter_than_max_header);
    RUN_TEST(packet_read_write_reject_negative_socket_pos);
    RUN_TEST(packet_read_rejects_corrupt_resume_state);
    RUN_TEST(packet_read_write_total_saturates);
#ifndef WOLFMQTT_NONBLOCK
    RUN_TEST(packet_read_zero_byte_read_mid_body_is_network_error);
#endif
    RUN_TEST(packet_read_write_clamp_over_reported_length);
    RUN_TEST(packet_read_reassembles_one_byte_reads);

    /* UTF-8 well-formedness validation [MQTT-1.5.3-1] */
#ifdef WOLFMQTT_BROKER
    RUN_TEST(decode_string_utf8_valid_ascii);
    RUN_TEST(decode_string_utf8_valid_2byte);
    RUN_TEST(decode_string_utf8_valid_3byte);
    RUN_TEST(decode_string_utf8_valid_4byte);
    RUN_TEST(decode_string_utf8_valid_max_codepoint);
    RUN_TEST(decode_string_utf8_valid_d7ff_just_below_surrogate);
    RUN_TEST(decode_string_utf8_valid_e000_just_above_surrogate);
    RUN_TEST(decode_string_utf8_invalid_overlong_2byte);
    RUN_TEST(decode_string_utf8_invalid_overlong_3byte);
    RUN_TEST(decode_string_utf8_invalid_overlong_4byte);
    RUN_TEST(decode_string_utf8_invalid_surrogate_low);
    RUN_TEST(decode_string_utf8_invalid_surrogate_high);
    RUN_TEST(decode_string_utf8_invalid_above_max);
    RUN_TEST(decode_string_utf8_invalid_f5_leading);
    RUN_TEST(decode_string_utf8_invalid_lone_continuation);
    RUN_TEST(decode_string_utf8_invalid_truncated_2byte);
    RUN_TEST(decode_string_utf8_invalid_truncated_4byte);
    RUN_TEST(decode_string_utf8_invalid_FE_FF);
    RUN_TEST(decode_connect_invalid_utf8_clientid_overlong);
    RUN_TEST(decode_connect_clientid_contains_u0000_rejected);
    RUN_TEST(decode_connect_invalid_utf8_clientid_surrogate);
    RUN_TEST(decode_connect_v311_binary_password);
    RUN_TEST(decode_connect_invalid_utf8_username);
    RUN_TEST(decode_connect_invalid_utf8_username_overlong);
#endif
    RUN_TEST(decode_publish_invalid_utf8_topic);

    /* MqttEncode_Publish */
    RUN_TEST(encode_publish_invalid_utf8_topic_rejected);
    RUN_TEST(encode_publish_valid_utf8_topic_accepted);
    RUN_TEST(encode_publish_qos1_packet_id_zero);
    RUN_TEST(encode_publish_total_len_over_max_remain_len_rejected);
    RUN_TEST(encode_publish_qos2_packet_id_zero);
    RUN_TEST(encode_publish_qos0_packet_id_zero_ok);
    RUN_TEST(encode_publish_qos1_valid);
    RUN_TEST(encode_publish_clamps_payload_to_buffer_len);
    RUN_TEST(encode_publish_qos1_retain_flags_in_header);
    RUN_TEST(encode_publish_qos2_duplicate_flags_in_header);
    RUN_TEST(encode_publish_qos0_no_flags_in_header);
    RUN_TEST(encode_publish_qos0_with_dup_rejected);
    RUN_TEST(encode_publish_qos1_with_dup_accepted);
    RUN_TEST(encode_publish_qos2_with_dup_accepted);
    RUN_TEST(encode_publish_topic_oversized_rejected);
    RUN_TEST(topic_name_valid_helper_table);
    RUN_TEST(encode_publish_empty_topic_rejected);
    RUN_TEST(encode_publish_wildcard_topic_rejected);
    RUN_TEST(encode_publish_null_topic_returns_bad_arg);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_publish_v5_empty_topic_accepted);
    RUN_TEST(encode_publish_v5_empty_topic_no_alias_rejected);
#endif

    /* MqttDecode_Publish */
    RUN_TEST(decode_publish_qos0_valid);
    RUN_TEST(decode_publish_qos1_valid);
    RUN_TEST(decode_publish_qos0_zero_payload);
    RUN_TEST(decode_publish_malformed_variable_exceeds_remain);
    RUN_TEST(decode_publish_rejects_nul_in_topic);
    RUN_TEST(decode_publish_empty_topic_rejected);
    RUN_TEST(decode_publish_wildcard_hash_topic_rejected);
    RUN_TEST(decode_publish_wildcard_plus_topic_rejected);
    RUN_TEST(decode_publish_topic_contains_u0000_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_publish_v5_empty_topic_with_alias_accepted);
    RUN_TEST(decode_publish_v5_topic_alias_with_topic_accepted);
    RUN_TEST(decode_publish_v5_empty_topic_no_alias_rejected);
    RUN_TEST(decode_publish_v5_subscription_id_zero_rejected);
    RUN_TEST(decode_publish_v5_topic_alias_zero_rejected);
    RUN_TEST(decode_publish_v5_byte_property_out_of_range_rejected);
    RUN_TEST(decode_publish_v5_response_topic_wildcard_rejected);
    RUN_TEST(encode_publish_v5_response_topic_wildcard_rejected);
    RUN_TEST(publish_v5_empty_response_topic_rejected);
    RUN_TEST(props_find_type);
#ifndef WOLFMQTT_DYN_PROP
    RUN_TEST(props_free_wipes_static_pool_record);
#endif
    RUN_TEST(decode_publish_v5_property_count_capped);
    RUN_TEST(decode_publish_v5_duplicate_singleton_prop_rejected);
    RUN_TEST(decode_publish_v5_duplicate_subscription_id_accepted);
    RUN_TEST(decode_publish_v5_props_freed_on_short_remain_len);
#endif
    RUN_TEST(decode_publish_qos1_packet_id_zero_rejected);
    RUN_TEST(decode_publish_qos2_packet_id_zero_rejected);
    RUN_TEST(decode_publish_qos2_packet_id_one_valid);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_publish_v5_content_type_property);
    RUN_TEST(decode_publish_v5_rejects_nul_in_string_property);
    RUN_TEST(decode_publish_v5_rejects_nul_in_user_prop_key);
    RUN_TEST(decode_publish_v5_rejects_nul_in_user_prop_value);
#endif

    /* MqttDecode_ConnectAck */
    RUN_TEST(decode_connack_valid);
    RUN_TEST(decode_connack_malformed_remain_len_zero);
    RUN_TEST(decode_connack_malformed_remain_len_one);
    RUN_TEST(decode_connack_truncated_one_byte_buffer);
    RUN_TEST(decode_connack_truncated_no_var_header);
    RUN_TEST(decode_connack_truncated_partial_var_header);
    RUN_TEST(decode_connack_v311_extra_payload_rejected);
    RUN_TEST(decode_connack_v311_exact_remain_len_accepted);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_connack_v5_longer_remain_len_accepted);
    RUN_TEST(decode_connack_v5_shape_without_protocol_level_rejected);
    RUN_TEST(decode_connack_v5_props_cannot_cross_packet_end);
    RUN_TEST(decode_connack_v5_rejects_bytes_after_property_block);
#endif
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_puback_v5_rejects_bytes_after_property_block);
    RUN_TEST(decode_puback_v5_props_cannot_cross_packet_end);
    RUN_TEST(decode_disconnect_v5_rejects_bytes_after_property_block);
    RUN_TEST(decode_disconnect_v5_props_cannot_cross_packet_end);
    RUN_TEST(decode_auth_v5_rejects_bytes_after_property_block);
    RUN_TEST(decode_auth_v5_props_cannot_cross_packet_end);
    RUN_TEST(decode_auth_v5_missing_auth_method_rejected);
#endif
    RUN_TEST(decode_connack_flags_session_present_accepted);
    RUN_TEST(decode_connack_flags_no_session_accepted);
    RUN_TEST(decode_connack_flags_reserved_bit_1_rejected);
    RUN_TEST(decode_connack_flags_reserved_bit_7_rejected);
    RUN_TEST(decode_connack_flags_all_reserved_rejected);
    RUN_TEST(decode_connack_flags_all_bits_rejected);
    RUN_TEST(decode_connack_refused_with_session_present_rejected);
    RUN_TEST(decode_connack_refused_without_session_present_accepted);
    RUN_TEST(decode_connack_v311_reserved_return_code_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_connack_v5_unassigned_reason_code_rejected);
    RUN_TEST(decode_connack_v5_accepts_v311_protocol_level_refusal);
#endif
#ifdef WOLFMQTT_BROKER
    RUN_TEST(encode_connack_refused_with_session_present_rejected);
#endif
#if defined(WOLFMQTT_BROKER) && defined(WOLFMQTT_V5)
    RUN_TEST(encode_connack_rejects_version_invalid_reason_codes);
#endif

    /* MqttEncode_Subscribe */
    RUN_TEST(encode_subscribe_packet_id_zero);
    RUN_TEST(encode_subscribe_valid);
    RUN_TEST(encode_subscribe_fixed_header_flags);
    RUN_TEST(encode_subscribe_options_byte_qos0);
    RUN_TEST(encode_subscribe_options_byte_qos1);
    RUN_TEST(encode_subscribe_options_byte_qos2);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_subscribe_v311_ignores_sub_options);
    RUN_TEST(encode_subscribe_v5_retain_handling_3_rejected);
    RUN_TEST(encode_subscribe_v5_reserved_sub_options_bit_rejected);
#endif
    RUN_TEST(encode_subscribe_topic_filter_oversized_rejected);
    RUN_TEST(encode_subscribe_topic_filter_oversized_second_rejected);
    RUN_TEST(encode_subscribe_has_qos1_flag);

    /* MqttEncode_Unsubscribe */
    RUN_TEST(encode_unsubscribe_packet_id_zero);
    RUN_TEST(encode_unsubscribe_valid);
    RUN_TEST(encode_unsubscribe_fixed_header_flags);
    RUN_TEST(encode_unsubscribe_topic_filter_oversized_rejected);
    RUN_TEST(encode_unsubscribe_topic_filter_oversized_second_rejected);
    RUN_TEST(encode_unsubscribe_has_qos1_flag);

    /* MqttEncode_Connect */
    RUN_TEST(encode_connect_password_without_username);
    RUN_TEST(encode_connect_default_password_without_username);
    RUN_TEST(encode_connect_v311_empty_client_id_without_clean_session_rejected);
    RUN_TEST(encode_connect_v311_empty_client_id_with_clean_session_accepted);
    RUN_TEST(encode_connect_v311_client_id_without_clean_session_accepted);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_connect_v5_empty_client_id_without_clean_session_accepted);
    RUN_TEST(encode_connect_v5_empty_will_topic_rejected);
#endif
    RUN_TEST(encode_connect_unsupported_protocol_level);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_connect_v5_password_without_username);
#else
    RUN_TEST(encode_connect_v5_unsupported);
#endif
    RUN_TEST(encode_connect_username_and_password);
    RUN_TEST(encode_connect_binary_password_with_len_not_truncated);
    RUN_TEST(encode_connect_password_len_zero_uses_strlen);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_connect_v5_binary_password_with_len_not_truncated);
#endif
    RUN_TEST(encode_connect_password_len_without_password_ignored);
#ifdef WOLFMQTT_BROKER
    RUN_TEST(decode_connect_reports_password_len);
    RUN_TEST(decode_connect_without_password_clears_password_len);
#endif
    RUN_TEST(encode_connect_binary_password_accepted);
    RUN_TEST(encode_connect_invalid_utf8_clientid_rejected);
    RUN_TEST(encode_connect_invalid_utf8_username_rejected);
    RUN_TEST(encode_connect_invalid_utf8_will_topic_rejected);
    RUN_TEST(encode_subscribe_invalid_utf8_filter_rejected);
    RUN_TEST(encode_unsubscribe_invalid_utf8_filter_rejected);
    RUN_TEST(encode_connect_username_only);
    RUN_TEST(encode_connect_no_credentials);
    RUN_TEST(encode_connect_fixed_header_flags);
    RUN_TEST(encode_connect_flags_username_password_clean);
    RUN_TEST(encode_connect_flags_none);
    RUN_TEST(encode_connect_flags_clean_session_only);
    RUN_TEST(encode_connect_flags_username_only);
    RUN_TEST(encode_connect_flags_lwt_qos1_retain);
    RUN_TEST(encode_connect_client_id_oversized_rejected);
    RUN_TEST(encode_connect_username_oversized_rejected);
    RUN_TEST(encode_connect_password_oversized_rejected);
    RUN_TEST(encode_connect_lwt_topic_oversized_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_connect_v5_invalid_will_property_rejected);
    RUN_TEST(encode_connect_v5_will_publish_properties_accepted);
    RUN_TEST(encode_connect_v5_will_only_properties_in_connect_rejected);
    RUN_TEST(encode_connect_v5_cyclic_will_properties_rejected);
    RUN_TEST(encode_connect_v5_excess_will_properties_rejected);
#endif

#ifdef WOLFMQTT_BROKER
    /* MqttDecode_Connect */
    RUN_TEST(decode_connect_v311_username_password);
    RUN_TEST(decode_connect_v311_no_credentials);
    RUN_TEST(decode_connect_wrong_protocol_name);
    RUN_TEST(decode_connect_wrong_protocol_length);
    RUN_TEST(decode_connect_v311_with_lwt);
    RUN_TEST(decode_connect_rejects_nul_in_client_id);
    RUN_TEST(decode_connect_rejects_nul_in_username);
    /* Note: decode_connect_v311_binary_password covers the password path -
     * Password is Binary Data per [MQTT-3.1.3.5] and decoding is routed
     * around MqttDecode_String, so the U+0000 ban does not apply there. */
    RUN_TEST(decode_connect_rejects_nul_in_will_topic);
    RUN_TEST(decode_connect_password_flag_zero_with_extra_payload_rejected);
    RUN_TEST(decode_connect_username_flag_zero_with_extra_payload_rejected);
    RUN_TEST(decode_connect_will_flag_zero_with_will_topic_and_message_rejected);
    RUN_TEST(decode_connect_will_flag_zero_with_extra_payload_rejected);
    RUN_TEST(decode_connect_reserved_flag_bit_rejected);
    RUN_TEST(decode_connect_will_qos_with_will_flag_zero_rejected);
    RUN_TEST(decode_connect_will_retain_with_will_flag_zero_rejected);
    RUN_TEST(decode_connect_will_qos3_rejected);
    RUN_TEST(decode_connect_will_topic_invalid_utf8_rejected);
    RUN_TEST(decode_connect_will_topic_contains_u0000_rejected);
    RUN_TEST(decode_connect_will_topic_wildcard_rejected);
    RUN_TEST(decode_connect_password_flag_without_username_flag_rejected);
    RUN_TEST(decode_connect_trailing_garbage_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_connect_v5_rejects_nul_in_client_id);
    RUN_TEST(decode_connect_v5_password_without_username_accepted);
    RUN_TEST(decode_connect_v5_props_freed_on_client_id_error);
    RUN_TEST(decode_connect_v5_max_packet_size_zero_rejected);
    RUN_TEST(decode_connect_v5_auth_data_without_auth_method_rejected);
    RUN_TEST(decode_connect_v5_will_props_session_expiry_rejected);
    RUN_TEST(decode_connect_v5_will_publish_properties_accepted);
    RUN_TEST(decode_connect_v5_will_only_properties_in_connect_rejected);
    RUN_TEST(decode_connect_v5_empty_will_topic_rejected);
#endif

    /* MqttDecode_Subscribe */
    RUN_TEST(decode_subscribe_v311_single_topic);
    RUN_TEST(decode_subscribe_topic_count_bound);
    RUN_TEST(decode_unsubscribe_topic_count_bound);
    RUN_TEST(decode_subscribe_v311_qos3_rejected);
    RUN_TEST(decode_subscribe_v311_options_reserved_bits_qos0_rejected);
    RUN_TEST(decode_subscribe_v311_options_reserved_bits_qos1_rejected);
    RUN_TEST(decode_subscribe_rejects_nul_in_filter);
    RUN_TEST(decode_subscribe_packet_id_zero_rejected);
    RUN_TEST(topic_filter_valid_helper_table);
    RUN_TEST(topic_filter_valid_shared_subscription);
#ifdef WOLFMQTT_V5
    RUN_TEST(encode_subscribe_shared_no_local_rejected);
    RUN_TEST(encode_subscribe_no_local_non_shared_accepted);
    RUN_TEST(decode_subscribe_shared_no_local_rejected);
#endif
    RUN_TEST(decode_subscribe_empty_topic_filter_rejected);
    RUN_TEST(decode_subscribe_bad_hash_placement_rejected);
    RUN_TEST(decode_subscribe_hash_not_last_rejected);
    RUN_TEST(decode_subscribe_bad_plus_placement_rejected);
    RUN_TEST(decode_subscribe_empty_payload_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_subscribe_v5_empty_payload_rejected);
    RUN_TEST(decode_subscribe_v5_props_freed_on_bad_filter);
    RUN_TEST(decode_subscribe_null_topics_allocates_no_props);
    RUN_TEST(decode_subscribe_v5_duplicate_subscription_id_rejected);
#endif
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_subscribe_v5_options_byte_qos_extracted);
    RUN_TEST(decode_subscribe_v5_qos3_rejected);
    RUN_TEST(decode_subscribe_v5_retain_handling_3_rejected);
    RUN_TEST(decode_subscribe_v5_options_reserved_bits_rejected);
    RUN_TEST(subscribe_v5_options_roundtrip_all_combos);
#endif

    /* MqttDecode_Unsubscribe */
    RUN_TEST(decode_unsubscribe_rejects_nul_in_filter);
    RUN_TEST(decode_unsubscribe_packet_id_zero_rejected);
    RUN_TEST(decode_unsubscribe_empty_payload_rejected);
    RUN_TEST(decode_unsubscribe_empty_topic_filter_rejected);
    RUN_TEST(decode_unsubscribe_bad_plus_placement_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_unsubscribe_v5_empty_payload_rejected);
    RUN_TEST(decode_unsubscribe_v5_props_freed_on_bad_filter);
    RUN_TEST(decode_unsubscribe_null_topics_allocates_no_props);
#endif
#endif

    /* QoS 2 ack arithmetic */
    RUN_TEST(qos2_ack_arithmetic);

    /* MqttDecode_SubscribeAck */
    RUN_TEST(decode_suback_valid);
    RUN_TEST(decode_suback_unsuback_packet_id_zero_rejected);
    RUN_TEST(decode_suback_multiple_return_codes);
    RUN_TEST(decode_suback_more_codes_than_max_topics_rejected);
    RUN_TEST(decode_suback_malformed_remain_len_zero);
    RUN_TEST(decode_suback_malformed_remain_len_one);
    RUN_TEST(decode_suback_v311_reserved_code_0x03_rejected);
    RUN_TEST(decode_suback_v311_reserved_code_0x7F_rejected);
    RUN_TEST(suback_return_code_v311_allowed_set);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_suback_v5_not_authorized_accepted);
    RUN_TEST(suback_return_code_v5_allowed_set);
    RUN_TEST(decode_suback_v5_props_freed_on_payload_overrun);
    RUN_TEST(decode_suback_v5_missing_props_len_rejected);
#endif

    /* MqttDecode_PublishResp */
    RUN_TEST(decode_publish_resp_valid);
    RUN_TEST(decode_publish_resp_malformed_remain_len_zero);
    RUN_TEST(decode_publish_resp_malformed_remain_len_one);
    RUN_TEST(decode_publish_resp_vbi_continuation_oob);
    RUN_TEST(decode_puback_v311_extra_payload_rejected);
    RUN_TEST(decode_pubrec_v311_extra_payload_rejected);
    RUN_TEST(decode_pubrel_v311_extra_payload_rejected);
    RUN_TEST(decode_pubcomp_v311_extra_payload_rejected);
    RUN_TEST(decode_pubrec_v311_valid);
    RUN_TEST(decode_pubrel_v311_valid);
    RUN_TEST(decode_pubcomp_v311_valid);
    RUN_TEST(decode_puback_null_resp_extra_payload_rejected);
    RUN_TEST(decode_puback_packet_id_zero_rejected);
    RUN_TEST(decode_pubrec_packet_id_zero_rejected);
    RUN_TEST(decode_pubrel_packet_id_zero_rejected);
    RUN_TEST(decode_pubcomp_packet_id_zero_rejected);
    RUN_TEST(decode_puback_packet_id_one_accepted);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_puback_v5_with_reason_code_accepted);
    RUN_TEST(decode_publish_resp_v5_undefined_reason_code_rejected);
    RUN_TEST(decode_puback_v5_reason_code_past_buf_rejected);
#endif

    /* MqttEncode_PublishResp fixed-header QoS bits */
    RUN_TEST(encode_publish_rel_has_qos1_flag);
    RUN_TEST(encode_publish_ack_has_qos0_flag);
    RUN_TEST(encode_publish_rec_has_qos0_flag);
    RUN_TEST(encode_publish_comp_has_qos0_flag);

    /* MqttDecode_UnsubscribeAck */
    RUN_TEST(decode_unsuback_valid);
    RUN_TEST(decode_unsuback_malformed_remain_len_zero);
    RUN_TEST(decode_unsuback_malformed_remain_len_one);
    RUN_TEST(decode_unsuback_truncated_remain_len_rejected);
    RUN_TEST(decode_unsuback_v311_extra_byte_rejected);
    RUN_TEST(decode_unsuback_v311_exact_len_accepted);
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_unsuback_v5_longer_body_still_accepted);
    RUN_TEST(decode_unsuback_v5_reason_codes);
    RUN_TEST(decode_unsuback_v5_reason_codes_survive_rx_buf_reuse);
    RUN_TEST(decode_unsuback_v5_too_many_reason_codes_rejected);
    RUN_TEST(decode_unsuback_v5_reason_code_count_not_truncated);
    RUN_TEST(decode_unsuback_v5_props_past_remain_len_rejected);
    RUN_TEST(decode_unsuback_v5_missing_props_len_rejected);
#endif
#ifdef WOLFMQTT_BROKER
    RUN_TEST(encode_unsuback_packet_id_zero_rejected);
#endif
#if defined(WOLFMQTT_BROKER) && defined(WOLFMQTT_V5)
    RUN_TEST(encode_unsuback_v5_reserved_reason_code_rejected);
#endif

    /* MqttDecode_Ping (PINGRESP) length validation */
    RUN_TEST(decode_pingresp_valid);
    RUN_TEST(decode_pingresp_nonzero_remain_len_rejected);

    /* MqttDecode_Disconnect length validation */
#if defined(WOLFMQTT_BROKER) && !defined(WOLFMQTT_V5)
    RUN_TEST(decode_disconnect_v311_valid);
    RUN_TEST(decode_disconnect_v311_nonzero_remain_len_rejected);
    RUN_TEST(decode_disconnect_v311_invalid_fixed_header_flags_rejected);
#endif
#ifdef WOLFMQTT_V5
    RUN_TEST(decode_disconnect_v5_invalid_fixed_header_flags_rejected);
    RUN_TEST(decode_disconnect_v5_with_reason_code_accepted);
    RUN_TEST(decode_disconnect_v5_undefined_reason_code_rejected);
    RUN_TEST(decode_disconnect_v5_reason_code_past_buf_rejected);
    RUN_TEST(encode_disconnect_v5_reason_code_allowed_set);
    RUN_TEST(encode_disconnect_v5_reason_code_out_of_table_rejected);
#endif

    /* Fixed-header reserved-flag validation [MQTT-2.2.2-2] */
    RUN_TEST(fixed_header_flags_valid_canonical_values);
    RUN_TEST(fixed_header_flags_valid_reserved_type_rejected);
    RUN_TEST(fixed_header_flags_valid_zero_required_rejects_nonzero);
    RUN_TEST(fixed_header_flags_valid_two_required_rejects_other);
    RUN_TEST(fixed_header_flags_valid_publish_qos_and_dup);
#ifdef WOLFMQTT_BROKER
    RUN_TEST(decode_subscribe_invalid_fixed_header_flags);
    RUN_TEST(decode_unsubscribe_invalid_fixed_header_flags);
    RUN_TEST(decode_fixed_header_reserved_type_rejected);
#endif
    RUN_TEST(decode_pubrel_invalid_fixed_header_flags);
    RUN_TEST(decode_publish_qos3_rejected);
    RUN_TEST(decode_publish_qos0_with_dup_rejected);

#ifdef WOLFMQTT_V5
    RUN_TEST(publish_resp_v5_success_with_props_roundtrip);
    RUN_TEST(publish_resp_v5_error_no_props_roundtrip);
    RUN_TEST(publish_resp_v5_success_no_props_roundtrip);
    RUN_TEST(encode_pubrel_v5_reason_code_packet_id_not_found_accepted);
    RUN_TEST(encode_puback_v5_reason_code_out_of_table_rejected);
    RUN_TEST(encode_pubrel_v5_reason_code_out_of_table_rejected);
    RUN_TEST(encode_pubcomp_v5_reason_code_out_of_table_rejected);
    RUN_TEST(decode_props_connack_max_packet_size_zero_rejected);
    RUN_TEST(decode_props_auth_data_without_method_rejected);
    RUN_TEST(decode_props_identifier_past_prop_len_rejected);
    RUN_TEST(decode_props_identifier_zero_rejected);
    RUN_TEST(decode_props_identifier_out_of_table_rejected);

    /* MqttEncode/Decode_Auth */
    RUN_TEST(encode_props_string_invalid_utf8_rejected);
    RUN_TEST(encode_props_user_prop_invalid_utf8_rejected);
    RUN_TEST(encode_props_duplicate_repeatability);
    RUN_TEST(encode_props_boolean_byte_out_of_range_rejected);
    RUN_TEST(encode_props_receive_max_zero_rejected);
    RUN_TEST(auth_v5_cont_auth_roundtrip);
    RUN_TEST(auth_v5_reauth_roundtrip);
    RUN_TEST(auth_v5_reauth_decodes_without_error);
    RUN_TEST(auth_v5_success_remaining_length_zero);
    RUN_TEST(auth_v5_success_no_props_roundtrip);
    RUN_TEST(encode_auth_v5_success_props_without_method_rejected);
    RUN_TEST(auth_v5_invalid_reason_code_rejected);
    RUN_TEST(decode_auth_v5_reason_code_past_buf_rejected);
#endif

    TEST_SUITE_END();

#ifdef WOLFMQTT_V5
    MqttProps_ShutDown();
#endif
}
