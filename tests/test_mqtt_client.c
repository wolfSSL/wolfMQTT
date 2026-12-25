/* test_mqtt_client.c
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

#include "wolfmqtt/mqtt_client.h"
#include "tests/unit_test.h"

#if defined(WOLFMQTT_MULTITHREAD) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
    #include <errno.h>
    #include <pthread.h>
    #include <time.h>
#endif

void run_mqtt_client_tests(void);

/* ============================================================================
 * Test Fixtures
 * ============================================================================ */

#define TEST_TX_BUF_SIZE 256
#define TEST_RX_BUF_SIZE 256
#define TEST_CMD_TIMEOUT_MS 1000

static MqttClient test_client;
static MqttNet test_net;
static byte test_tx_buf[TEST_TX_BUF_SIZE];
static byte test_rx_buf[TEST_RX_BUF_SIZE];

/* The library allocator is routed through here (tests/test_broker_alloc.h) so
 * a test can watch one allocation and record the state it was released in.
 * Only builds that force-include that header, and compile the client into the
 * test, have the hook. */
#ifdef WOLFMQTT_TEST_BROKER_ALLOC_H
static void* g_free_watch_ptr;
static int g_free_watch_count;
static int g_free_watch_lock_count;

void* wolfmqtt_test_broker_malloc(size_t size)
{
    return malloc(size);
}

/* Lock depth, or -1 where the build keeps no count to read. */
static int test_client_lock_depth(void)
{
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_POSIX_SEMAPHORES) && \
    !defined(WOLFMQTT_NO_COND_SIGNAL)
    return test_client.lockClient.lockCount;
#else
    return -1;
#endif
}

void wolfmqtt_test_broker_free(void* ptr)
{
    if (ptr != NULL && ptr == g_free_watch_ptr) {
        g_free_watch_count++;
        g_free_watch_lock_count = test_client_lock_depth();
    }
    free(ptr);
}

UT_MAYBE_UNUSED static void test_client_watch_free(void* ptr)
{
    g_free_watch_ptr = ptr;
    g_free_watch_count = 0;
    g_free_watch_lock_count = -1;
}
#endif /* WOLFMQTT_TEST_BROKER_ALLOC_H */

/* Mock network callbacks - just return errors since we're not actually
 * connecting to anything */
static int mock_net_connect(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_ERROR_NETWORK;
}

/* Succeeds, so MqttClient_NetConnect reaches the flag update. */
static int mock_net_connect_ok(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mock_net_read(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_ERROR_NETWORK;
}

static int mock_net_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_ERROR_NETWORK;
}

static int mock_net_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Counts MqttNet.disconnect invocations so a test can confirm
 * MqttSocket_Disconnect actually ran. */
static int g_disconnect_calls;
static int mock_net_disconnect_counting(void *context)
{
    (void)context;
    g_disconnect_calls++;
    return MQTT_CODE_SUCCESS;
}

#ifdef WOLFMQTT_NONBLOCK
/* Read side reports would-block, so a non-blocking wait defers rather than
 * completing or timing out. Defined here (not under the WOLFMQTT_NO_TIME
 * gate below) so the v5 flow-control tests can use it in a NO_TIME build. */
static int mock_net_read_wouldblock(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_CONTINUE;
}

#ifdef WOLFMQTT_V5
static int mock_net_write_wouldblock(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_CONTINUE;
}
#endif
#endif

static int test_client_inited;

static void setup(void)
{
    XMEMSET(&test_client, 0, sizeof(test_client));
    XMEMSET(&test_net, 0, sizeof(test_net));
    XMEMSET(test_tx_buf, 0, sizeof(test_tx_buf));
    XMEMSET(test_rx_buf, 0, sizeof(test_rx_buf));
    test_client_inited = 0;

    /* Setup mock network callbacks */
    test_net.connect = mock_net_connect;
    test_net.read = mock_net_read;
    test_net.write = mock_net_write;
    test_net.disconnect = mock_net_disconnect;
}

static void teardown(void)
{
    /* Only DeInit if Init succeeded - DeInit calls MqttProps_ShutDown
     * which decrements a ref counter that must be balanced with Init. */
    if (test_client_inited) {
        MqttClient_DeInit(&test_client);
    }
}

static int test_init_client(void)
{
    int rc = MqttClient_Init(&test_client, &test_net, NULL,
                             test_tx_buf, TEST_TX_BUF_SIZE,
                             test_rx_buf, TEST_RX_BUF_SIZE,
                             TEST_CMD_TIMEOUT_MS);
    if (rc == MQTT_CODE_SUCCESS) {
        test_client_inited = 1;
    }
    return rc;
}

/* Declare the precondition the MQTT send APIs require: a CONNECT has already
 * been written on this Network Connection. [MQTT-3.1.0-1] makes CONNECT the
 * first packet a Client sends, so MqttClient_Publish, _Subscribe,
 * _Unsubscribe, _Ping and _Disconnect refuse to put anything on the wire
 * before it. Tests that exercise those APIs in isolation - without driving a
 * full handshake through MqttClient_Connect - state that precondition here
 * rather than relying on the send path not checking it. */
static void test_client_connect_sent(void)
{
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_CONNECT_SENT);
}

/* ============================================================================
 * MqttClient_Init Tests
 * ============================================================================ */

TEST(init_null_client)
{
    int rc;

    rc = MqttClient_Init(NULL, &test_net, NULL,
                         test_tx_buf, TEST_TX_BUF_SIZE,
                         test_rx_buf, TEST_RX_BUF_SIZE,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(init_null_tx_buf)
{
    int rc;

    rc = MqttClient_Init(&test_client, &test_net, NULL,
                         NULL, TEST_TX_BUF_SIZE,
                         test_rx_buf, TEST_RX_BUF_SIZE,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(init_zero_tx_buf_len)
{
    int rc;

    rc = MqttClient_Init(&test_client, &test_net, NULL,
                         test_tx_buf, 0,
                         test_rx_buf, TEST_RX_BUF_SIZE,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(init_null_rx_buf)
{
    int rc;

    rc = MqttClient_Init(&test_client, &test_net, NULL,
                         test_tx_buf, TEST_TX_BUF_SIZE,
                         NULL, TEST_RX_BUF_SIZE,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(init_zero_rx_buf_len)
{
    int rc;

    rc = MqttClient_Init(&test_client, &test_net, NULL,
                         test_tx_buf, TEST_TX_BUF_SIZE,
                         test_rx_buf, 0,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(init_positive_rx_buf_len_supported)
{
    int rx_len;
    int rc;

    /* MqttClient_Init is shared by MQTT and MQTT-SN, whose minimum headers
     * differ. Protocol-specific packet readers enforce their own minimum. */
    for (rx_len = 1; rx_len < MQTT_PACKET_MAX_LEN_BYTES + 1; rx_len++) {
        rc = MqttClient_Init(&test_client, &test_net, NULL,
                             test_tx_buf, TEST_TX_BUF_SIZE,
                             test_rx_buf, rx_len,
                             TEST_CMD_TIMEOUT_MS);
        ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
        MqttClient_DeInit(&test_client);
    }
}

TEST(init_success)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Verify client structure is set up correctly */
    ASSERT_TRUE(test_client.tx_buf == test_tx_buf);
    ASSERT_EQ(TEST_TX_BUF_SIZE, test_client.tx_buf_len);
    ASSERT_TRUE(test_client.rx_buf == test_rx_buf);
    ASSERT_EQ(TEST_RX_BUF_SIZE, test_client.rx_buf_len);
    ASSERT_EQ(TEST_CMD_TIMEOUT_MS, test_client.cmd_timeout_ms);
}

TEST(init_negative_tx_buf_len)
{
    int rc;

    rc = MqttClient_Init(&test_client, &test_net, NULL,
                         test_tx_buf, -1,
                         test_rx_buf, TEST_RX_BUF_SIZE,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(init_negative_rx_buf_len)
{
    int rc;

    rc = MqttClient_Init(&test_client, &test_net, NULL,
                         test_tx_buf, TEST_TX_BUF_SIZE,
                         test_rx_buf, -1,
                         TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * MqttClient_DeInit Tests
 * ============================================================================ */

TEST(deinit_null_client)
{
    /* MqttClient_DeInit(NULL) still calls MqttProps_ShutDown() under
     * WOLFMQTT_V5, which decrements a refcount. Pair it with MqttProps_Init()
     * so the refcount stays balanced across test runs. */
#ifdef WOLFMQTT_V5
    (void)MqttProps_Init();
#endif
    /* Should not crash with NULL client */
    MqttClient_DeInit(NULL);
    /* If we reach here, test passes */
    ASSERT_TRUE(1);
}

TEST(deinit_after_init)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* DeInit should not crash */
    MqttClient_DeInit(&test_client);
    test_client_inited = 0;
    ASSERT_TRUE(1);
}

TEST(net_disconnect_wait_null_client)
{
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, MqttClient_NetDisconnect_Wait(NULL));
}

/* Without other threads the waiting disconnect closes the transport like
 * MqttClient_NetDisconnect. */
TEST(net_disconnect_wait_closes_transport)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT);

    rc = MqttClient_NetDisconnect_Wait(&test_client);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        (MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT)));
}

/* tx_buf and rx_buf belong to the caller, and the bundled examples free them
 * before calling MqttClient_DeInit, so DeInit must not write to them: doing
 * so would write into freed heap memory. Marker bytes must survive DeInit. */
TEST(deinit_leaves_caller_buffers_untouched)
{
    int rc;
    int i;
    int tx_kept = 1;
    int rx_kept = 1;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    XMEMSET(test_tx_buf, 0x5A, sizeof(test_tx_buf));
    XMEMSET(test_rx_buf, 0x5A, sizeof(test_rx_buf));

    MqttClient_DeInit(&test_client);
    test_client_inited = 0;

    for (i = 0; i < (int)sizeof(test_tx_buf); i++) {
        if (test_tx_buf[i] != 0x5A) {
            tx_kept = 0;
        }
    }
    for (i = 0; i < (int)sizeof(test_rx_buf); i++) {
        if (test_rx_buf[i] != 0x5A) {
            rx_kept = 0;
        }
    }
    ASSERT_TRUE(tx_kept);
    ASSERT_TRUE(rx_kept);
}

/* ============================================================================
 * MqttClient_Connect Tests
 * ============================================================================ */

TEST(connect_null_client)
{
    int rc;
    MqttConnect connect;

    XMEMSET(&connect, 0, sizeof(connect));

    rc = MqttClient_Connect(NULL, &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(connect_null_connect)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = MqttClient_Connect(&test_client, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(connect_both_null)
{
    int rc;

    rc = MqttClient_Connect(NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(connect_with_mock_network)
{
    int rc;
    MqttConnect connect;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    /* Connect will fail at the network write stage since mock returns error */
    rc = MqttClient_Connect(&test_client, &connect);
    /* Should fail with network error since mock network write returns error */
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
}

/* Regression test for tx_buf credential zeroing after CONNECT is sent.
 * Guards CLIENT_FORCE_ZERO(client->tx_buf, xfer) in MqttClient_Connect: the
 * original issue being prevented is plaintext credentials lingering in the
 * client's tx_buf after the CONNECT packet is written. Without this test, a
 * regression that deletes that line (or passes length 0) would pass silently. */
#define TEST_CONNECT_USERNAME "user"
#define TEST_CONNECT_PASSWORD "secret"

static int connect_mock_xfer;
static byte connect_mock_sent[TEST_TX_BUF_SIZE];

/* Set when a PUBREL (fixed header type 6) is written, so tests can assert the
 * QoS 2 handshake either did or did not emit one. */
static int g_pubrel_written;

/* Set when a PUBACK (type 4) or PUBREC (type 5) is written, so tests can assert
 * that an incoming QoS>0 PUBLISH was (or was not) acknowledged to the broker. */
static int g_pubresp_written;

/* Records the fixed-header packet type (4..7) of the most recent PUBLISH
 * response frame written to the wire, or MQTT_PACKET_TYPE_RESERVED when none was
 * written. Lets a test assert exactly which QoS acknowledgement (if any)
 * MqttClient_HandlePacket emitted for an incoming PUBLISH response. */
static int g_last_ack_written;

/* Counts every frame the client writes to the wire, of any type. A "no ack"
 * test asserts this stayed zero, which is stronger than only checking that no
 * known ack type was recorded: it also catches a frame whose type falls outside
 * the 4..7 range that g_last_ack_written tracks. */
static int g_frames_written;

/* Every PUBLISH-response packet id written to the wire, in order. */
static int g_ack_ids[8];
static int g_ack_id_count;

/* Packet id carried by the most recent PUBLISH-response frame written to the
 * wire. For a v3.1.1 ack the two-byte id sits right after the fixed header, so a
 * test can confirm the client echoed the id of the PUBLISH it is acknowledging. */
static int g_last_ack_id;

/* Counts msg_cb invocations so a test can assert an incoming PUBLISH was (or was
 * not) delivered to the application. */
#if (WOLFMQTT_MAX_QOS >= 2) && (MQTT_MAX_RECV_QOS2 < 65535)
static int g_dedup_msg_cb_calls;
static int mock_msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
    byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    g_dedup_msg_cb_calls++;
    return MQTT_CODE_SUCCESS;
}
#endif

static int mock_net_write_accept(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    byte ack_type;
    (void)context; (void)timeout_ms;
    if (buf != NULL && buf_len > 0) {
        ack_type = (byte)((buf[0] & 0xF0) >> 4);

        if (buf_len <= (int)sizeof(connect_mock_sent)) {
            XMEMCPY(connect_mock_sent, buf, (size_t)buf_len);
            connect_mock_xfer = buf_len;
        }

        /* Count the frame regardless of type. */
        g_frames_written++;

        if (ack_type == MQTT_PACKET_TYPE_PUBLISH_REL) {
            g_pubrel_written = 1;
        }
        if (ack_type == MQTT_PACKET_TYPE_PUBLISH_ACK ||
            ack_type == MQTT_PACKET_TYPE_PUBLISH_REC) {
            g_pubresp_written = 1;
        }
        /* Record which QoS acknowledgement reached the wire. The PUBREC/PUBREL
         * filter in MqttClient_HandlePacket decides this, so a test can read
         * back the exact ack type and catch a spurious or wrong-type frame. */
        if (ack_type == MQTT_PACKET_TYPE_PUBLISH_ACK ||
            ack_type == MQTT_PACKET_TYPE_PUBLISH_REC ||
            ack_type == MQTT_PACKET_TYPE_PUBLISH_REL ||
            ack_type == MQTT_PACKET_TYPE_PUBLISH_COMP) {
            g_last_ack_written = ack_type;
            if (buf_len >= 4) {
                g_last_ack_id = (buf[2] << 8) | buf[3];
                /* Keep the full sequence so a test can check [MQTT-4.6.0-2]
                 * ordering, not just the last value. */
                if (g_ack_id_count <
                        (int)(sizeof(g_ack_ids) / sizeof(g_ack_ids[0]))) {
                    g_ack_ids[g_ack_id_count++] = g_last_ack_id;
                }
            }
        }
    }
    /* Pretend the full packet was sent so MqttClient_Connect reaches the
     * CLIENT_FORCE_ZERO step. */
    return buf_len;
}

static int buf_contains(const byte* buf, int buf_len,
    const char* needle, int needle_len)
{
    int i;
    if (buf == NULL || needle_len <= 0 || buf_len < needle_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= buf_len; i++) {
        if (XMEMCMP(&buf[i], needle, (size_t)needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

TEST(connect_clears_tx_buf_credentials)
{
    int rc;
    int i;
    MqttConnect connect;
    const int user_len = (int)sizeof(TEST_CONNECT_USERNAME) - 1;
    const int pass_len = (int)sizeof(TEST_CONNECT_PASSWORD) - 1;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Swap in a write mock that accepts the packet and records what was
     * sent. Read still returns MQTT_CODE_ERROR_NETWORK so MqttClient_Connect
     * returns after the CLIENT_FORCE_ZERO step. */
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));
    test_net.write = mock_net_write_accept;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";
    connect.username = TEST_CONNECT_USERNAME;
    connect.password = TEST_CONNECT_PASSWORD;

    rc = MqttClient_Connect(&test_client, &connect);
    /* The read mock cannot deliver a CONNECT_ACK, so a successful return
     * would be wrong regardless of the zeroing step. */
    ASSERT_NE(MQTT_CODE_SUCCESS, rc);

    /* Confirm the write path actually ran with credentials present. Without
     * this, the zeroing assertion below could pass trivially. */
    ASSERT_TRUE(connect_mock_xfer > 0);
    ASSERT_TRUE(buf_contains(connect_mock_sent, connect_mock_xfer,
                             TEST_CONNECT_USERNAME, user_len));
    ASSERT_TRUE(buf_contains(connect_mock_sent, connect_mock_xfer,
                             TEST_CONNECT_PASSWORD, pass_len));

    /* Core regression check: credentials must not remain in tx_buf after
     * MqttClient_Connect returns. Scans the full buffer because the zeroed
     * region covers [0..xfer) and the remainder was zero-initialized at
     * setup. */
    ASSERT_FALSE(buf_contains(test_client.tx_buf, TEST_TX_BUF_SIZE,
                              TEST_CONNECT_USERNAME, user_len));
    ASSERT_FALSE(buf_contains(test_client.tx_buf, TEST_TX_BUF_SIZE,
                              TEST_CONNECT_PASSWORD, pass_len));

    /* Stronger boundary check: every byte the mock observed being written
     * must now be zero. This catches both deletion of the CLIENT_FORCE_ZERO
     * call and an `xfer` -> `0` mutation that turns the wipe into a no-op. */
    for (i = 0; i < connect_mock_xfer; i++) {
        if (test_client.tx_buf[i] != 0) {
            FAIL("tx_buf byte within xfer range is non-zero after CONNECT");
        }
    }
}

#ifdef WOLFMQTT_V5
/* The client cannot resolve inbound Topic Aliases, so MqttClient_Connect must
 * not advertise the capability: a caller-supplied nonzero Topic Alias Maximum
 * is rejected before any CONNECT is sent, rather than advertised and then
 * contradicted when the server's aliased PUBLISH is refused. */
TEST(connect_rejects_nonzero_inbound_topic_alias_max)
{
    int rc;
    MqttConnect connect;
    MqttProp ta_max_prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));
    test_net.write = mock_net_write_accept;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";
    XMEMSET(&ta_max_prop, 0, sizeof(ta_max_prop));
    ta_max_prop.type = MQTT_PROP_TOPIC_ALIAS_MAX;
    ta_max_prop.data_short = 5;
    ta_max_prop.next = NULL;
    connect.props = &ta_max_prop;

    rc = MqttClient_Connect(&test_client, &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    /* Rejected before the transport was touched. */
    ASSERT_EQ(0, connect_mock_xfer);

    /* A zero (or absent) Topic Alias Maximum is accepted and does reach the
     * write path. */
    ta_max_prop.data_short = 0;
    rc = MqttClient_Connect(&test_client, &connect);
    ASSERT_NE(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_TRUE(connect_mock_xfer > 0);
}
#endif /* WOLFMQTT_V5 */

#if defined(WOLFMQTT_V5) && !defined(WOLFMQTT_NO_SESSION_REPLAY) && \
    WOLFMQTT_MAX_QOS >= 1
/* [MQTT-4.4.0-1] A persistent Session must re-send every unacknowledged
 * QoS > 0 PUBLISH, but Topic Aliases end with the Network Connection (MQTT 5.0
 * section 3.3.2.3.4), so an alias-only PUBLISH (empty Topic Name) could not
 * be re-sent. It is refused before anything is written. Without a persistent
 * Session, or with the Topic Name present, it is not refused for this. */
TEST(publish_v5_alias_only_qos1_persistent_session_rejected)
{
    int rc;
    MqttPublish publish;
    MqttProp alias;
    static byte payload[] = "x";

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.topic_alias_max = 10;
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_PERSISTENT_SESSION);
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;
    g_frames_written = 0;

    XMEMSET(&alias, 0, sizeof(alias));
    alias.type = MQTT_PROP_TOPIC_ALIAS;
    alias.data_short = 1;
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "";
    publish.props = &alias;
    publish.buffer = payload;
    publish.total_len = 1;
    publish.buffer_len = 1;

    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);

    /* Control: the full Topic Name with the alias may be re-sent. */
    XMEMSET(&publish.stat, 0, sizeof(publish.stat));
    publish.topic_name = "t";
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_TRUE(g_frames_written > 0);
}
#endif

/* Serves a pre-staged response packet (e.g. a SUBACK) one chunk per read so a
 * full client request/response round-trip can run against the mock net. */
static byte g_canned_buf[64];
static int g_canned_len;
static int g_canned_pos;
/* -1 samples the outbound reservations on the next read: for a reconnect,
 * after CONNECT is on the wire and before CONNACK. 0 disables. */
static int g_hold_probe_id;

static int mock_net_read_canned(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    int n;
    (void)context; (void)timeout_ms;
    if (g_hold_probe_id < 0) {
        g_hold_probe_id = 0;
        for (n = 0; n < MQTT_MAX_SEND_INFLIGHT; n++) {
            if (test_client.send_inflight[n].packet_id != 0) {
                g_hold_probe_id = (int)test_client.send_inflight[n].packet_id;
                break;
            }
        }
    }
    n = g_canned_len - g_canned_pos;
    if (n <= 0) {
        return 0; /* exhausted -> MQTT_CODE_CONTINUE under nonblock */
    }
    if (n > buf_len) {
        n = buf_len;
    }
    XMEMCPY(buf, g_canned_buf + g_canned_pos, n);
    g_canned_pos += n;
    return n;
}

/* [MQTT-3.1.0-1] "After a Network Connection is established by a Client to a
 * Server, the first Packet sent from the Client to the Server MUST be a
 * CONNECT Packet." MQTT_CLIENT_FLAG_IS_CONNECTED tracks only the transport, so
 * an application that calls MqttClient_NetConnect and then publishes used to
 * put a PUBLISH on the wire as the first MQTT packet. Nothing may reach the
 * network before CONNECT. */
TEST(publish_before_connect_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Transport up, MQTT handshake not started - what NetConnect leaves. */
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish(&test_client, &publish);

    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* Same rule for the other client-to-server Control Packets. */
TEST(subscribe_before_connect_rejected)
{
    int rc;
    MqttSubscribe subscribe;
    MqttTopic topic;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    topic.qos = MQTT_QOS_0;
    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    rc = MqttClient_Subscribe(&test_client, &subscribe);

    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);
}

TEST(unsubscribe_before_connect_rejected)
{
    int rc;
    MqttUnsubscribe unsubscribe;
    MqttTopic topic;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "test/topic";
    unsubscribe.packet_id = 1;
    unsubscribe.topic_count = 1;
    unsubscribe.topics = &topic;

    rc = MqttClient_Unsubscribe(&test_client, &unsubscribe);

    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);
}

TEST(ping_before_connect_rejected)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Ping(&test_client);

    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);
}

TEST(disconnect_before_connect_rejected)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Disconnect(&test_client);

    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* Positive control for the whole guard: after a real CONNECT the same publish
 * reaches the wire, so the check gates on handshake state and not on the
 * publish itself. */
TEST(publish_after_connect_allowed)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* CONNACK v3.1.1: type=0x20, remain=2, flags=0x00, return_code=0x00. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    g_frames_written = 0;
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish(&test_client, &publish);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written);
}

/* [MQTT-3.1.0-2] "A Client can only send the CONNECT Packet once over a
 * Network Connection. The Server MUST process a second CONNECT Packet sent
 * from a Client as a protocol violation and disconnect the Client." A second
 * MqttClient_Connect on the same transport must be refused before anything is
 * encoded, and closing the Network Connection must make a new one legal again.
 */
TEST(second_connect_on_same_network_connection_rejected)
{
    int rc;
    int i;
    MqttConnect connect;
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    g_frames_written = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written);

    /* Second handshake attempt on the same transport, fresh CONNECT object. */
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MqttClient_Connect(&test_client, &connect);

    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(1, g_frames_written); /* nothing new reached the wire */

    /* Closing the Network Connection starts a new one, where CONNECT is legal
     * again - the sequence a reconnecting application must follow. */
    rc = MqttClient_NetDisconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    g_canned_pos = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_frames_written);
}

/* A broker that accepts the connection returns a CONNACK whose return code is
 * MQTT_CONNECT_ACK_CODE_ACCEPTED (0). MqttClient_Connect must surface this as
 * MQTT_CODE_SUCCESS. Paired with the refusal test below so a boundary mutation
 * of the return-code check cannot pass both cases. */
TEST(connect_accepted_connack_returns_success)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v3.1.1: type=0x20, remain=2, flags=0x00, return_code=0x00. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_ACCEPTED, connect.ack.return_code);
}

/* [MQTT-3.2.2-1] / [MQTT-3.2.2-4] When the Client requests Clean Session /
 * Clean Start, the Server MUST report Session Present = 0. A successful CONNACK
 * that reports Session Present = 1 in that case is a protocol violation, so the
 * client must refuse the connection rather than report success. */
TEST(connect_clean_session_present_mismatch_refused)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v3.1.1: type=0x20, remain=2, flags=0x01 (Session Present),
     * return_code=0x00 (accepted). */
    static const byte connack[] = { 0x20, 0x02, 0x01, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
}

/* Positive control: with Clean Session = 0 the client may resume a prior
 * session, so Session Present = 1 is valid and must be accepted, confirming the
 * cross-check keys off the requested Clean Session and does not over-reject. */
TEST(connect_resume_session_present_accepted)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v3.1.1: flags=0x01 (Session Present), return_code=0x00. */
    static const byte connack[] = { 0x20, 0x02, 0x01, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

/* A broker that refuses the connection returns a CONNACK whose return code is
 * non-zero (0x05 = not authorized here). MqttClient_Connect must surface this
 * as MQTT_CODE_ERROR_CONNECT_REFUSED rather than MQTT_CODE_SUCCESS, else an
 * application using the connect result as its authentication gate would treat a
 * rejected login as a live session. This pins detection that previously had no
 * round-trip test. */
TEST(connect_refused_connack_returns_connect_refused)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v3.1.1: type=0x20, remain=2, flags=0x00, return_code=0x05
     * (not authorized). */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x05 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_CONNECT_REFUSED, rc);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_REFUSED_NOT_AUTH, connect.ack.return_code);
}

#ifdef WOLFMQTT_V5
/* [MQTT-3.1.2-2] A v3.1.1-only server refuses a level 5 CONNECT with the
 * two-byte v3.1.1 CONNACK 0x20 0x02 0x00 0x01. A v5 client must report it as
 * a refused connection the caller can retry at level 4, not as a malformed
 * packet. */
TEST(connect_v5_v311_protocol_level_refusal_returns_connect_refused)
{
    int rc;
    int i;
    MqttConnect connect;
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x01 };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_CONNECT_REFUSED, rc);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_REFUSED_PROTO, connect.ack.return_code);
}
#endif /* WOLFMQTT_V5 */

/* Counts deliveries through test_accept_message_cb (defined further down);
 * declared here, outside every feature guard, for all builds. */
static int g_msg_cb_calls;

#if defined(WOLFMQTT_V5)
/* MQTT v5: an accepted CONNACK (return code 0) that advertises server
 * properties must latch them into long-lived client state so the publish and
 * packet-size guards stay meaningful without a registered property callback.
 * Feeds Maximum QoS=1, Retain Available=0 and Maximum Packet Size=1024 and
 * asserts each field was updated. Paired with the refusal test below so the
 * accept-only gate that guards this mutation is exercised from both sides. */
TEST(connect_accepted_connack_latches_v5_props)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5: type=0x20, remain=0x0C, flags=0x00, return_code=0x00,
     * prop_len=0x09, [0x24 0x01]=Max QoS 1, [0x25 0x00]=Retain Avail 0,
     * [0x27 00 00 04 00]=Max Packet Size 1024. */
    static const byte connack[] = {
        0x20, 0x0C, 0x00, 0x00, 0x09,
        0x24, 0x01,
        0x25, 0x00,
        0x27, 0x00, 0x00, 0x04, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_ACCEPTED, connect.ack.return_code);
    /* Advertised Max QoS 1 is narrowed against this build's WOLFMQTT_MAX_QOS,
     * so a QoS-capped (WOLFMQTT_MAX_QOS=0) build latches 0 rather than 1. */
    ASSERT_EQ((WOLFMQTT_MAX_QOS < MQTT_QOS_1) ? (byte)WOLFMQTT_MAX_QOS :
              MQTT_QOS_1, test_client.max_qos);
    ASSERT_EQ(0, test_client.retain_avail);
    ASSERT_EQ(1024, test_client.packet_sz_max);
}

/* An accepted v5 CONNACK can carry MQTT_PROP_AUTH_DATA, which decodes as a
 * pointer into rx_buf with no copy. After MqttClient_Connect returns that
 * plaintext must not linger in rx_buf. Feed a CONNACK with a distinctive
 * AUTH_DATA blob and assert it is scrubbed. */
TEST(connect_v5_scrubs_connack_auth_data_from_rx_buf)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5: type=0x20, remain=0x1C, flags=0x00, return_code=0x00,
     * prop_len=0x19, then AUTH_METHOD (0x15)="PLAIN" and AUTH_DATA (0x16)
     * binary length 14 = "SASLfinalPROOF". [MQTT-3.1.2.11.10] requires
     * AUTH_METHOD whenever AUTH_DATA is present. */
    static const byte connack[] = {
        0x20, 0x1C, 0x00, 0x00, 0x19,
        0x15, 0x00, 0x05, 'P', 'L', 'A', 'I', 'N',
        0x16, 0x00, 0x0E,
        'S', 'A', 'S', 'L', 'f', 'i', 'n', 'a', 'l', 'P', 'R', 'O', 'O', 'F'
    };
    static const char blob[] = "SASLfinalPROOF";
    const int blob_len = (int)sizeof(blob) - 1;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    /* Success + accepted proves the AUTH_DATA CONNACK was decoded (and thus
     * was resident in rx_buf). */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CONNECT_ACK_CODE_ACCEPTED, connect.ack.return_code);
    /* The AUTH_DATA plaintext must not remain anywhere in rx_buf. rx_buf was
     * zero-initialized at setup, so scanning the full length reads only
     * initialized bytes. */
    ASSERT_FALSE(buf_contains(test_client.rx_buf, test_client.rx_buf_len,
                             blob, blob_len));
}

/* [MQTT-4.12.0-1] A Client that did not include an Authentication Method in its
 * CONNECT MUST NOT send an AUTH packet. After a CONNECT that negotiated no
 * enhanced authentication, MqttClient_Auth must refuse to put an AUTH on the
 * wire even when the caller supplies a well-formed AUTH carrying a method. */
TEST(auth_without_connect_method_rejected)
{
    int rc;
    MqttAuth auth;
    MqttProp* prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    /* Fresh client: no CONNECT Authentication Method was negotiated. */

    XMEMSET(&auth, 0, sizeof(auth));
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    prop = MqttClient_PropsAdd(&auth.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_AUTH_METHOD;
    prop->data_str.str = (char*)"SCRAM-SHA-256";
    prop->data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Auth(&test_client, &auth);

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);

    MqttClient_PropsFree(auth.props);
}

/* Run a v5 CONNECT against a canned accepted CONNACK, optionally carrying an
 * Authentication Method property. Exercises MqttConnect_HasAuthMethod and its
 * per-connection assignment in MqttClient_Connect rather than poking
 * client->auth_method_set directly. */
static int run_connect_v5_with_auth_method_write(int with_method,
    MqttNetWriteCb write_cb)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttProp method_prop;
    /* v5 CONNACK: accepted, Session Present = 0, no properties. */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    test_net.write = write_cb;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";
    if (with_method) {
        XMEMSET(&method_prop, 0, sizeof(method_prop));
        method_prop.type = MQTT_PROP_AUTH_METHOD;
        method_prop.data_str.str = (char*)"SCRAM-SHA-256";
        method_prop.data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");
        connect.props = &method_prop;
    }

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    return rc;
}

static int run_connect_v5_with_auth_method(int with_method)
{
    return run_connect_v5_with_auth_method_write(with_method,
        mock_net_write_accept);
}

/* Positive control: after a CONNECT that did carry an Authentication Method,
 * MqttClient_Auth must not be blocked by the new guard and the AUTH must reach
 * the wire. Guards against the guard over-rejecting legitimate re-auth. The
 * flag is set by driving a real CONNECT, so the detection helper and its
 * assignment are covered too. A second CONNECT without the property must reset
 * the flag, since enhanced authentication is negotiated per connection
 * [MQTT-4.12.0-1]. */
TEST(auth_with_connect_method_allowed)
{
    int rc;
    MqttAuth auth;
    MqttProp* prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = run_connect_v5_with_auth_method(1);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, (int)test_client.auth_method_set);

    XMEMSET(&auth, 0, sizeof(auth));
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    prop = MqttClient_PropsAdd(&auth.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_AUTH_METHOD;
    prop->data_str.str = (char*)"SCRAM-SHA-256";
    prop->data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Auth(&test_client, &auth);

    /* Not blocked by the new guard, and the AUTH was written to the wire. */
    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_TRUE(g_frames_written > 0);

    MqttClient_PropsFree(auth.props);

    /* Reconnect without the property: the negotiation does not carry over, so
     * the same AUTH must now be refused before anything reaches the wire.
     * [MQTT-3.1.0-2] allows only one CONNECT per Network Connection, so the
     * old one is closed first - the same sequence an application must use. */
    rc = MqttClient_NetDisconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    XMEMSET(&auth, 0, sizeof(auth));
    rc = run_connect_v5_with_auth_method(0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, (int)test_client.auth_method_set);

    auth.reason_code = MQTT_REASON_CONT_AUTH;
    prop = MqttClient_PropsAdd(&auth.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_AUTH_METHOD;
    prop->data_str.str = (char*)"SCRAM-SHA-256";
    prop->data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Auth(&test_client, &auth);

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);

    MqttClient_PropsFree(auth.props);
}

#ifdef WOLFMQTT_NONBLOCK
/* Start a v5 CONNECT that carries an Authentication Method and return once it
 * is on the wire but no CONNACK has arrived (the canned reader has nothing to
 * deliver yet). */
static int start_connect_v5_auth_pending(MqttConnect* connect,
    MqttProp* method_prop)
{
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    g_canned_len = 0;
    g_canned_pos = 0;

    XMEMSET(connect, 0, sizeof(*connect));
    connect->keep_alive_sec = 60;
    connect->clean_session = 1;
    connect->client_id = "test_client";
    XMEMSET(method_prop, 0, sizeof(*method_prop));
    method_prop->type = MQTT_PROP_AUTH_METHOD;
    method_prop->data_str.str = (char*)"SCRAM-SHA-256";
    method_prop->data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");
    connect->props = method_prop;

    return MqttClient_Connect(&test_client, connect);
}

/* [MQTT-3.1.2-30] After a CONNECT with an Authentication Method the Client
 * MUST NOT send any packet other than AUTH or DISCONNECT until it receives
 * CONNACK. A nonblocking MqttClient_Connect returns to the caller in that
 * window, so PUBLISH, SUBSCRIBE and PINGREQ must be refused there, and
 * allowed again once the CONNACK has been processed. */
TEST(connect_auth_pending_blocks_other_packets)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttProp method_prop;
    MqttPublish publish;
    MqttSubscribe subscribe;
    MqttTopic topic;
    MqttPing ping;
    /* v5 CONNACK: accepted, Session Present = 0, no properties. */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = start_connect_v5_auth_pending(&connect, &method_prop);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_CONNECT_SENT));

    g_frames_written = 0;
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "t";
    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;
    rc = MqttClient_Subscribe(&test_client, &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);

    XMEMSET(&ping, 0, sizeof(ping));
    rc = MqttClient_Ping_ex(&test_client, &ping);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);

    /* The CONNACK arrives: the handshake completes and PUBLISH is allowed. */
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    g_frames_written = 0;
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_frames_written > 0);
}

/* DISCONNECT stays allowed while the authentication exchange is pending
 * [MQTT-3.1.2-30]. */
TEST(connect_auth_pending_allows_disconnect)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttProp method_prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = start_connect_v5_auth_pending(&connect, &method_prop);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    g_frames_written = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Disconnect(&test_client);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_frames_written > 0);
}

/* UNSUBSCRIBE is refused in the [MQTT-3.1.2-30] window like PUBLISH, and the
 * automatic keep-alive does not send a PINGREQ there even when one is due. */
TEST(connect_auth_pending_blocks_unsubscribe_and_keepalive)
{
    int rc;
    MqttConnect connect;
    MqttProp method_prop;
    MqttUnsubscribe unsub;
    MqttTopic topic;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = start_connect_v5_auth_pending(&connect, &method_prop);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    g_frames_written = 0;
    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "t";
    unsub.packet_id = 2;
    unsub.topic_count = 1;
    unsub.topics = &topic;
    rc = MqttClient_Unsubscribe(&test_client, &unsub);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);

    /* A keep-alive ping is due: nothing has been sent since time 0. */
    test_client.keep_alive_sec = 60;
    test_client.last_tx_time = 0;
    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(0, g_frames_written);
}

/* AUTH stays allowed in the window [MQTT-3.1.2-30]: it is how the exchange
 * proceeds. */
TEST(connect_auth_pending_allows_auth)
{
    int rc;
    MqttConnect connect;
    MqttProp method_prop;
    MqttAuth auth;
    MqttProp* prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = start_connect_v5_auth_pending(&connect, &method_prop);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    XMEMSET(&auth, 0, sizeof(auth));
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    prop = MqttClient_PropsAdd(&auth.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_AUTH_METHOD;
    prop->data_str.str = (char*)"SCRAM-SHA-256";
    prop->data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");

    g_frames_written = 0;
    rc = MqttClient_Auth(&test_client, &auth);
    ASSERT_NE(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_TRUE(g_frames_written > 0);

    MqttClient_PropsFree(auth.props);
}

/* The window belongs to its Network Connection: after one that never got its
 * CONNACK is closed, a new connection whose CONNECT has no Authentication
 * Method is not held back by it. */
TEST(connect_auth_pending_cleared_by_reconnect)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttProp method_prop;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    rc = start_connect_v5_auth_pending(&connect, &method_prop);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    rc = run_connect_v5_with_auth_method(0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    g_frames_written = 0;
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_frames_written > 0);
}
#endif /* WOLFMQTT_NONBLOCK */

static int g_auth_pending_at_connect_write;

static int mock_net_write_note_auth_pending(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    if (buf != NULL && buf_len > 0 &&
            ((buf[0] >> 4) & 0x0F) == MQTT_PACKET_TYPE_CONNECT) {
        g_auth_pending_at_connect_write =
            (test_client.flags & MQTT_CLIENT_FLAG_AUTH_PENDING) != 0;
    }
    return mock_net_write_accept(context, buf, buf_len, timeout_ms);
}

/* [MQTT-3.1.2-30] The window must already be closed to other senders when
 * the CONNECT reaches the peer; raising it only after the write would let
 * another thread send in between, or leave it stuck if a reader processed the
 * CONNACK first. The write callback records the flag as the CONNECT goes out,
 * and the CONNACK then clears it. */
TEST(connect_auth_pending_raised_before_connect_write)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_auth_pending_at_connect_write = 0;

    rc = run_connect_v5_with_auth_method_write(1,
        mock_net_write_note_auth_pending);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_auth_pending_at_connect_write);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_AUTH_PENDING));
}

/* MQTT 3.1.1 section 2.2.1 lists packet type 15 as Reserved/Forbidden; AUTH
 * exists only from v5. A session negotiated at protocol level 4 must treat a
 * received type-15 packet as a protocol violation [MQTT-4.8.0-1] even in a
 * v5-capable build: the wait path reports PACKET_TYPE and tears the link down
 * instead of decoding it as AUTH. */
TEST(wait_message_v311_rejects_auth_packet_type)
{
    int rc;
    int i;
    /* AUTH short form: type=0xF0, remain=0 (valid in v5, reserved in v3.1.1). */
    static const byte auth[] = { 0xF0, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;

    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, auth, sizeof(auth));
    g_canned_len = (int)sizeof(auth);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_TYPE, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.read);
    ASSERT_EQ(0, test_client.msg.stat.isReadActive);
}

/* Positive control: the same bytes are a well-formed v5 AUTH (Reason Code
 * Success, no Properties) and must still be accepted at protocol level 5. */
TEST(wait_message_v5_accepts_auth_packet_type)
{
    int rc;
    int i;
    static const byte auth[] = { 0xF0, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, auth, sizeof(auth));
    g_canned_len = (int)sizeof(auth);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CLIENT_FLAG_IS_CONNECTED,
        (int)(MqttClient_Flags(&test_client, 0, 0) &
              MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* MQTT 3.1.1 section 3.14: "The DISCONNECT Packet is the final Control Packet
 * sent from the Client to the Server" - there is no server-to-client
 * DISCONNECT below v5, where section 3.14 first allows one. A v5-capable build
 * must still reject it on a protocol level 4 session, matching what a build
 * without v5 support does for the same bytes. */
TEST(wait_message_v311_rejects_disconnect_packet_type)
{
    int rc;
    int i;
    /* DISCONNECT: type=0xE0, remain=0. */
    static const byte disconnect[] = { 0xE0, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;

    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, disconnect, sizeof(disconnect));
    g_canned_len = (int)sizeof(disconnect);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_TYPE, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.read);
    ASSERT_EQ(0, test_client.msg.stat.isReadActive);
}

/* Inbound PUBLISH whose variable header does not fit in rx_buf. */
#define OVERSIZE_TOPIC_LEN 300
static byte g_oversize_buf[3 + 2 + OVERSIZE_TOPIC_LEN];
static int g_oversize_len;
static int g_oversize_pos;

static int mock_net_read_oversize(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    int n;
    (void)context; (void)timeout_ms;
    n = g_oversize_len - g_oversize_pos;
    if (n <= 0) {
        return 0; /* exhausted -> MQTT_CODE_CONTINUE under nonblock */
    }
    if (n > buf_len) {
        n = buf_len;
    }
    XMEMCPY(buf, g_oversize_buf + g_oversize_pos, n);
    g_oversize_pos += n;
    return n;
}

/* MQTT 3.1.1 section 2.2.3: Remaining Length counts the bytes left in the
 * packet. A PUBLISH whose Topic Name is longer than rx_buf is read only up to
 * the buffer size and its decode fails, leaving the rest of the packet on the
 * transport. The receiver has lost framing, so it must close the Network
 * Connection [MQTT-4.8.0-1] rather than parse the leftover bytes (attacker
 * chosen topic bytes) as the next packet. */
TEST(wait_message_oversize_publish_header_disconnects)
{
    int rc;
    int i;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    /* PUBLISH QoS 0:
     *   0x30           type=PUBLISH, flags=0
     *   0xAE 0x02      Remaining Length = 302 (VBI: 0x2E | 0x80, 0x02)
     *   0x01 0x2C      Topic Name length = 300
     *   'a' x 300      Topic Name, no payload */
    g_oversize_buf[0] = 0x30;
    g_oversize_buf[1] = 0xAE;
    g_oversize_buf[2] = 0x02;
    g_oversize_buf[3] = 0x01;
    g_oversize_buf[4] = 0x2C;
    XMEMSET(&g_oversize_buf[5], 'a', OVERSIZE_TOPIC_LEN);
    g_oversize_len = (int)sizeof(g_oversize_buf);
    g_oversize_pos = 0;
    ASSERT_TRUE(g_oversize_len > TEST_RX_BUF_SIZE);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_oversize;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_TRUE(rc < 0);
    ASSERT_NE(MQTT_CODE_CONTINUE, rc);
    /* Bytes of the packet were left unread, so the link must be dead. */
    ASSERT_TRUE(g_oversize_pos < g_oversize_len);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.read);
    ASSERT_EQ(0, test_client.msg.stat.isReadActive);
}

#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_PROPERTY_CB) && \
    !defined(WOLFMQTT_DYN_PROP)
static int failing_publish_prop_cb(MqttClient* client, MqttProp* head,
    void* ctx)
{
    (void)client; (void)head; (void)ctx;
    return MQTT_CODE_ERROR_SYSTEM;
}

/* The decoded property list of an inbound v5 PUBLISH is kept for the message
 * callback. When the property callback fails that read is terminal, so the
 * list must still go back to the shared static pool; otherwise each such
 * PUBLISH leaks pool slots until every v5 decode fails for lack of them. */
TEST(wait_message_v5_publish_prop_cb_error_frees_props)
{
    int rc;
    int i;
    int j;
    MqttProp* head = NULL;
    MqttProp* prop;
    /* v5 PUBLISH QoS 0: topic "t" (3 bytes), Properties length 7 holding
     * User Property (0x26) "k"="v" (1 + 3 + 3 bytes), payload "p".
     * Remaining Length 3 + 1 + 7 + 1 = 12. */
    static const byte publish[] = {
        0x30, 0x0C,
        0x00, 0x01, 't',
        0x07, 0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v',
        'p'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_SetPropertyCallback(&test_client,
        failing_publish_prop_cb, NULL));
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;

    /* More PUBLISHes than the pool has slots */
    for (i = 0; i < MQTT_MAX_PROPS + 1; i++) {
        XMEMCPY(g_canned_buf, publish, sizeof(publish));
        g_canned_len = (int)sizeof(publish);
        g_canned_pos = 0;
        rc = MQTT_CODE_CONTINUE;
        for (j = 0; j < 20 && rc == MQTT_CODE_CONTINUE; j++) {
            rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
        }
        ASSERT_EQ(MQTT_CODE_ERROR_SYSTEM, rc);
    }
    ASSERT_NULL(test_client.msg.publish.props);

    prop = MqttProps_Add(&head);
    ASSERT_NOT_NULL(prop);
    (void)MqttProps_Free(head);
}
#endif

#ifdef WOLFMQTT_V5
/* MQTT 5.0 section 3.14.2.2.2: if the Session Expiry Interval in CONNECT was
 * zero (or absent), a non-zero Session Expiry Interval in the Client's
 * DISCONNECT is a Protocol Error, so the client must not send one. */
TEST(disconnect_v5_nonzero_session_expiry_after_zero_rejected)
{
    MqttConnect connect;
    MqttDisconnect disc;
    MqttProp* prop;
    int rc;
    int i;
    /* v5 CONNACK, Session Present 0, Reason Code Success, no properties */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.connect = mock_net_connect_ok;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    /* CONNECT without a Session Expiry Interval: zero */
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "expiry_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    XMEMSET(&disc, 0, sizeof(disc));
    prop = MqttClient_PropsAdd(&disc.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_SESSION_EXPIRY_INTERVAL;
    prop->data_int = 10;
    g_frames_written = 0;
    rc = MqttClient_Disconnect_ex(&test_client, &disc);
    (void)MqttClient_PropsFree(disc.props);

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);
}
#endif

#ifdef WOLFMQTT_V5
/* The Session Expiry check above walks the DISCONNECT properties before the
 * encoder does. A circular list must not hang it; the encoder rejects the
 * list once it exceeds MQTT_MAX_PROPS entries. */
TEST(disconnect_v5_circular_props_after_zero_expiry_rejected)
{
    MqttConnect connect;
    MqttDisconnect disc;
    MqttProp a;
    MqttProp b;
    int rc;
    int i;
    /* v5 CONNACK, Session Present 0, Reason Code Success, no properties */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.connect = mock_net_connect_ok;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "expiry_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Two Reason String nodes pointing at each other */
    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&b, 0, sizeof(b));
    a.type = MQTT_PROP_REASON_STR;
    b.type = MQTT_PROP_REASON_STR;
    a.next = &b;
    b.next = &a;
    XMEMSET(&disc, 0, sizeof(disc));
    disc.props = &a;
    g_frames_written = 0;
    rc = MqttClient_Disconnect_ex(&test_client, &disc);

    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_EQ(0, g_frames_written);
}
#endif

#ifdef WOLFMQTT_V5
/* Positive control for the rule above: after a non-zero Session Expiry
 * Interval in CONNECT, the Client may change it in DISCONNECT. */
TEST(disconnect_v5_nonzero_session_expiry_after_nonzero_allowed)
{
    MqttConnect connect;
    MqttDisconnect disc;
    MqttProp* prop;
    int rc;
    int i;
    /* v5 CONNACK, Session Present 0, Reason Code Success, no properties */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.connect = mock_net_connect_ok;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "expiry_client";
    prop = MqttClient_PropsAdd(&connect.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_SESSION_EXPIRY_INTERVAL;
    prop->data_int = 60;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    (void)MqttClient_PropsFree(connect.props);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    XMEMSET(&disc, 0, sizeof(disc));
    prop = MqttClient_PropsAdd(&disc.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_SESSION_EXPIRY_INTERVAL;
    prop->data_int = 10;
    g_frames_written = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Disconnect_ex(&test_client, &disc);
    }
    (void)MqttClient_PropsFree(disc.props);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written);
    ASSERT_EQ(0xE0, (int)connect_mock_sent[0]);
}
#endif

/* Without a publish callback nothing can supply payload bytes beyond the
 * caller's buffer, so a buffer_len shorter than total_len would make the
 * continuation copies read past it. Such a publish is refused before anything
 * is written. (buffer_len 0 keeps meaning "the buffer holds total_len".) */
TEST(publish_short_buffer_without_callback_rejected)
{
    MqttPublish publish;
    static byte payload[8] = { 0 };
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_accept;
    g_frames_written = 0;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = payload;
    publish.buffer_len = 4;
    publish.total_len = (word32)sizeof(payload);
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);
}

#if WOLFMQTT_MAX_QOS < 2
static int test_accept_message_cb(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done);

/* A client built with WOLFMQTT_MAX_QOS < 2 has no QoS 2 duplicate
 * suppression, so it must not ask for more than its cap. The requested QoS
 * is lowered to the cap, as the broker does for its grants. v3.1.1 SUBSCRIBE
 * (MQTT 3.1.1 section 3.8): 0x82, Remaining Length 6, packet id 1, filter
 * "a", Requested QoS byte last. */
TEST(subscribe_qos_clamped_to_build_max)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topic;
    /* SUBACK packet id 1 granting the cap */
    static const byte suback[] = { 0x90, 0x03, 0x00, 0x01, WOLFMQTT_MAX_QOS };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, suback, sizeof(suback));
    g_canned_len = (int)sizeof(suback);
    g_canned_pos = 0;
    connect_mock_xfer = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_2;
    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;
    g_frames_written = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written);
    ASSERT_EQ(8, connect_mock_xfer);
    ASSERT_EQ(0x82, connect_mock_sent[0]);
    ASSERT_EQ(WOLFMQTT_MAX_QOS, connect_mock_sent[7]);
}

/* An inbound PUBLISH above the build's cap cannot be handled with the
 * guarantees its QoS asks for, so it is a protocol error: not delivered and
 * not acknowledged. v3.1.1 PUBLISH QoS 2 topic "a" id 7 payload "x". */
TEST(wait_message_publish_above_build_max_qos_rejected)
{
    int rc;
    int i;
    static const byte publish[] = {
        0x34, 0x06, 0x00, 0x01, 'a', 0x00, 0x07, 'x'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish, sizeof(publish));
    g_canned_len = (int)sizeof(publish);
    g_canned_pos = 0;
    g_frames_written = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, g_msg_cb_calls);
    ASSERT_EQ(0, g_frames_written);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}
#endif

#if defined(WOLFMQTT_V5) && \
    ((WOLFMQTT_MAX_QOS >= 2) || !defined(WOLFMQTT_NO_SESSION_REPLAY))
/* [MQTT-3.2.2-4] (MQTT 5.0 section 3.2.2.1.1): a Client without Session State
 * that receives Session Present = 1 MUST close the Network Connection. Opt-in
 * with MQTT_CLIENT_FLAG_STRICT_SESSION, since the library keeps Session State
 * only in memory: a restarted process has none. Returns the Connect result. */
static int connect_v5_fresh_session_present(int strict)
{
    MqttConnect connect;
    int rc;
    int i;
    /* v5 CONNACK, Session Present 1, Reason Code Success, no properties */
    static const byte connack[] = { 0x20, 0x03, 0x01, 0x00, 0x00 };

    rc = test_init_client();
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    if (strict) {
        (void)MqttClient_Flags(&test_client, 0,
            MQTT_CLIENT_FLAG_STRICT_SESSION);
    }
    test_net.connect = mock_net_connect_ok;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "fresh_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    return rc;
}

TEST(connect_v5_strict_session_present_without_state_refused)
{
    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP,
        connect_v5_fresh_session_present(1));
}

/* Default (flag clear): accepted as before. */
TEST(connect_v5_default_session_present_without_state_accepted)
{
    ASSERT_EQ(MQTT_CODE_SUCCESS, connect_v5_fresh_session_present(0));
}
#endif

/* Positive control: the same bytes are a valid v5 server DISCONNECT (Reason
 * Code Success implied by a zero Remaining Length) and must still be accepted
 * at protocol level 5. */
TEST(wait_message_v5_accepts_disconnect_packet_type)
{
    int rc;
    int i;
    static const byte disconnect[] = { 0xE0, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, disconnect, sizeof(disconnect));
    g_canned_len = (int)sizeof(disconnect);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

/* Send side of the same rule: a protocol level 4 session must never put a
 * type-15 packet on the wire, even when an Authentication Method was recorded
 * (the application may pass v5 properties that a v3.1.1 CONNECT never encodes). */
TEST(auth_v311_session_rejected_before_write)
{
    int rc;
    MqttAuth auth;
    MqttProp* prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    test_client.auth_method_set = 1;

    XMEMSET(&auth, 0, sizeof(auth));
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    prop = MqttClient_PropsAdd(&auth.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_AUTH_METHOD;
    prop->data_str.str = (char*)"SCRAM-SHA-256";
    prop->data_str.len = (word16)XSTRLEN("SCRAM-SHA-256");

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Auth(&test_client, &auth);

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);

    MqttClient_PropsFree(auth.props);
}

/* [MQTT-4.12.0-1] Re-authentication must reuse the CONNECT Authentication
 * Method. After a CONNECT that negotiated "SCRAM-SHA-256", an AUTH selecting a
 * different method or omitting it must be refused before it reaches the wire. */
TEST(auth_mismatched_method_rejected)
{
    int rc;
    MqttAuth auth;
    MqttProp* prop;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    rc = run_connect_v5_with_auth_method(1);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, (int)test_client.auth_method_set);

    XMEMSET(&auth, 0, sizeof(auth));
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    prop = MqttClient_PropsAdd(&auth.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_AUTH_METHOD;
    prop->data_str.str = (char*)"PLAIN";
    prop->data_str.len = (word16)XSTRLEN("PLAIN");

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Auth(&test_client, &auth);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);
    MqttClient_PropsFree(auth.props);

    XMEMSET(&auth, 0, sizeof(auth));
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    g_frames_written = 0;

    rc = MqttClient_Auth(&test_client, &auth);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* MQTT v5: a refused CONNACK (non-zero return code) must NOT mutate long-lived
 * client state even when it carries server properties, otherwise a rejected or
 * malicious broker could shrink the client's packet-size cap or lower its QoS
 * ceiling and have those corrupted limits persist onto a later reconnect on the
 * same client struct. Feeds the same properties as the acceptance test but with
 * a not-authorized return code and asserts every field keeps its pre-CONNACK
 * default. Deleting the accept-only gate, or flipping its equality test, would
 * latch these values and fail this test. */
TEST(connect_refused_connack_preserves_v5_defaults)
{
    int rc;
    int i;
    MqttConnect connect;
    /* Same properties as the acceptance test, but reason code 0x87 (Not
     * authorized, MQTT 5.0 section 3.2.2.2). */
    static const byte connack[] = {
        0x20, 0x0C, 0x00, 0x87, 0x09,
        0x24, 0x01,
        0x25, 0x00,
        0x27, 0x00, 0x00, 0x04, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_CONNECT_REFUSED, rc);
    ASSERT_EQ(MQTT_REASON_NOT_AUTHORIZED, connect.ack.return_code);
    /* Pre-CONNACK defaults established by MqttClient_Connect must be intact. */
    ASSERT_EQ((byte)WOLFMQTT_MAX_QOS, test_client.max_qos);
    ASSERT_EQ(1, test_client.retain_avail);
    ASSERT_EQ(0, test_client.packet_sz_max);
}

/* [MQTT-3.1.2.11.3]: CONNACK Receive Maximum must latch into the client. */
TEST(connect_accepted_connack_latches_receive_max)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 accepted, prop_len=3, [0x21 00 0A] = Receive Maximum 10. */
    static const byte connack[] = {
        0x20, 0x06, 0x00, 0x00, 0x03,
        0x21, 0x00, 0x0A
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(10, test_client.server_recv_max);
}

/* [MQTT-3.1.2.11.3]: Receive Maximum 0 must fail, not silently latch. */
TEST(connect_accepted_connack_rejects_zero_receive_max)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 accepted, prop_len=3, [0x21 00 00] = Receive Maximum 0. */
    static const byte connack[] = {
        0x20, 0x06, 0x00, 0x00, 0x03,
        0x21, 0x00, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    /* Pre-CONNACK default (65535, absent-property default) must be intact;
     * an illegal value must not be latched. */
    ASSERT_EQ(65535, test_client.server_recv_max);
}

/* [MQTT-3.1.2.11.3]: quota exhausted must refuse before the wire. */
TEST(publish_qos1_v5_receive_max_quota_exhausted_rejects_before_send)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 0; /* quota exhausted */

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* errors if ever reached */

    rc = MqttClient_Publish(&test_client, &publish);

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    /* Rejected pre-send: no PUBLISH (or anything else) reached the wire. */
    ASSERT_EQ(0, g_frames_written);
}

#ifdef WOLFMQTT_NONBLOCK
/* Quota decrements once per publish, not per non-blocking re-entry. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_v5_receive_max_quota_decrements_once_and_replenishes)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBACK: type=0x40, remain=3, packet_id=1, reason=0x00 Success. */
    static const byte puback[] = { 0x40, 0x03, 0x00, 0x01, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 5;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_wouldblock;

    /* First entry: PUBLISH is sent (quota 5 -> 4), then the ack wait reports
     * would-block. */
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(4, test_client.server_recv_max);

    /* Re-entry for the same logical publish while still parked at
     * MQTT_MSG_WAIT: must NOT decrement again. */
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(4, test_client.server_recv_max);

    /* The broker's PUBACK now arrives: replenish exactly once. */
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;

    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(5, test_client.server_recv_max);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */
#endif /* WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
/* Cancelling a wait that is part-way through receiving a packet must scrub
 * rx_buf, as cancelling an active write already scrubs tx_buf: the partial
 * packet can carry application data or v5 AUTH authentication data. */
TEST(cancel_message_active_read_scrubs_rx_buf)
{
    int rc;
    int i;
    /* v3.1.1 QoS 0 PUBLISH declaring Remaining Length 20 (topic "t" and 17
     * payload bytes); only the first 10 bytes arrive before the read would
     * block. */
    static const byte partial[] = {
        0x30, 0x14, 0x00, 0x01, 't', 'S', 'E', 'C', 'R', 'E'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, partial, sizeof(partial));
    g_canned_len = (int)sizeof(partial);
    g_canned_pos = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_TRUE(test_client.msg.stat.isReadActive);

    rc = MqttClient_CancelMessage(&test_client, &test_client.msg);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, test_client.read.isActive);
    for (i = 0; i < TEST_RX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_rx_buf[i]);
    }
}
#endif /* WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
/* Accepts the first few bytes of a packet, then reports would-block. */
static int g_write_partial_calls;
static int mock_net_write_partial_then_block(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    if (g_write_partial_calls++ == 0) {
        return (buf_len < 5) ? buf_len : 5;
    }
    return MQTT_CODE_CONTINUE;
}

/* Abandoning a connection with MqttClient_NetDisconnect while a nonblocking
 * CONNECT is only partly written must not leave the serialized credentials
 * in tx_buf, nor received peer data in rx_buf, once the transport is gone.
 * With multiple threads this holds when the disconnecting thread owns the
 * paused write; without thread identities the active write's owner keeps
 * tx_buf and releasing it with MqttClient_CancelMessage scrubs it. */
TEST(net_disconnect_scrubs_partial_connect_credentials)
{
    int rc;
    int i;
    int tx_clear;
    MqttConnect connect;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_partial_then_block;
    test_net.read = mock_net_read_wouldblock;
    test_net.disconnect = mock_net_disconnect;
    g_write_partial_calls = 0;
    XMEMSET(test_rx_buf, 0xAB, sizeof(test_rx_buf));

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "c";
    connect.username = "user";
    connect.password = "hunter2";
    connect.password_len = 7;

    rc = MqttClient_Connect(&test_client, &connect);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    rc = MqttClient_NetDisconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    for (i = 0; i < TEST_RX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_rx_buf[i]);
    }
    tx_clear = 1;
    for (i = 0; i < TEST_TX_BUF_SIZE; i++) {
        if (test_tx_buf[i] != 0) {
            tx_clear = 0;
        }
    }
#if defined(WOLFMQTT_MULTITHREAD) && !defined(WOLFMQTT_THREAD_ID_T)
    /* The owner of the active write cannot be identified; it keeps tx_buf. */
    ASSERT_FALSE(tx_clear);
#else
    ASSERT_TRUE(tx_clear);
#endif

    /* Release the abandoned write as an application would. */
    rc = MqttClient_CancelMessage(&test_client, (MqttObject*)&connect);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    for (i = 0; i < TEST_TX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_tx_buf[i]);
    }
}
#endif /* WOLFMQTT_NONBLOCK */

/* These two exercise MqttClient_CancelMessage, which is only a public API when
 * WOLFMQTT_MULTITHREAD or WOLFMQTT_NONBLOCK is defined (otherwise it is a
 * file-local static in mqtt_client.c). */
#if defined(WOLFMQTT_MULTITHREAD) || defined(WOLFMQTT_NONBLOCK)
/* [MQTT-4.9] MqttClient_CancelMessage must NOT credit the reserved Receive
 * Maximum unit. An abandoned QoS>0 v5 publish may already be on the wire, where
 * the server still counts it against Receive Maximum, so cancelling retains the
 * unit while the connection stays open rather than risking an over-credit that
 * lets the client exceed the negotiated quota. */
TEST(cancel_message_retains_recv_quota_on_wire)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max_negotiated = 5;
    test_client.server_recv_max = 4; /* one unit reserved and on the wire */

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;
    publish.stat.recvQuotaHeld = 1;

    rc = MqttClient_CancelMessage(&test_client, (MqttObject*)&publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* Retained: the unit is not credited back and stays charged against the
     * connection. */
    ASSERT_EQ(4, test_client.server_recv_max);
    /* But ownership leaves the message object, which cancel has just reset for
     * reuse. Keeping the flag would make the next publish through this object
     * skip its own reservation. */
    ASSERT_EQ(0, (int)publish.stat.recvQuotaHeld);
}

/* [MQTT-4.9] Cancel resets the message object for reuse, so the next publish
 * through it must reserve its own Receive Maximum unit. With a quota of 1 and
 * one unit already charged to the canceled publish, reusing the object with a
 * fresh packet id must be refused rather than put a second PUBLISH on the wire
 * while the server still counts the first. */
TEST(cancel_message_reuse_does_not_bypass_recv_quota)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max_negotiated = 1;
    test_client.server_recv_max = 0; /* the one unit is on the wire */

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;
    publish.stat.recvQuotaHeld = 1;

    rc = MqttClient_CancelMessage(&test_client, (MqttObject*)&publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Reuse the canceled object for a different message. */
    publish.packet_id = 2;
    publish.buffer_pos = 0;

    g_frames_written = 0;
    rc = MqttClient_Publish(&test_client, &publish);

    /* Quota exhausted, so nothing may reach the wire. */
    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* Cancelling the same abandoned publish twice is stable: the retained unit is
 * never credited, so repeated cancels leave the quota unchanged. */
TEST(cancel_message_retain_is_idempotent)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max_negotiated = 5;
    test_client.server_recv_max = 4;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;
    publish.stat.recvQuotaHeld = 1;

    rc = MqttClient_CancelMessage(&test_client, (MqttObject*)&publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(4, test_client.server_recv_max);

    rc = MqttClient_CancelMessage(&test_client, (MqttObject*)&publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(4, test_client.server_recv_max);
}
#endif /* WOLFMQTT_MULTITHREAD || WOLFMQTT_NONBLOCK */

/* A QoS>0 v5 publish that fails on the wire (unsent) must give its reserved
 * Receive Maximum unit back via RestoreRecvQuota on the write-failure path.
 * The recvQuotaHeld flag keeps the credit to exactly one. */
TEST(publish_qos1_v5_write_failure_restores_recv_quota)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max_negotiated = 5;
    test_client.server_recv_max = 5;

    /* mock_net_write returns MQTT_CODE_ERROR_NETWORK, so the PUBLISH write
     * fails after the quota unit has been reserved. */
    test_net.write = mock_net_write;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_TRUE(rc < 0);
    /* Reserved then restored: back at the ceiling, credited exactly once. */
    ASSERT_EQ(5, test_client.server_recv_max);
    ASSERT_EQ(0, (int)publish.stat.recvQuotaHeld);
}

#endif /* WOLFMQTT_V5 */

/* [MQTT-2.2.2-2/4.13.1]: invalid fixed-header flags must disconnect. */
TEST(wait_message_malformed_fixed_header_disconnects)
{
    int rc;
    int i;
    /* Malformed PUBACK: type nibble 4 (PUBACK), reserved flags nibble 1
     * (illegal; PUBACK requires 0). remain=2, packet_id=4. */
    static const byte malformed_puback[] = { 0x41, 0x02, 0x00, 0x04 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Simulate an already-connected client, as MqttClient_NetConnect would
     * leave it, so the fix's IS_CONNECTED guard is actually exercised. */
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_disconnect_calls = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect_counting;
    XMEMCPY(g_canned_buf, malformed_puback, sizeof(malformed_puback));
    g_canned_len = (int)sizeof(malformed_puback);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    /* IS_CONNECTED is cleared so the caller sees a dead connection; the
     * transport teardown is deferred to MqttClient_NetDisconnect (avoids a
     * double disconnect and a race with a concurrent writer). */
    ASSERT_EQ(0, g_disconnect_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* Feed a canned frame that decodes to a fatal protocol error, drive the
 * receive/wait path to completion, and assert both the expected error and that
 * IS_CONNECTED is cleared so the caller sees a dead connection. The teardown is
 * gated on recvFatal, so this covers the MULTITHREAD build (active here) where a
 * fatal received-data error must not leave the connected flag set. */
static void drive_fatal_proto_teardown(const byte* frame, int frame_len,
    int expected_rc)
{
    int rc;
    int i;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_disconnect_calls = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect_counting;
    XMEMCPY(g_canned_buf, frame, (size_t)frame_len);
    g_canned_len = frame_len;
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(expected_rc, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    /* A terminal receive error releases lockRecv and must also reset the wait
     * object so its next use starts by reacquiring that lock. */
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.read);
    ASSERT_EQ(0, test_client.msg.stat.isReadActive);
}

/* An unexpected client-only packet type (CONNECT) arriving from the peer is a
 * fatal PACKET_TYPE error and must clear IS_CONNECTED. */
TEST(wait_message_fatal_packet_type_clears_is_connected)
{
    static const byte frame[] = { 0x10, 0x02, 0x00, 0x00 };
    drive_fatal_proto_teardown(frame, (int)sizeof(frame),
        MQTT_CODE_ERROR_PACKET_TYPE);
}

/* A non-fatal decode error also releases lockRecv, so the wait object must be
 * rewound; otherwise the next WaitMessage resumes mid-packet without
 * MqttReadStart and reads without holding lockRecv. */
TEST(wait_message_nonfatal_decode_error_resets_read_state)
{
    int rc;
    int i;
    /* PUBLISH QoS 0, Remaining Length 4: Topic Name length 16 (MQTT 3.1.1
     * section 3.3.2.1) but only 2 bytes ('a','b') remain in the packet. */
    static const byte frame[] = { 0x30, 0x04, 0x00, 0x10, 'a', 'b' };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frame, sizeof(frame));
    g_canned_len = (int)sizeof(frame);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0, test_client.msg.stat.isReadActive);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.read);
}

/* A wait object left in a read-phase state without holding lockRecv must
 * restart at MQTT_MSG_BEGIN, reacquiring the lock and reading a new packet,
 * instead of decoding whatever is in rx_buf as a PUBLISH payload. */
TEST(wait_message_stale_payload_state_restarts_read)
{
    int rc;
    int i;
    MqttPing ping;
    /* PINGRESP, Remaining Length 0 (MQTT 3.1.1 section 3.13). */
    static const byte frame[] = { 0xD0, 0x00 };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frame, sizeof(frame));
    g_canned_len = (int)sizeof(frame);
    g_canned_pos = 0;

    test_client_connect_sent();

    /* MqttClient_Ping_ex resets only the write state, so a read state left
     * behind on this object reaches the wait as is. */
    XMEMSET(&ping, 0, sizeof(ping));
    ping.stat.read = MQTT_MSG_PAYLOAD;
    ping.stat.isReadActive = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Ping_ex(&test_client, &ping);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(g_canned_len, g_canned_pos);
    ASSERT_EQ(0, ping.stat.isReadActive);
    ASSERT_EQ(MQTT_MSG_BEGIN, ping.stat.read);
}

#ifdef WOLFMQTT_V5
/* A received v5 AUTH carrying Authentication Data without an Authentication
 * Method is a fatal PROPERTY error and must clear IS_CONNECTED. */
TEST(wait_message_fatal_property_clears_is_connected)
{
    int i;
    /* AUTH, remain=6, reason=0x18 (Continue Auth), prop_len=4,
     * AUTH_DATA(0x16)="x" with no Auth Method. */
    static const byte frame[] = {
        0xF0, 0x06, 0x18, 0x04, 0x16, 0x00, 0x01, 'x'
    };
    drive_fatal_proto_teardown(frame, (int)sizeof(frame),
        MQTT_CODE_ERROR_PROPERTY);
    for (i = 0; i < TEST_RX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_rx_buf[i]);
    }
}

/* A received v5 PUBLISH whose property Identifier (44) is past the property
 * table is a fatal PROPERTY error and must clear IS_CONNECTED. Wire: PUBLISH
 * QoS 0, Remaining Length 6, Topic "t", Property Length 2, Identifier 0x2C,
 * one value byte. */
TEST(wait_message_fatal_property_out_of_table_clears_is_connected)
{
    static const byte frame[] = {
        0x30, 0x06, 0x00, 0x01, 't', 0x02, 0x2C, 0x00
    };
    drive_fatal_proto_teardown(frame, (int)sizeof(frame),
        MQTT_CODE_ERROR_PROPERTY);
}

#ifdef WOLFMQTT_NONBLOCK
TEST(wait_message_fatal_property_pending_ack_scrubs_rx_buf)
{
    MqttMsgStat next_stat;
    int rc;
    int i;
    static const byte frame[] = {
        0xF0, 0x06, 0x18, 0x04, 0x16, 0x00, 0x01, 'x'
    };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.write = mock_net_write_wouldblock;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frame, sizeof(frame));
    g_canned_len = (int)sizeof(frame);
    g_canned_pos = 0;

    test_client.packetAck.packet_type = MQTT_PACKET_TYPE_PUBLISH_ACK;
    test_client.packetAck.packet_id = 1;
    test_client.packetAck.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    ASSERT_EQ(MQTT_CODE_SUCCESS,
        MqttWriteStart(&test_client, &test_client.msg.stat));
    rc = MqttEncode_PublishResp(test_client.tx_buf, test_client.tx_buf_len,
        test_client.packetAck.packet_type, &test_client.packetAck);
    ASSERT_TRUE(rc > 0);
    test_client.write.len = rc;
    test_client.msg.stat.ack = MQTT_MSG_HEADER;
    ASSERT_EQ(MQTT_CODE_CONTINUE,
        MqttPacket_Write(&test_client, test_client.tx_buf,
            test_client.write.len));

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_EQ(0, test_client.msg.stat.isWriteActive);
    ASSERT_EQ(0, test_client.write.isActive);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.ack);
    for (i = 0; i < TEST_RX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_rx_buf[i]);
    }
    for (i = 0; i < TEST_TX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_tx_buf[i]);
    }

    XMEMSET(&next_stat, 0, sizeof(next_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttWriteStart(&test_client, &next_stat));
    MqttWriteStop(&test_client, &next_stat);
}
#endif
#endif /* WOLFMQTT_V5 */

#ifdef WOLFMQTT_V5
/* [MQTT-3.1.2.11.8]: CONNACK Topic Alias Maximum must latch into client. */
TEST(connect_accepted_connack_latches_topic_alias_max)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 accepted, prop_len=3, [0x22 00 05] = Topic Alias Maximum 5. */
    static const byte connack[] = {
        0x20, 0x06, 0x00, 0x00, 0x03,
        0x22, 0x00, 0x05
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(5, test_client.topic_alias_max);
}

/* [MQTT-3.3.2.3.4]: Topic Alias over the max must be rejected pre-send. */
TEST(publish_v5_topic_alias_exceeds_max_rejected)
{
    int rc;
    MqttPublish publish;
    MqttProp* prop;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.topic_alias_max = 5; /* server accepts alias values 1..5 */

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    prop = MqttClient_PropsAdd(&publish.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_TOPIC_ALIAS;
    prop->data_short = 6; /* exceeds topic_alias_max of 5 */

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* errors if ever reached */

    rc = MqttClient_Publish(&test_client, &publish);

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    ASSERT_EQ(0, g_frames_written);

    MqttClient_PropsFree(publish.props);
}

/* a Topic Alias of 0 is always illegal, even when
 * the server did advertise a positive maximum. */
TEST(publish_v5_topic_alias_zero_rejected)
{
    int rc;
    MqttPublish publish;
    MqttProp* prop;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.topic_alias_max = 5;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    prop = MqttClient_PropsAdd(&publish.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_TOPIC_ALIAS;
    prop->data_short = 0;

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Publish(&test_client, &publish);

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    ASSERT_EQ(0, g_frames_written);

    MqttClient_PropsFree(publish.props);
}

/* [MQTT-3.3.4-6] A PUBLISH sent from a Client to a Server MUST NOT contain a
 * Subscription Identifier; that property is only valid on a Server-to-Client
 * PUBLISH the broker generates. The client publish path must reject it before
 * anything reaches the wire rather than transmitting an illegal packet. */
TEST(publish_v5_subscription_id_rejected)
{
    int rc;
    MqttPublish publish;
    MqttProp* prop;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    prop = MqttClient_PropsAdd(&publish.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_SUBSCRIPTION_ID;
    prop->data_int = 1;

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* errors if ever reached */

    rc = MqttClient_Publish(&test_client, &publish);

    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);

    MqttClient_PropsFree(publish.props);
}

/* [MQTT-3.1.2-24] The whole PUBLISH Control Packet must fit the Server's
 * Maximum Packet Size. A payload larger than tx_buf is streamed in tx_buf-sized
 * fragments, each within the negotiated limit, so the per-write check cannot see
 * that the cumulative packet exceeds it. The publish path must reject the whole
 * oversized packet before any byte is written. */
TEST(publish_v5_oversized_packet_rejected_before_write)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[400];

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    /* Larger than any single tx_buf-sized fragment (<=256), smaller than the
     * whole PUBLISH (~417 bytes). */
    test_client.packet_sz_max = 300;

    XMEMSET(payload, 'x', sizeof(payload));
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)sizeof(payload);
    publish.buffer_len = publish.total_len;

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* Positive control: a PUBLISH whose whole size is within the Server's Maximum
 * Packet Size must still be sent, so the new whole-packet check does not
 * over-reject a legitimate large-but-permitted publish. */
TEST(publish_v5_within_max_packet_size_allowed)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[400];

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.packet_sz_max = 1000; /* comfortably above the ~417-byte packet */

    XMEMSET(payload, 'x', sizeof(payload));
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)sizeof(payload);
    publish.buffer_len = publish.total_len;

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }

    ASSERT_NE(MQTT_CODE_ERROR_SERVER_PROP, rc);
    ASSERT_TRUE(g_frames_written > 0);
}

/* MQTT 5.0 section 3.2.2.3.4: Maximum QoS can only be 0 or 1. Feed an
 * independently constructed CONNACK containing 2 and require the client to
 * reject the connection instead of normalizing the invalid wire value. The
 * out-of-range Byte value is now caught in MqttDecode_Props at the wire
 * boundary (MQTT_CODE_ERROR_PROPERTY). */
TEST(connect_accepted_connack_rejects_illegal_max_qos)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 with an out-of-spec Max QoS of 2: type=0x20, remain=0x05,
     * flags=0x00, return_code=0x00, prop_len=0x02, [0x24 0x02]=Max QoS 2. */
    static const byte connack[] = {
        0x20, 0x05, 0x00, 0x00, 0x02,
        0x24, 0x02
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_EQ(WOLFMQTT_MAX_QOS, test_client.max_qos);
}

/* MQTT 5.0 section 3.2.2.3.5: Retain Available can only be 0 or 1. Feed an
 * independently constructed CONNACK containing 2 and require a protocol
 * failure rather than accepting it as Retain Available=1. The out-of-range
 * Byte value is now caught in MqttDecode_Props (MQTT_CODE_ERROR_PROPERTY). */
TEST(connect_accepted_connack_rejects_illegal_retain_available)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 with an out-of-spec Retain Available of 2: type=0x20,
     * remain=0x05, flags=0x00, return_code=0x00, prop_len=0x02,
     * [0x25 0x02]=Retain Available 2. */
    static const byte connack[] = {
        0x20, 0x05, 0x00, 0x00, 0x02,
        0x25, 0x02
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_EQ(1, test_client.retain_avail);
}
#endif /* WOLFMQTT_V5 */

/* MQTT 3.1.1 section 3.9.3 [MQTT-3.9.3-1]: SUBACK carries one return code per
 * Topic Filter, but only MAX_MQTT_TOPICS of them are kept and checked. A
 * SUBSCRIBE with more filters must be refused up front instead of reporting
 * success while a rejection past that index goes unseen. SUBACK fixture:
 * 0x90, Remaining Length 2 + MAX_MQTT_TOPICS + 1, packet id 0x002F,
 * MAX_MQTT_TOPICS codes of 0x00, then 0x80 (failure) for the last filter. */
TEST(subscribe_topic_count_above_max_rejected)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topics[MAX_MQTT_TOPICS + 1];
    int pos = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    g_canned_buf[pos++] = 0x90;
    g_canned_buf[pos++] = (byte)(2 + MAX_MQTT_TOPICS + 1);
    g_canned_buf[pos++] = 0x00;
    g_canned_buf[pos++] = 0x2F;
    for (i = 0; i < MAX_MQTT_TOPICS; i++) {
        g_canned_buf[pos++] = 0x00;
    }
    g_canned_buf[pos++] = 0x80;
    g_canned_len = pos;
    g_canned_pos = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(topics, 0, sizeof(topics));
    for (i = 0; i < MAX_MQTT_TOPICS + 1; i++) {
        topics[i].topic_filter = "t";
        topics[i].qos = MQTT_QOS_0;
    }
    subscribe.packet_id = 0x2F;
    subscribe.topic_count = MAX_MQTT_TOPICS + 1;
    subscribe.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }

    ASSERT_NE(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* A broker that rejects a subscription returns a SUBACK whose
 * per-topic return code has the high bit set (0x80 in v3.1.1, any reason
 * code >= 0x80 in v5). MqttClient_Subscribe must surface this as
 * MQTT_CODE_ERROR_SUBSCRIBE_REJECTED rather than MQTT_CODE_SUCCESS, else the
 * application waits forever for messages on a filter the broker never
 * installed. This pins the detection that previously had no test. */
TEST(subscribe_broker_rejection_returns_subscribe_rejected)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topics[1];
    /* SUBACK v3.1.1: type=0x90, remain=3, packet_id=42, return_code=0x80. */
    static const byte suback[] = { 0x90, 0x03, 0x00, 0x2A, 0x80 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, suback, sizeof(suback));
    g_canned_len = (int)sizeof(suback);
    g_canned_pos = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/topic";
    topics[0].qos = MQTT_QOS_0;
    subscribe.packet_id = 42;
    subscribe.topic_count = 1;
    subscribe.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_SUBSCRIBE_REJECTED, rc);
    ASSERT_EQ(MQTT_SUBSCRIBE_ACK_CODE_FAILURE,
        subscribe.topics[0].return_code);
}

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK)
/* MqttClient_Ping links its request into the pending response list while it
 * waits for PINGRESP. Reading another packet, such as a SUBACK, resets the
 * shared client->msg scratch object; that must not clobber the linked ping
 * entry, or a PINGRESP read by another thread is no longer routed to it. */
TEST(ping_pending_response_survives_suback_read)
{
    int rc;
    int i;
    int found;
    MqttSubscribe subscribe;
    MqttTopic topics[1];
    MqttPendResp* resp;
    /* SUBACK v3.1.1: type=0x90, remain=3, packet_id=42, return_code=0x00. */
    static const byte suback[] = { 0x90, 0x03, 0x00, 0x2A, 0x00 };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    g_canned_len = 0;
    g_canned_pos = 0;

    /* PINGREQ goes out; no PINGRESP yet, so the ping stays pending. */
    rc = MqttClient_Ping(&test_client);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    XMEMCPY(g_canned_buf, suback, sizeof(suback));
    g_canned_len = (int)sizeof(suback);
    g_canned_pos = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/topic";
    topics[0].qos = MQTT_QOS_0;
    subscribe.packet_id = 42;
    subscribe.topic_count = 1;
    subscribe.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    found = 0;
    for (resp = test_client.firstPendResp; resp != NULL; resp = resp->next) {
        if (resp->packet_type == MQTT_PACKET_TYPE_PING_RESP) {
            found = 1;
        }
    }
    ASSERT_TRUE(found);
}
#endif /* WOLFMQTT_MULTITHREAD && WOLFMQTT_NONBLOCK */

/* MqttClient_Connect resets its ack wait state so one object can be reused
 * across exchanges; Subscribe, Unsubscribe and Publish leave their ack wait
 * state at PAYLOAD after a completed exchange. A second request on the same
 * completed object must read its own ack from the network instead of
 * re-dispatching what the first exchange left in rx_buf. Both acks are queued
 * up front (v3.1.1 wire forms, MQTT 3.1.1 sections 3.4, 3.9 and 3.11); the
 * second must be consumed and must be the one reported. */
static void reuse_setup(const byte* acks, int acks_len)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, acks, (size_t)acks_len);
    g_canned_len = acks_len;
    g_canned_pos = 0;
}

TEST(subscribe_reused_object_reads_new_suback)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topics[1];
    /* SUBACK id 1 granting QoS 0, then SUBACK id 2 granting QoS 1. */
    static const byte acks[] = {
        0x90, 0x03, 0x00, 0x01, 0x00,
        0x90, 0x03, 0x00, 0x02, 0x01
    };

    reuse_setup(acks, (int)sizeof(acks));
    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/topic";
    topics[0].qos = MQTT_QOS_1;
    subscribe.topic_count = 1;
    subscribe.topics = topics;

    subscribe.packet_id = 1;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0x00, topics[0].return_code);

    subscribe.packet_id = 2;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, subscribe.ack.packet_id);
    ASSERT_EQ(0x01, topics[0].return_code);
    ASSERT_EQ(g_canned_len, g_canned_pos);
}

TEST(unsubscribe_reused_object_reads_new_unsuback)
{
    int rc;
    int i;
    MqttUnsubscribe unsub;
    MqttTopic topics[1];
    /* UNSUBACK id 3, then UNSUBACK id 4. */
    static const byte acks[] = {
        0xB0, 0x02, 0x00, 0x03,
        0xB0, 0x02, 0x00, 0x04
    };

    reuse_setup(acks, (int)sizeof(acks));
    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/topic";
    unsub.topic_count = 1;
    unsub.topics = topics;

    unsub.packet_id = 3;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Unsubscribe(&test_client, &unsub);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    unsub.packet_id = 4;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Unsubscribe(&test_client, &unsub);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(4, unsub.ack.packet_id);
    ASSERT_EQ(g_canned_len, g_canned_pos);
}

TEST(publish_qos1_reused_object_reads_new_puback)
{
    int rc;
    int i;
    MqttPublish publish;
    byte payload[1] = { 'x' };
    /* PUBACK id 5, then PUBACK id 6. */
    static const byte acks[] = {
        0x40, 0x02, 0x00, 0x05,
        0x40, 0x02, 0x00, 0x06
    };

    reuse_setup(acks, (int)sizeof(acks));
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)sizeof(payload);

    publish.packet_id = 5;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    publish.packet_id = 6;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(6, publish.resp.packet_id);
    ASSERT_EQ(g_canned_len, g_canned_pos);
}

/* [MQTT-3.9.3-1] A SUBACK carries one return code per Topic Filter in the
 * SUBSCRIBE. A count mismatch is a protocol violation, so the client must
 * stop treating the connection as usable (MQTT 5.0 section 4.13.1), as
 * MqttClient_Unsubscribe does for the matching UNSUBACK case. */
TEST(subscribe_too_few_return_codes_clears_connected)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topics[2];
    /* SUBACK v3.1.1: type=0x90, remain=3, packet_id=46, one return code
     * (granted QoS 0) for two requested filters. */
    static const byte suback[] = { 0x90, 0x03, 0x00, 0x2E, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, suback, sizeof(suback));
    g_canned_len = (int)sizeof(suback);
    g_canned_pos = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/one";
    topics[0].qos = MQTT_QOS_0;
    topics[1].topic_filter = "test/two";
    topics[1].qos = MQTT_QOS_0;
    subscribe.packet_id = 46;
    subscribe.topic_count = 2;
    subscribe.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}

#ifdef WOLFMQTT_V5
/* A v5 UNSUBACK whose per-topic reason code has the high bit set means the
 * broker refused the unsubscribe; MqttClient_Unsubscribe must surface that as
 * MQTT_CODE_ERROR_UNSUBSCRIBE_REJECTED rather than success. */
TEST(unsubscribe_broker_rejection_returns_unsubscribe_rejected)
{
    int rc;
    int i;
    MqttUnsubscribe unsub;
    MqttTopic topics[1];
    /* v5 UNSUBACK: type=0xB0, remain=4, packet_id=43, props_len=0,
     * reason=0x87 (NOT_AUTHORIZED). */
    static const byte unsuback[] = { 0xB0, 0x04, 0x00, 0x2B, 0x00, 0x87 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, unsuback, sizeof(unsuback));
    g_canned_len = (int)sizeof(unsuback);
    g_canned_pos = 0;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/topic";
    unsub.packet_id = 43;
    unsub.topic_count = 1;
    unsub.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Unsubscribe(&test_client, &unsub);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_UNSUBSCRIBE_REJECTED, rc);
}

/* [MQTT-3.11.3-1] A v5 UNSUBACK must contain exactly one Reason Code for
 * each Topic Filter in the matching UNSUBSCRIBE. Missing codes must not be
 * interpreted as successful removals. */
TEST(unsubscribe_too_few_reason_codes_is_malformed)
{
    int rc;
    int i;
    MqttUnsubscribe unsub;
    MqttTopic topics[2];
    /* Hand-built v5 UNSUBACK: one reason code for two requested filters. */
    static const byte unsuback[] = {
        0xB0, 0x04, 0x00, 0x2C, 0x00, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, unsuback, sizeof(unsuback));
    g_canned_len = (int)sizeof(unsuback);
    g_canned_pos = 0;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/one";
    topics[1].topic_filter = "test/two";
    unsub.packet_id = 44;
    unsub.topic_count = 2;
    unsub.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Unsubscribe(&test_client, &unsub);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* [MQTT-3.11.3-1] Extra Reason Codes are also malformed because they cannot
 * correspond one-for-one with the Topic Filters in the request. */
TEST(unsubscribe_too_many_reason_codes_is_malformed)
{
    int rc;
    int i;
    MqttUnsubscribe unsub;
    MqttTopic topics[2];
    /* Hand-built v5 UNSUBACK: three reason codes for two requested filters. */
    static const byte unsuback[] = {
        0xB0, 0x06, 0x00, 0x2D, 0x00, 0x00, 0x00, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, unsuback, sizeof(unsuback));
    g_canned_len = (int)sizeof(unsuback);
    g_canned_pos = 0;

    XMEMSET(&unsub, 0, sizeof(unsub));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/one";
    topics[1].topic_filter = "test/two";
    unsub.packet_id = 45;
    unsub.topic_count = 2;
    unsub.topics = topics;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Unsubscribe(&test_client, &unsub);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}
#endif /* WOLFMQTT_V5 */

/* ============================================================================
 * Outbound Packet Identifier occupancy
 *
 * [MQTT-2.3.1-2] "Each time a Client sends a new packet of one of these types
 * it MUST assign it a currently unused Packet Identifier", and [MQTT-2.3.1-3]
 * makes it reusable only "after the Client has processed the corresponding
 * acknowledgement packet". These run in every build: the pending-response list
 * that used to be the only guard is WOLFMQTT_MULTITHREAD-only, and it drops
 * its entry as soon as the call returns even when no acknowledgement arrived.
 * ============================================================================ */

/* Drive one QoS>0 publish whose acknowledgement never arrives: the mock read
 * fails, so the PUBLISH is on the wire and unacknowledged when the call
 * returns. Works in both blocking and nonblocking builds because the read
 * error is reported immediately either way. */
#if WOLFMQTT_MAX_QOS >= 1
static int run_publish_unacked(MqttPublish* publish)
{
    int rc;
    int i;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* network error */

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, publish);
    }
    return rc;
}

#endif /* WOLFMQTT_MAX_QOS >= 1 */

static void init_qos_publish(MqttPublish* publish, MqttQoS qos,
    word16 packet_id, const char* topic, byte* payload, word32 len)
{
    XMEMSET(publish, 0, sizeof(*publish));
    publish->qos = qos;
    publish->packet_id = packet_id;
    publish->topic_name = topic;
    publish->buffer = payload;
    publish->total_len = len;
    publish->buffer_len = len;
}

#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_reuse_packet_id_before_puback_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);

    /* A second, different message reusing the still-unacknowledged Packet
     * Identifier must be refused before anything reaches the wire. */
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/humidity",
        payload, (word32)(sizeof(payload) - 1));
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(1, g_frames_written);

    /* Positive control: a currently unused identifier is still accepted while
     * 0x1234 is in flight, so the guard is not refusing every publish. */
    init_qos_publish(&publish, MQTT_QOS_1, 0x1235, "sensor/humidity",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(2, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* [MQTT-3.3.1-1] A re-delivery attempt of the same PUBLISH carries DUP=1 and
 * [MQTT-2.3.1-3] requires it to keep its original Packet Identifier, so the
 * guard must let a retransmission through. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_retransmit_reuses_packet_id)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    publish.duplicate = 1;
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(2, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

#if WOLFMQTT_MAX_QOS >= 2
/* [MQTT-2.3.1-3] For QoS 2 the identifier is released by PUBCOMP, so it is
 * still in use after the PUBLISH has gone out unacknowledged. */
TEST(publish_qos2_reuse_packet_id_before_pubcomp_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_2, 0x2233, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);

    init_qos_publish(&publish, MQTT_QOS_2, 0x2233, "sensor/humidity",
        payload, (word32)(sizeof(payload) - 1));
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(1, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* Processing the PUBACK releases the identifier [MQTT-2.3.1-3], so the same
 * value is legal on the next message. Pins the release side of the guard. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_packet_id_reusable_after_puback)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v3.1.1 PUBACK: type 0x40, Remaining Length 2, Packet Identifier 0x1234. */
    static const byte puback[] = { 0x40, 0x02, 0x12, 0x34 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written);

    g_canned_pos = 0; /* replay the same PUBACK for the second publish */
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/humidity",
        payload, (word32)(sizeof(payload) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* [MQTT-2.3.1-2] applies to SUBSCRIBE as well; SUBACK releases the
 * identifier. SUBSCRIBE has no DUP bit, so a repeat cannot be told apart from
 * a new subscription and is refused. */
TEST(subscribe_reuse_packet_id_before_suback_rejected)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topic;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* no SUBACK ever arrives */

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "sensor/temp";
    topic.qos = MQTT_QOS_0;
    subscribe.packet_id = 0x1234;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);

    /* A second, different SUBSCRIBE on the same identifier is refused. */
    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "sensor/humidity";
    topic.qos = MQTT_QOS_0;
    subscribe.packet_id = 0x1234;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    rc = MqttClient_Subscribe(&test_client, &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(1, g_frames_written);

    /* Positive control: another identifier still goes out. */
    subscribe.packet_id = 0x1235;
    subscribe.stat.write = MQTT_MSG_BEGIN;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(2, g_frames_written);
}

/* Same rule for UNSUBSCRIBE, released by UNSUBACK. */
TEST(unsubscribe_reuse_packet_id_before_unsuback_rejected)
{
    int rc;
    int i;
    MqttUnsubscribe unsubscribe;
    MqttTopic topic;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* no UNSUBACK ever arrives */

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "sensor/temp";
    unsubscribe.packet_id = 0x1234;
    unsubscribe.topic_count = 1;
    unsubscribe.topics = &topic;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Unsubscribe(&test_client, &unsubscribe);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "sensor/humidity";
    unsubscribe.packet_id = 0x1234;
    unsubscribe.topic_count = 1;
    unsubscribe.topics = &topic;

    rc = MqttClient_Unsubscribe(&test_client, &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(1, g_frames_written);
}

/* A new handshake starts a fresh identifier space, so reservations left over
 * from a dead connection must not refuse a reuse on the new one. This covers
 * the reconnect path an application takes when the previous connection died
 * without MqttClient_NetDisconnect: MqttClient_WaitType clears
 * MQTT_CLIENT_FLAG_IS_CONNECTED on a fatal error, the application calls
 * MqttClient_NetConnect (which clears MQTT_CLIENT_FLAG_CONNECT_SENT) and then
 * MqttClient_Connect. Guards the reset against being compiled out. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(connect_frees_in_flight_packet_ids)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* CONNACK v3.1.1: type=0x20, remain=2, flags=0x00, return_code=0x00. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);

    /* Stand in for the transport being re-established without a
     * MqttClient_NetDisconnect: only the handshake flag is cleared. */
    (void)MqttClient_Flags(&test_client, MQTT_CLIENT_FLAG_CONNECT_SENT, 0);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* The identifier belonged to the previous connection, so it is free. */
    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* Past MQTT_MAX_SEND_INFLIGHT the table cannot record any more identifiers, so
 * the collision check is best effort by design: the send is allowed rather
 * than refused, since an application may legitimately keep more than that many
 * packets in flight. Pins that contract so a later change to fail closed is a
 * deliberate one. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(send_inflight_table_full_still_allows_new_packet_id)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    /* Receive Maximum would otherwise cap in-flight publishes first. */
    test_client.server_recv_max = 65535;
    test_client.server_recv_max_negotiated = 65535;
#endif

    /* Fill every slot with a distinct unacknowledged identifier. */
    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        init_qos_publish(&publish, MQTT_QOS_1, (word16)(i + 1), "sensor/temp",
            payload, (word32)(sizeof(payload) - 1));
        rc = run_publish_unacked(&publish);
        ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    }

    /* One more distinct identifier goes untracked but is still sent. */
    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_1,
        (word16)(MQTT_MAX_SEND_INFLIGHT + 1), "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* The identifiers were in use on one Network Connection only; closing it
 * clears them, since the client keeps no outbound session state across one. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(net_disconnect_frees_in_flight_packet_ids)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_frames_written = 0;
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    test_net.disconnect = mock_net_disconnect;
    rc = MqttClient_NetDisconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    test_client_connect_sent();
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(2, g_frames_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* [MQTT-4.6.0-2] "It MUST send PUBACK packets in the order in which the
 * corresponding PUBLISH packets were received". The acknowledgement used to be
 * staged in client->packetAck, a field every reader shares. A second thread
 * finishing its own PUBLISH read overwrites it in the window between the first
 * thread dropping the read lock and taking the send lock, so the first ack
 * went out carrying the second id and the first id was never acknowledged.
 *
 * The window is reproduced deterministically rather than raced: the ack write
 * is deferred (as it is when another write holds the send lock), the shared
 * field is then overwritten the way a second reader would, and the deferred
 * ack is flushed. It must still carry the id it was staged with.
 */
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    WOLFMQTT_MAX_QOS >= 1
static int mock_msg_cb_accept(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

TEST(wait_message_puback_survives_shared_ack_overwrite)
{
    int rc;
    int i;
    /* v3.1.1 QoS 1 PUBLISH: topic "a", packet id 1, payload "h". */
    static const byte publish_id1[] = {
        0x32, 0x06, 0x00, 0x01, 'a', 0x00, 0x01, 'h'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = mock_msg_cb_accept;

    g_ack_id_count = 0;
    g_last_ack_id = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_id1, sizeof(publish_id1));
    g_canned_len = (int)sizeof(publish_id1);
    g_canned_pos = 0;

    /* An in-progress write makes MqttWriteStart defer, so the PUBLISH is read
     * and its ack staged but not yet encoded - exactly the window. */
    test_client.write.isActive = 1;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_ACK,
        (int)test_client.msg.stat.ackPacketType);
    ASSERT_EQ(1, (int)test_client.msg.stat.ackPacketId);
    ASSERT_EQ(0, g_ack_id_count); /* nothing on the wire yet */

    /* A second reader completing its own PUBLISH read replaces the shared
     * field. Pre-fix this is the value the encoder would have used. */
    XMEMSET(&test_client.packetAck, 0, sizeof(test_client.packetAck));
    test_client.packetAck.packet_type = MQTT_PACKET_TYPE_PUBLISH_ACK;
    test_client.packetAck.packet_id = 0x2222;

    /* Release the write path and let the deferred ack go out. */
    test_client.write.isActive = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    /* The ack carries the id it was staged with, not the overwritten one. */
    ASSERT_TRUE(g_ack_id_count >= 1);
    ASSERT_EQ(1, g_ack_ids[0]);
}
#endif /* WOLFMQTT_MULTITHREAD && WOLFMQTT_NONBLOCK && WOLFMQTT_MAX_QOS >= 1 */

#if !defined(WOLFMQTT_NONBLOCK) && WOLFMQTT_MAX_QOS >= 1
static int g_zero_write_calls;

/* A blocking transport that accepts nothing, e.g. a send interrupted before
 * any byte left. */
static int mock_net_write_zero(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    g_zero_write_calls++;
    return 0;
}

static int mock_msg_cb_zero_write(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* A blocking PUBACK write that sends zero bytes did not acknowledge the
 * PUBLISH [MQTT-4.3.2-2], so it must be reported as a network error instead
 * of success. */
TEST(wait_message_zero_byte_puback_write_is_error)
{
    int rc;
    /* v3.1.1 QoS 1 PUBLISH: topic "a", packet id 1, payload "h". */
    static const byte publish_id1[] = {
        0x32, 0x06, 0x00, 0x01, 'a', 0x00, 0x01, 'h'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = mock_msg_cb_zero_write;

    g_zero_write_calls = 0;
    test_net.write = mock_net_write_zero;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_id1, sizeof(publish_id1));
    g_canned_len = (int)sizeof(publish_id1);
    g_canned_pos = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);

    ASSERT_EQ(1, g_zero_write_calls);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
}
#endif /* !WOLFMQTT_NONBLOCK && WOLFMQTT_MAX_QOS >= 1 */

/* MqttClient_WaitType dispatches on the stat of the object it is handed, which
 * for the CONNACK wait is mc_connect->ack. Left at MQTT_MSG_PAYLOAD after a
 * completed handshake, a second MqttClient_Connect on the same MqttConnect
 * skips the read entirely and hands whatever is still in rx_buf to the PUBLISH
 * payload handler instead of waiting for the new CONNACK. The bundled examples
 * reuse one MqttConnect across reconnects, so this is the ordinary path. */
TEST(reconnect_on_reused_connect_object_waits_for_connack)
{
    int rc;
    int i;
    MqttConnect connect;
    /* v3.1.1 CONNACK, Session Present = 0, Accepted. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "reuse_client";
    /* Pin v3.1.1 so the canned CONNACK shape is right in every build; a v5
     * CONNACK would need a Property Length byte. The decoder reads the level
     * from the client, which MqttClient_Init sets from the build default and
     * MqttClient_Connect does not sync from mc_connect, so set both. */
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    for (i = 0; i < 2; i++) {
        XMEMCPY(g_canned_buf, connack, sizeof(connack));
        g_canned_len = (int)sizeof(connack);
        g_canned_pos = 0;
        g_frames_written = 0;

        rc = MQTT_CODE_CONTINUE;
        while (rc == MQTT_CODE_CONTINUE) {
            rc = MqttClient_Connect(&test_client, &connect);
        }
        /* Both handshakes must complete, and each must consume its own
         * CONNACK rather than reusing the bytes left in rx_buf. */
        ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
        ASSERT_EQ((int)sizeof(connack), g_canned_pos);
        ASSERT_EQ(1, g_frames_written);

        ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    }
}

/* [MQTT-3.14.4-1] "After sending a DISCONNECT Packet the Client MUST NOT send
 * any more Control Packets on that Network Connection." The send APIs enforce
 * that the same way they refuse packets before CONNECT. */
TEST(publish_after_disconnect_rejected)
{
    int rc;
    MqttDisconnect disconnect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    test_net.write = mock_net_write_accept;
    XMEMSET(&disconnect, 0, sizeof(disconnect));
    rc = MQTT_CODE_CONTINUE;
    while (rc == MQTT_CODE_CONTINUE) {
        rc = MqttClient_Disconnect_ex(&test_client, &disconnect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* The transport is still up, but the MQTT session is over. */
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    g_frames_written = 0;
    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* [MQTT-3.1.0-2] A Client may send only one CONNECT per Network Connection.
 * MqttClient_Disconnect writes the DISCONNECT packet but does not close the
 * transport, so the duplicate-CONNECT guard must stay shut afterwards - the
 * application still has to call MqttClient_NetDisconnect before reconnecting. */
TEST(connect_after_protocol_disconnect_rejected)
{
    int rc;
    int i;
    byte connack[4];
    MqttConnect connect;
    MqttDisconnect disconnect;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;
    connack[0] = 0x20; connack[1] = 0x02; connack[2] = 0x00; connack[3] = 0x00;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "disc_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    XMEMSET(&disconnect, 0, sizeof(disconnect));
    rc = MQTT_CODE_CONTINUE;
    while (rc == MQTT_CODE_CONTINUE) {
        rc = MqttClient_Disconnect_ex(&test_client, &disconnect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* The transport is still open, so a second CONNECT on it is refused. */
    g_frames_written = 0;
    g_canned_pos = 0;
    XMEMSET(&connect.stat, 0, sizeof(connect.stat));
    rc = MqttClient_Connect(&test_client, &connect);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_frames_written);

    /* Closing the Network Connection is what permits a new handshake. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

/* [MQTT-3.1.0-1] A new Network Connection starts with no MQTT packet sent, so
 * MqttClient_NetConnect must clear MQTT_CLIENT_FLAG_CONNECT_SENT as it sets
 * MQTT_CLIENT_FLAG_IS_CONNECTED. Otherwise a client reconnecting after a
 * successful handshake would still look like it had sent CONNECT, and the
 * CONNECT-once guard [MQTT-3.1.0-2] would refuse the new handshake. */
TEST(net_connect_clears_connect_sent_flag)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Look like a client that already completed a handshake. */
    test_client_connect_sent();
    ASSERT_TRUE((MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_CONNECT_SENT) != 0);

    test_net.connect = mock_net_connect_ok;
    rc = MqttClient_NetConnect(&test_client, "host", 1883, 100, 0, NULL);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    ASSERT_TRUE((MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED) != 0);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_CONNECT_SENT));

    test_net.connect = mock_net_connect;
}

/* ============================================================================
 * Outbound Session state replay [MQTT-4.4.0-1]
 *
 * MQTT 3.1.1 section 4.1 keeps unacknowledged QoS > 0 messages as Client
 * Session state, and section 4.4 requires them re-sent with their original
 * Packet Identifiers when the Client reconnects with CleanSession 0.
 * ============================================================================ */
#if !defined(WOLFMQTT_NO_SESSION_REPLAY) && WOLFMQTT_MAX_QOS >= 1
/* Reconnect against a CONNACK carrying the given Session Present bit and
 * return the result, so a test can observe what the replay put on the wire. */
static byte g_connect_clean_session; /* CleanSession for the helpers below */

static int run_reconnect_with(MqttConnect* connect, int session_present,
    MqttNetWriteCb write_cb)
{
    int rc;
    int i;
    int connack_len;
    byte connack[5];

    connack[0] = 0x20;
    connack[1] = 0x02;
    connack[2] = (byte)(session_present ? 0x01 : 0x00);
    connack[3] = 0x00;
    connack_len = 4;
#ifdef WOLFMQTT_V5
    if (test_client.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* A v5 CONNACK carries a Property Length, which the decoder now
         * requires to be present [MQTT-3.2.2.1]. */
        connack[1] = 0x03;
        connack[4] = 0x00; /* zero-length property set */
        connack_len = 5;
    }
#endif

    test_net.write = write_cb;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;
    XMEMCPY(g_canned_buf, connack, (size_t)connack_len);
    g_canned_len = connack_len;
    g_canned_pos = 0;

    XMEMSET(connect, 0, sizeof(*connect));
    connect->keep_alive_sec = 60;
    connect->clean_session = g_connect_clean_session;
    connect->client_id = "replay_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, connect);
    }
    return rc;
}

static int run_reconnect(MqttConnect* connect, int session_present)
{
    return run_reconnect_with(connect, session_present, mock_net_write_accept);
}

/* Complete a first handshake with the ClientId the reconnect will use. The
 * client binds outbound Session state to the ClientId that created it
 * [MQTT-3.1.3-2], so a test that publishes before ever connecting has no
 * Session to resume and nothing would be replayed. Session Present = 0: this
 * is a new Session. */
static int run_initial_connect(MqttConnect* connect)
{
    return run_reconnect_with(connect, 0, mock_net_write_accept);
}

/* An unacknowledged QoS 1 PUBLISH is re-sent after a resumed Session, with the
 * original Packet Identifier and DUP set [MQTT-4.4.0-1], [MQTT-3.3.1-1]. */
TEST(reconnect_replays_unacked_qos1_publish)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    /* Publish, no PUBACK: it stays unacknowledged Session state. */
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_frames_written = 0;
    rc = run_reconnect(&connect, 1);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* CONNECT plus the replayed PUBLISH. connect_mock_sent holds the last
     * frame written, which is the replay. */
    ASSERT_EQ(2, g_frames_written);
    /* 0x3A = PUBLISH | DUP | QoS 1. */
    ASSERT_EQ(0x3A, (int)connect_mock_sent[0]);
    /* topic "sensor/temp" is 11 bytes, so the packet id follows at offset
     * 2 (fixed header) + 2 (topic length) + 11. */
    ASSERT_EQ(0x12, (int)connect_mock_sent[15]);
    ASSERT_EQ(0x34, (int)connect_mock_sent[16]);
}

/* Session Present = 0 means the server has no Session, so nothing is
 * replayed: section 4.1 state belongs to the Session that ended. */
TEST(reconnect_without_session_present_replays_nothing)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_frames_written = 0;
    rc = run_reconnect(&connect, 0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written); /* the CONNECT only */
}


/* A send is allowed once CONNECT reaches the transport, so a publish can be
 * retained while this handshake still waits for CONNACK. It belongs to the
 * Session being established, which the entry's onThisConn tag records. The
 * write callback seeds what such a send leaves behind, at the only point it is
 * reachable: the tags have just been cleared and CONNECT is on the wire. */
static int g_seed_slot = -1;          /* slot to seed, -1 seeds nothing */
static word16 g_seed_packet_id;
static byte g_seed_on_this_conn;
static byte g_seed_reserve_ack_type;  /* 0 reserves no identifier */
static byte g_seed_payload[] = "seeded";

static void seed_replay_slot(int idx, word16 packet_id, byte on_this_conn)
{
    MqttReplayMsg* slot = &test_client.replay[idx];
    word32 len = (word32)(sizeof(g_seed_payload) - 1);

    slot->packet_id = packet_id;
    slot->qos = MQTT_QOS_1;
    slot->haveCopy = 1;
    slot->onThisConn = on_this_conn;
    slot->payload_len = len;
#ifdef WOLFMQTT_STATIC_MEMORY
    XMEMCPY(slot->topic, "new/1", 6);
    XMEMCPY(slot->payload, g_seed_payload, len);
#else
    slot->topic = (char*)WOLFMQTT_MALLOC(6);
    slot->payload = (byte*)WOLFMQTT_MALLOC(len);
    if (slot->topic == NULL || slot->payload == NULL) {
        WOLFMQTT_FREE(slot->topic);
        WOLFMQTT_FREE(slot->payload);
        slot->topic = NULL;
        slot->payload = NULL;
        slot->packet_id = 0;
        return;
    }
    XMEMCPY(slot->topic, "new/1", 6);
    XMEMCPY(slot->payload, g_seed_payload, len);
#endif
}


static int mock_net_write_seed_publish(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    int rc = mock_net_write_accept(context, buf, buf_len, timeout_ms);

    if (g_seed_slot >= 0 && buf_len > 0 &&
            (buf[0] >> 4) == MQTT_PACKET_TYPE_CONNECT) {
        seed_replay_slot(g_seed_slot, g_seed_packet_id, g_seed_on_this_conn);
        if (g_seed_reserve_ack_type != 0) {
            int n = 0;
            while (n < MQTT_MAX_SEND_INFLIGHT - 1 &&
                    test_client.send_inflight[n].packet_id != 0) {
                n++;
            }
            test_client.send_inflight[n].packet_id = g_seed_packet_id;
            test_client.send_inflight[n].ack_type = g_seed_reserve_ack_type;
            test_client.send_inflight[n].owner = &test_client.msg;
        }
        g_seed_slot = -1;
    }
    return rc;
}

TEST(fresh_session_reset_keeps_publish_from_this_connection)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    /* An unacknowledged publish from the Session that is about to end. */
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    ASSERT_EQ(0x1234, (int)test_client.replay[0].packet_id);

    g_seed_slot = 1;
    g_seed_packet_id = 0x5678;
    g_seed_on_this_conn = 1;
    g_seed_reserve_ack_type = MQTT_PACKET_TYPE_PUBLISH_ACK;
    rc = run_reconnect_with(&connect, 0, mock_net_write_seed_publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The seed really was planted, so the assertions below mean something. */
    ASSERT_EQ(-1, g_seed_slot);

    /* The ended Session's message is gone. */
    ASSERT_EQ(0, (int)test_client.replay[0].packet_id);
    /* The one published on this connection is kept, with its copy intact. */
    ASSERT_EQ(0x5678, (int)test_client.replay[1].packet_id);
    ASSERT_STR_EQ("new/1", test_client.replay[1].topic);
}

/* A CONNECT that asked for no persistent Session: a publish sent on it is still
 * in flight on this connection, so the fresh-Session reset keeps it and its
 * identifier [MQTT-2.3.1-2]. That Session ends with the connection, though, so
 * the next CONNECT drops it rather than holding or re-sending it
 * [MQTT-4.4.0-1], even if the server wrongly claims a resume. */
TEST(nonpersistent_publish_kept_until_next_connect)
{
    int rc;
    int i;
    int held;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    ASSERT_EQ(0x1234, (int)test_client.replay[0].packet_id);

    g_seed_slot = 1;
    g_seed_packet_id = 0x5678;
    g_seed_on_this_conn = 1;
    g_seed_reserve_ack_type = MQTT_PACKET_TYPE_PUBLISH_ACK;
    g_connect_clean_session = 1;
    rc = run_reconnect_with(&connect, 0, mock_net_write_seed_publish);
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(-1, g_seed_slot);

    /* The old Session's entry is gone; this connection's is still live. */
    ASSERT_EQ(0, (int)test_client.replay[0].packet_id);
    ASSERT_EQ(0x5678, (int)test_client.replay[1].packet_id);
    held = 0;
    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        if (test_client.send_inflight[i].packet_id == 0x5678) {
            held++;
        }
    }
    ASSERT_EQ(1, held);

    /* The connection drops before its PUBACK. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    g_hold_probe_id = -1;
    rc = run_reconnect_with(&connect, 1, mock_net_write_accept);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Nothing held during the handshake, and nothing left to replay. */
    ASSERT_EQ(0, g_hold_probe_id);
    ASSERT_EQ(0, (int)test_client.replay[1].packet_id);
    held = 0;
    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        if (test_client.send_inflight[i].packet_id != 0) {
            held++;
        }
    }
    ASSERT_EQ(0, held);
}

/* A retained entry's Packet Identifier stays reserved across the handshake:
 * [MQTT-2.3.1-2] allows one use at a time and [MQTT-4.4.0-1] still owes it a
 * re-send. A fresh Session gives it back. */
TEST(handshake_holds_retained_packet_id)
{
    int rc;
    int i;
    int held = 0;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    ASSERT_EQ(0x1234, (int)test_client.replay[0].packet_id);
    /* No reservations survive the disconnect, so the hold below is the
     * handshake's own. */
    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        if (test_client.send_inflight[i].packet_id != 0) {
            held++;
        }
    }
    ASSERT_EQ(0, held);

    g_hold_probe_id = -1; /* arm the sample */
    rc = run_reconnect_with(&connect, 0, mock_net_write_accept);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Held while the handshake was in flight. */
    ASSERT_EQ(0x1234, g_hold_probe_id);

    /* The Session came back fresh, so the entry and its identifier both go. */
    ASSERT_EQ(0, (int)test_client.replay[0].packet_id);
    held = 0;
    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        if (test_client.send_inflight[i].packet_id == 0x1234) {
            held++;
        }
    }
    ASSERT_EQ(0, held);
}

/* Resumed instead: the entry is owed a re-send, so the hold stays and the
 * identifier is still reserved once the handshake completes. */
TEST(resume_keeps_retained_packet_id_reserved)
{
    int rc;
    int i;
    int held = 0;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_hold_probe_id = -1;
    rc = run_reconnect_with(&connect, 1, mock_net_write_accept);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    ASSERT_EQ(0x1234, g_hold_probe_id);
    /* Still retained and still reserved, awaiting its acknowledgement. */
    ASSERT_EQ(0x1234, (int)test_client.replay[0].packet_id);
    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        if (test_client.send_inflight[i].packet_id == 0x1234) {
            held++;
        }
    }
    ASSERT_EQ(1, held);
}

/* A send is admitted once CONNECT is on the wire, so a DUP re-send of a
 * retained PUBLISH can take over the handshake's hold before it re-tags the
 * entry. This does what MqttClient_SendIdReserve does for that re-send. */
static MqttPublish g_takeover_publish;
static word16 g_takeover_id;

static int mock_net_write_take_over_hold(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    int rc = mock_net_write_accept(context, buf, buf_len, timeout_ms);
    int n;

    if (g_takeover_id != 0 && buf_len > 0 &&
            (buf[0] >> 4) == MQTT_PACKET_TYPE_CONNECT) {
        for (n = 0; n < MQTT_MAX_SEND_INFLIGHT; n++) {
            if (test_client.send_inflight[n].packet_id == g_takeover_id) {
                test_client.send_inflight[n].owner = &g_takeover_publish;
            }
        }
        g_takeover_id = 0;
    }
    return rc;
}

static int count_held_by(word16 packet_id, const void* owner)
{
    int n;
    int held = 0;

    for (n = 0; n < MQTT_MAX_SEND_INFLIGHT; n++) {
        if (test_client.send_inflight[n].packet_id == packet_id &&
                test_client.send_inflight[n].owner == owner) {
            held++;
        }
    }
    return held;
}

/* The fresh-Session reset gives back only the handshake's own hold. Once a
 * re-send owns the identifier its exchange is live [MQTT-2.3.1-2]. */
TEST(fresh_session_reset_keeps_hold_taken_by_resend)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_takeover_id = 0x1234;
    rc = run_reconnect_with(&connect, 0, mock_net_write_take_over_hold);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, g_takeover_id);

    ASSERT_EQ(0, (int)test_client.replay[0].packet_id);
    ASSERT_EQ(1, count_held_by(0x1234, &g_takeover_publish));
}

/* The same for the resumed walk, which drops an entry it has no copy of. */
TEST(resume_drop_keeps_hold_taken_by_resend)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    ASSERT_EQ(0x1234, (int)test_client.replay[0].packet_id);
    test_client.replay[0].haveCopy = 0;

    g_takeover_id = 0x1234;
    rc = run_reconnect_with(&connect, 1, mock_net_write_take_over_hold);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, g_takeover_id);

    ASSERT_EQ(0, (int)test_client.replay[0].packet_id);
    ASSERT_EQ(1, count_held_by(0x1234, &g_takeover_publish));
}

/* The resumed walk re-sends only what the previous connection left
 * unacknowledged; an entry published after CONNECT is already in flight. */
TEST(resume_does_not_replay_publish_from_this_connection)
{
    int rc;
    MqttConnect connect;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_seed_slot = 0;
    g_seed_packet_id = 0x5678;
    g_seed_on_this_conn = 1;
    g_seed_reserve_ack_type = MQTT_PACKET_TYPE_PUBLISH_ACK;
    g_frames_written = 0;
    rc = run_reconnect_with(&connect, 1, mock_net_write_seed_publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(-1, g_seed_slot);

    /* The CONNECT only: nothing from this connection is re-sent. */
    ASSERT_EQ(1, g_frames_written);
    /* And the entry stays retained, awaiting its own acknowledgement. */
    ASSERT_EQ(0x5678, (int)test_client.replay[0].packet_id);
}


#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_POSIX_SEMAPHORES) && \
    !defined(WOLFMQTT_NO_COND_SIGNAL) && !defined(WOLFMQTT_STATIC_MEMORY) && \
    defined(WOLFMQTT_TEST_BROKER_ALLOC_H)
/* A send thread reaches the same replay slots under the client lock, and both
 * sides release what they find there, so the discard has to hold it too. The
 * POSIX lock keeps its own depth; the allocator hook samples it as the slot's
 * topic is released, which is the access that has to be covered. */
TEST(fresh_session_reset_frees_replay_under_client_lock)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Retained, so the discard has a real allocation to release. */
    ASSERT_EQ(0x1234, (int)test_client.replay[0].packet_id);
    ASSERT_NOT_NULL(test_client.replay[0].topic);
    test_client_watch_free(test_client.replay[0].topic);

    /* Session Present = 0 is a different Session, so nothing is carried. */
    rc = run_reconnect(&connect, 0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, (int)test_client.replay[0].packet_id);

    /* It really was released on this path, exactly once. */
    ASSERT_EQ(1, g_free_watch_count);
    /* And under the client lock. */
    ASSERT_EQ(1, g_free_watch_lock_count);

    test_client_watch_free(NULL);
}
#endif

/* A completed exchange leaves Session state, so an acknowledged PUBLISH is
 * not replayed [MQTT-4.4.0-1] covers unacknowledged messages only. */
TEST(reconnect_does_not_replay_acked_publish)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v3.1.1 PUBACK for packet id 0x1234. */
    static const byte puback[] = { 0x40, 0x02, 0x12, 0x34 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_frames_written = 0;
    rc = run_reconnect(&connect, 1);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_frames_written); /* the CONNECT only */
}

#if WOLFMQTT_MAX_QOS >= 2
/* Once QoS 2 has passed PUBREC the client owes a PUBREL, so that is what is
 * re-sent, not the PUBLISH [MQTT-4.4.0-1]. */
TEST(reconnect_replays_unacked_pubrel)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v3.1.1 PUBREC for packet id 0x2233: the client answers with PUBREL and
     * then waits for a PUBCOMP that never arrives. */
    static const byte pubrec[] = { 0x50, 0x02, 0x22, 0x33 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;

    init_qos_publish(&publish, MQTT_QOS_2, 0x2233, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    /* No PUBCOMP, so the publish does not complete. */
    ASSERT_TRUE(rc != MQTT_CODE_SUCCESS);
    ASSERT_TRUE(g_pubrel_written);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_frames_written = 0;
    rc = run_reconnect(&connect, 1);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* CONNECT plus the replayed PUBREL: type 6 with the [MQTT-3.6.1-1]
     * reserved flags 0010, then the original Packet Identifier. */
    ASSERT_EQ(2, g_frames_written);
    ASSERT_EQ(0x62, (int)connect_mock_sent[0]);
    ASSERT_EQ(0x02, (int)connect_mock_sent[1]);
    ASSERT_EQ(0x22, (int)connect_mock_sent[2]);
    ASSERT_EQ(0x33, (int)connect_mock_sent[3]);
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* Payload larger than the 256-byte tx_buf, so the single-buffer replay encode
 * cannot carry it. */
#define REPLAY_BIG_PAYLOAD_LEN 300
static byte g_replay_big_payload[REPLAY_BIG_PAYLOAD_LEN];

/* Accepts every frame but records the fixed-header type and the declared
 * Remaining Length of each one, so a test can prove the bytes written match
 * what the header promised. */
#define REPLAY_MAX_FRAMES 8
static int g_replay_types[REPLAY_MAX_FRAMES];
static int g_replay_declared[REPLAY_MAX_FRAMES];
static int g_replay_written[REPLAY_MAX_FRAMES];
static int g_replay_frames;
static int g_replay_fail_at;   /* 1-based frame index to fail, 0 = never */
static int g_replay_cont_at;   /* 1-based frame index to defer once */
static int g_replay_cont_done;

/* Streaming-publish staging buffer: smaller than total_len, so the payload
 * arrives one callback chunk at a time and the client never holds all of
 * it. */
#define REPLAY_STREAM_CHUNK 64
static byte g_replay_stream_buf[REPLAY_STREAM_CHUNK];

static int replay_stream_cb(MqttPublish* publish)
{
    XMEMSET(publish->buffer, 0x5A, REPLAY_STREAM_CHUNK);
    (void)publish;
    return REPLAY_STREAM_CHUNK;
}

static void replay_mock_reset(void)
{
    XMEMSET(g_replay_types, 0, sizeof(g_replay_types));
    XMEMSET(g_replay_declared, 0, sizeof(g_replay_declared));
    XMEMSET(g_replay_written, 0, sizeof(g_replay_written));
    g_replay_frames = 0;
    g_replay_fail_at = 0;
    g_replay_cont_at = 0;
    g_replay_cont_done = 0;
}

static int replay_mock_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    int remain = 0;
    int i;
    (void)context; (void)timeout_ms;

    if (buf == NULL || buf_len <= 0) {
        return 0;
    }
    if (g_replay_cont_at != 0 && !g_replay_cont_done &&
            g_replay_frames + 1 == g_replay_cont_at) {
        /* Defer this frame once so the caller has to resume it. */
        g_replay_cont_done = 1;
        return MQTT_CODE_CONTINUE;
    }
    if (g_replay_fail_at != 0 && g_replay_frames + 1 == g_replay_fail_at) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (g_replay_frames < REPLAY_MAX_FRAMES) {
        /* Decode the Remaining Length VBI that follows the first byte. */
        for (i = 1; i < buf_len && i <= 4; i++) {
            remain |= (int)(buf[i] & 0x7F) << (7 * (i - 1));
            if ((buf[i] & 0x80) == 0) {
                break;
            }
        }
        g_replay_types[g_replay_frames] = (buf[0] & 0xF0) >> 4;
        g_replay_declared[g_replay_frames] = (i + 1) + remain;
        g_replay_written[g_replay_frames] = buf_len;
        g_replay_frames++;
    }
    return buf_len;
}

/* MqttEncode_Publish declares the full Remaining Length in the fixed header
 * but clamps the payload it copies to what tx_buf holds, leaving the rest for
 * MqttClient_Publish_WritePayload. The replay writes exactly one buffer, so a
 * clamped payload would put a short packet on the wire behind a longer
 * declared length and desynchronize the stream. Such an entry is dropped. */
TEST(reconnect_drops_replay_larger_than_tx_buf)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;

    rc = test_init_client(); /* tx_buf_len = TEST_TX_BUF_SIZE (256) */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    XMEMSET(g_replay_big_payload, 0x5A, sizeof(g_replay_big_payload));
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        g_replay_big_payload, (word32)REPLAY_BIG_PAYLOAD_LEN);
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* The CONNECT only: the oversize entry is dropped, not truncated. */
    ASSERT_EQ(1, g_replay_frames);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
    /* Whatever did go out was complete. */
    for (i = 0; i < g_replay_frames; i++) {
        ASSERT_EQ(g_replay_declared[i], g_replay_written[i]);
    }
}

/* The pool bounds how many messages survive a reconnect. On this
 * CleanSession 0 connection a publish beyond MQTT_MAX_REPLAY_MSGS is refused
 * before it is sent, since it could not be replayed [MQTT-4.4.0-1]. */
TEST(reconnect_replays_at_most_pool_size)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    for (i = 0; i < MQTT_MAX_REPLAY_MSGS + 1; i++) {
        init_qos_publish(&publish, MQTT_QOS_1, (word16)(0x100 + i),
            "sensor/temp", payload, (word32)(sizeof(payload) - 1));
        rc = run_publish_unacked(&publish);
        if (i < MQTT_MAX_REPLAY_MSGS) {
            ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
        }
        else {
            ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
        }
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* CONNECT plus one replay per pool slot, and every frame complete. */
    ASSERT_EQ(MQTT_MAX_REPLAY_MSGS + 1, g_replay_frames);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
    for (i = 1; i < g_replay_frames; i++) {
        ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH, g_replay_types[i]);
    }
    for (i = 0; i < g_replay_frames; i++) {
        ASSERT_EQ(g_replay_declared[i], g_replay_written[i]);
    }
}

/* Packet Identifiers of the PUBLISH frames written, in wire order. */
static int g_order_pub_ids[8];
static int g_order_pub_count;

static int order_mock_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == NULL || buf_len <= 0) {
        return 0;
    }
    /* PUBLISH, Remaining Length < 128, Topic Name "t": the Packet
     * Identifier follows at 2 (fixed header) + 2 (length) + 1. */
    if (((buf[0] & 0xF0) >> 4) == MQTT_PACKET_TYPE_PUBLISH && buf_len >= 7 &&
            g_order_pub_count <
                (int)(sizeof(g_order_pub_ids) / sizeof(g_order_pub_ids[0]))) {
        g_order_pub_ids[g_order_pub_count++] = (buf[5] << 8) | buf[6];
    }
    return buf_len;
}

/* [MQTT-4.6.0-1] Re-sent PUBLISH packets go out in the order the original
 * PUBLISH packets were sent. The replay pool reuses the first free slot, so
 * once an earlier message is acknowledged a later one can take a lower slot
 * than an older message that is still unacknowledged. */
TEST(reconnect_replays_in_original_send_order)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish pub_a;
    MqttPublish pub_b;
    MqttPublish pub_c;
    static byte payload[] = "x";
    /* v3.1.1 PUBACK for Packet Identifier 1 (A) */
    static const byte puback_a[] = { 0x40, 0x02, 0x00, 0x01 };

    ASSERT_TRUE(MQTT_MAX_REPLAY_MSGS >= 2);
    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    /* A (id 1) then B (id 2), both unacknowledged */
    init_qos_publish(&pub_a, MQTT_QOS_1, 1, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_a));
    init_qos_publish(&pub_b, MQTT_QOS_1, 2, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_b));

    /* The server acknowledges A, freeing the lower slot */
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback_a, sizeof(puback_a));
    g_canned_len = (int)sizeof(puback_a);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && g_canned_pos < g_canned_len; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(g_canned_len, g_canned_pos);

    /* C (id 3) is sent after B, unacknowledged */
    init_qos_publish(&pub_c, MQTT_QOS_1, 3, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_c));

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_order_pub_count = 0;
    rc = run_reconnect_with(&connect, 1, order_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_order_pub_count);
    ASSERT_EQ(2, g_order_pub_ids[0]);
    ASSERT_EQ(3, g_order_pub_ids[1]);
}

#if WOLFMQTT_MAX_QOS >= 2
/* Packet Identifiers of the PUBREL frames written, in wire order. */
static int g_order_rel_ids[8];
static int g_order_rel_count;

static int order_rel_mock_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == NULL || buf_len <= 0) {
        return 0;
    }
    if (((buf[0] & 0xF0) >> 4) == MQTT_PACKET_TYPE_PUBLISH_REL &&
            buf_len >= 4 && g_order_rel_count <
                (int)(sizeof(g_order_rel_ids) / sizeof(g_order_rel_ids[0]))) {
        g_order_rel_ids[g_order_rel_count++] = (buf[2] << 8) | buf[3];
    }
    return buf_len;
}

/* MQTT 3.1.1 and 5.0 section 4.6: re-sent PUBREL packets go out in the order
 * the corresponding PUBRECs were received, not the order of the original
 * PUBLISHes or of the replay slots. QoS 2 PUBLISH A (id 1) then B (id 2) are
 * sent, PUBREC arrives for B before A, and the resumed Session must re-send
 * PUBREL 2 before PUBREL 1. */
TEST(reconnect_replays_pubrel_in_pubrec_order)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish pub_a;
    MqttPublish pub_b;
    static byte payload[] = "x";
    /* v3.1.1 PUBREC for B (id 2) then A (id 1) */
    static const byte pubrecs[] = {
        0x50, 0x02, 0x00, 0x02,
        0x50, 0x02, 0x00, 0x01
    };

    ASSERT_TRUE(MQTT_MAX_REPLAY_MSGS >= 2);
    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&pub_a, MQTT_QOS_2, 1, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_a));
    init_qos_publish(&pub_b, MQTT_QOS_2, 2, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_b));

    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrecs, sizeof(pubrecs));
    g_canned_len = (int)sizeof(pubrecs);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 40 && g_canned_pos < g_canned_len; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(g_canned_len, g_canned_pos);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_order_rel_count = 0;
    rc = run_reconnect_with(&connect, 1, order_rel_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_order_rel_count);
    ASSERT_EQ(2, g_order_rel_ids[0]);
    ASSERT_EQ(1, g_order_rel_ids[1]);
}
#endif

#ifdef WOLFMQTT_V5
/* [MQTT-4.4.0-1] An unacknowledged QoS 1 PUBLISH is re-sent on a resumed
 * Session, and a v5 PUBLISH is re-sent with its properties: without them it
 * would be a different message (e.g. no Response Topic or Correlation Data).
 * The replayed frame must carry the original User Property "k"="v":
 * 0x26 0x00 0x01 'k' 0x00 0x01 'v'. */
TEST(reconnect_v5_replays_publish_with_properties)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    MqttProp* prop;
    static byte payload[] = "x";
    static const byte user_prop[] = { 0x26, 0x00, 0x01, 'k', 0x00, 0x01, 'v' };
    int i;
    int found = 0;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    /* A v5 Session outlives the connection only with an expiry; mark it as
     * the CONNACK would have. */
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);

    init_qos_publish(&publish, MQTT_QOS_1, 0x21, "t", payload, 1);
    prop = MqttClient_PropsAdd(&publish.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_USER_PROP;
    prop->data_str.str = (char*)"k";
    prop->data_str.len = 1;
    prop->data_str2.str = (char*)"v";
    prop->data_str2.len = 1;
    rc = run_publish_unacked(&publish);
    (void)MqttClient_PropsFree(publish.props);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_frames_written = 0;
    rc = run_reconnect(&connect, 1);
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_frames_written); /* CONNECT and the replayed PUBLISH */
    ASSERT_EQ(0x3A, (int)connect_mock_sent[0]); /* PUBLISH | DUP | QoS 1 */
    for (i = 0; i + (int)sizeof(user_prop) <= connect_mock_xfer; i++) {
        if (XMEMCMP(&connect_mock_sent[i], user_prop,
                sizeof(user_prop)) == 0) {
            found = 1;
        }
    }
    ASSERT_TRUE(found);
}

#ifndef WOLFMQTT_DYN_PROP
/* [MQTT-4.4.0-1] An unacknowledged message is still owed after a reconnect.
 * Rebuilding its Properties needs entries from the shared property pool; if
 * the application holds them all at that moment the replay must wait, not
 * discard the message and release its Packet Identifier. */
TEST(reconnect_v5_replay_waits_for_property_pool)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    MqttProp* prop;
    MqttProp* hog = NULL;
    static byte payload[] = "x";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);

    init_qos_publish(&publish, MQTT_QOS_1, 0x21, "t", payload, 1);
    prop = MqttClient_PropsAdd(&publish.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_USER_PROP;
    prop->data_str.str = (char*)"k";
    prop->data_str.len = 1;
    prop->data_str2.str = (char*)"v";
    prop->data_str2.len = 1;
    rc = run_publish_unacked(&publish);
    (void)MqttClient_PropsFree(publish.props);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* The application holds every free pool entry */
    for (i = 0; i <= MQTT_MAX_PROPS; i++) {
        if (MqttClient_PropsAdd(&hog) == NULL) {
            break;
        }
    }
    ASSERT_TRUE(i <= MQTT_MAX_PROPS);

    g_order_pub_count = 0;
    rc = run_reconnect_with(&connect, 1, order_mock_write);
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, g_order_pub_count);

    /* Once entries are free again the message goes out */
    (void)MqttClient_PropsFree(hog);
    g_canned_len = 0;
    g_canned_pos = 0;
    for (i = 0; i < 5 && g_order_pub_count == 0; i++) {
        (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(1, g_order_pub_count);
    ASSERT_EQ(0x21, g_order_pub_ids[0]);
}
#endif

/* MQTT 5.0 section 3.3.2.3.4: a Topic Alias mapping lasts only for its
 * Network Connection, so a replayed PUBLISH carries the full Topic Name and
 * none of the original connection's Topic Alias (0x23). */
TEST(reconnect_v5_replay_drops_topic_alias)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    MqttProp* prop;
    static byte payload[] = "x";
    int i;
    int alias_seen = 0;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);
    test_client.topic_alias_max = 4;

    init_qos_publish(&publish, MQTT_QOS_1, 0x22, "t", payload, 1);
    prop = MqttClient_PropsAdd(&publish.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_TOPIC_ALIAS;
    prop->data_short = 1;
    rc = run_publish_unacked(&publish);
    (void)MqttClient_PropsFree(publish.props);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_frames_written = 0;
    rc = run_reconnect(&connect, 1);
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_frames_written);
    ASSERT_EQ(0x3A, (int)connect_mock_sent[0]);
    /* Topic "t" is present: 0x00 0x01 't' after the fixed header */
    ASSERT_EQ(0x00, (int)connect_mock_sent[2]);
    ASSERT_EQ(0x01, (int)connect_mock_sent[3]);
    ASSERT_EQ('t', (int)connect_mock_sent[4]);
    for (i = 5; i + 2 < connect_mock_xfer; i++) {
        if (connect_mock_sent[i] == MQTT_PROP_TOPIC_ALIAS &&
                connect_mock_sent[i + 1] == 0x00 &&
                connect_mock_sent[i + 2] == 0x01) {
            alias_seen = 1;
        }
    }
    ASSERT_FALSE(alias_seen);
}
#endif

#ifdef WOLFMQTT_V5
/* [MQTT-4.9.0-2] / [MQTT-3.3.4-7]: re-sent QoS 1 PUBLISH packets count
 * against the Receive Maximum of the new connection. The server allows one
 * (CONNACK Receive Maximum 1), so the resumed Session re-sends only the first
 * stored message; the second goes out once the first is acknowledged. */
TEST(reconnect_v5_replay_honors_receive_maximum)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish pub_a;
    MqttPublish pub_b;
    static byte payload[] = "x";
    /* v5 CONNACK, Session Present 1, Success, Properties length 3 holding
     * Receive Maximum (0x21) = 1. Remaining Length 6. */
    static const byte connack[] = {
        0x20, 0x06, 0x01, 0x00, 0x03, 0x21, 0x00, 0x01
    };
    /* v5 PUBACK for id 1, Reason Code omitted (Success) */
    static const byte puback_a[] = { 0x40, 0x02, 0x00, 0x01 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);

    init_qos_publish(&pub_a, MQTT_QOS_1, 1, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_a));
    init_qos_publish(&pub_b, MQTT_QOS_1, 2, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_b));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Reconnect: CONNACK advertises Receive Maximum 1 */
    test_net.write = order_mock_write;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    g_order_pub_count = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_order_pub_count);
    ASSERT_EQ(1, g_order_pub_ids[0]);

    /* Waiting without the PUBACK sends nothing more */
    g_canned_len = 0;
    g_canned_pos = 0;
    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(1, g_order_pub_count);

    /* PUBACK for id 1 frees the unit; the next wait re-sends id 2 */
    XMEMCPY(g_canned_buf, puback_a, sizeof(puback_a));
    g_canned_len = (int)sizeof(puback_a);
    g_canned_pos = 0;
    for (i = 0; i < 20 && g_canned_pos < g_canned_len; i++) {
        (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(2, g_order_pub_count);
    ASSERT_EQ(2, g_order_pub_ids[1]);
}

/* [MQTT-4.9.0-2] MQTT 5.0 section 4.9: one unacknowledged QoS > 0 PUBLISH
 * holds one Receive Maximum unit. The Session replay re-sends id 1 and takes
 * a unit for it; when the application then re-sends id 1 itself (DUP=1,
 * [MQTT-3.3.1-1]) the message is still one PUBLISH in flight, so the replay's
 * unit must be given back rather than dropped with the reused entry. */
TEST(reconnect_v5_republish_replayed_id_keeps_receive_maximum)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish pub_a;
    static byte payload[] = "x";
    /* v5 CONNACK, Session Present 1, Success, Properties length 3 holding
     * Receive Maximum (0x21) = 2. Remaining Length 6. */
    static const byte connack[] = {
        0x20, 0x06, 0x01, 0x00, 0x03, 0x21, 0x00, 0x02
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);

    init_qos_publish(&pub_a, MQTT_QOS_1, 1, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_a));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    test_net.write = order_mock_write;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    g_order_pub_count = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The replay re-sent id 1: one of the two units is in use. */
    ASSERT_EQ(1, g_order_pub_count);
    ASSERT_EQ(1, g_order_pub_ids[0]);
    ASSERT_EQ(1, test_client.server_recv_max);

    /* The application re-sends the same message; still one in flight. */
    init_qos_publish(&pub_a, MQTT_QOS_1, 1, "t", payload, 1);
    pub_a.duplicate = 1;
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_a));
    ASSERT_EQ(1, test_client.server_recv_max);
}

#if WOLFMQTT_MAX_QOS >= 2
/* [MQTT-4.9.0-2] MQTT 5.0 section 4.9: a QoS 2 message counts against the
 * server's Receive Maximum until its PUBCOMP. A resumed Session whose message
 * is at the PUBREL stage re-sends the PUBREL, and that message must hold a
 * unit until the PUBCOMP arrives. */
TEST(reconnect_v5_replayed_pubrel_holds_receive_maximum)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "x";
    /* v5 PUBREC for packet id 1, Remaining Length 2: Reason Code omitted
     * (Success) [MQTT-3.5.2-1]. No PUBCOMP follows on this connection. */
    static const byte pubrec[] = { 0x50, 0x02, 0x00, 0x01 };
    /* v5 CONNACK, Session Present 1, Success, Properties length 3 holding
     * Receive Maximum (0x21) = 2. Remaining Length 6. */
    static const byte connack[] = {
        0x20, 0x06, 0x01, 0x00, 0x03, 0x21, 0x00, 0x02
    };
    /* v5 PUBCOMP for packet id 1, Reason Code omitted (Success). */
    static const byte pubcomp[] = { 0x70, 0x02, 0x00, 0x01 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);

    g_pubrel_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;
    init_qos_publish(&publish, MQTT_QOS_2, 1, "t", payload, 1);
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_TRUE(rc != MQTT_CODE_SUCCESS);
    ASSERT_TRUE(g_pubrel_written);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    g_pubrel_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The PUBREL went out again and its message holds one of the two
     * units. */
    ASSERT_TRUE(g_pubrel_written);
    ASSERT_EQ(1, test_client.server_recv_max);

    /* PUBCOMP completes the message and frees the unit. */
    XMEMCPY(g_canned_buf, pubcomp, sizeof(pubcomp));
    g_canned_len = (int)sizeof(pubcomp);
    g_canned_pos = 0;
    for (i = 0; i < 20 && g_canned_pos < g_canned_len; i++) {
        (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(2, test_client.server_recv_max);
}
#endif
#endif

#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_NONBLOCK)
/* v5 CONNACK, Session Present 1, Success, Properties length 3 holding
 * Receive Maximum (0x21) = 1. Remaining Length 6. */
static const byte replay_rm1_connack[] = {
    0x20, 0x06, 0x01, 0x00, 0x03, 0x21, 0x00, 0x01
};

static int replay_reconnect_rm1(void)
{
    int rc;
    int i;
    MqttConnect connect;

    test_net.write = order_mock_write;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, replay_rm1_connack, sizeof(replay_rm1_connack));
    g_canned_len = (int)sizeof(replay_rm1_connack);
    g_canned_pos = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    g_connect_clean_session = 0;
    return rc;
}

/* Resume a Session holding QoS 1 messages 1 and 2 under Receive Maximum 1,
 * acknowledge 1, and leave the deferred re-send of 2 paused mid-write by a
 * would-block transport. Returns 0 when that state was reached. */
static int replay_pause_deferred_write(void)
{
    MqttConnect connect;
    MqttPublish pub_a;
    MqttPublish pub_b;
    int i;
    static byte payload[] = "x";
    /* v5 PUBACK for id 1, Reason Code omitted (Success) */
    static const byte puback_a[] = { 0x40, 0x02, 0x00, 0x01 };

    if (test_init_client() != MQTT_CODE_SUCCESS) {
        return -1;
    }
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    if (run_initial_connect(&connect) != MQTT_CODE_SUCCESS) {
        return -1;
    }
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);
    init_qos_publish(&pub_a, MQTT_QOS_1, 1, "t", payload, 1);
    if (run_publish_unacked(&pub_a) != MQTT_CODE_ERROR_NETWORK) {
        return -1;
    }
    init_qos_publish(&pub_b, MQTT_QOS_1, 2, "t", payload, 1);
    if (run_publish_unacked(&pub_b) != MQTT_CODE_ERROR_NETWORK) {
        return -1;
    }
    if (MqttClient_NetDisconnect(&test_client) != MQTT_CODE_SUCCESS) {
        return -1;
    }
    g_order_pub_count = 0;
    if (replay_reconnect_rm1() != MQTT_CODE_SUCCESS ||
            g_order_pub_count != 1) {
        return -1;
    }
    /* PUBACK 1 frees the unit */
    XMEMCPY(g_canned_buf, puback_a, sizeof(puback_a));
    g_canned_len = (int)sizeof(puback_a);
    g_canned_pos = 0;
    for (i = 0; i < 20 && g_canned_pos < g_canned_len; i++) {
        (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    /* The next wait starts re-sending 2, and the transport blocks */
    g_canned_len = 0;
    g_canned_pos = 0;
    test_net.write = mock_net_write_wouldblock;
    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    test_net.write = order_mock_write;
    return (test_client.replay_stat.isWriteActive &&
        g_order_pub_count == 1) ? 0 : -1;
}

/* The paused re-send has no application owner to cancel it, so tearing the
 * connection down must release its write; otherwise the next CONNECT finds
 * the writer still busy and can never go out. */
TEST(replay_paused_write_released_by_net_disconnect)
{
    ASSERT_EQ(0, replay_pause_deferred_write());
    /* Keep the Session across this disconnect too, as the setup does */
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    ASSERT_EQ(0, test_client.replay_stat.isWriteActive);
    ASSERT_EQ(0, test_client.write.isActive);

    g_order_pub_count = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, replay_reconnect_rm1());
    /* Message 2 is still owed and is re-sent on the new connection */
    ASSERT_EQ(1, g_order_pub_count);
    ASSERT_EQ(2, g_order_pub_ids[0]);
}

#ifndef WOLFMQTT_NO_TIME
/* A keep-alive falling due while the re-send is paused must not keep the
 * writer stalled: the re-send owns it and is resumed first, then the
 * PINGREQ can go out. */
TEST(replay_paused_write_resumes_before_keep_alive)
{
    int i;

    ASSERT_EQ(0, replay_pause_deferred_write());
    test_client.last_tx_time = 0; /* keep-alive due now */
    for (i = 0; i < 5 && g_order_pub_count < 2; i++) {
        (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(2, g_order_pub_count);
    ASSERT_EQ(2, g_order_pub_ids[1]);
    ASSERT_EQ(0, test_client.replay_stat.isWriteActive);
}
#endif
#endif

#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_MULTITHREAD) && \
    defined(WOLFMQTT_THREAD_ID_T) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
static void* replay_noop_thread(void* arg)
{
    (void)arg;
    return NULL;
}

/* The deferred replay has one shared write state. While another thread is
 * inside that write (holding lockSend), a flush from this thread must leave
 * it alone rather than write the same buffer without the lock and then
 * release a lockSend it never took. */
TEST(replay_flush_does_not_join_another_threads_write)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish pub_a;
    MqttPublish pub_b;
    pthread_t other;
    static byte payload[] = "x";
    /* v5 CONNACK, Session Present 1, Success, Properties length 3 holding
     * Receive Maximum (0x21) = 1. Remaining Length 6. */
    static const byte connack[] = {
        0x20, 0x06, 0x01, 0x00, 0x03, 0x21, 0x00, 0x01
    };

    ASSERT_EQ(0, pthread_create(&other, NULL, replay_noop_thread, NULL));
    ASSERT_EQ(0, pthread_join(other, NULL));

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);
    init_qos_publish(&pub_a, MQTT_QOS_1, 1, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_a));
    init_qos_publish(&pub_b, MQTT_QOS_1, 2, "t", payload, 1);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&pub_b));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    test_net.write = order_mock_write;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    g_order_pub_count = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    g_connect_clean_session = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_order_pub_count); /* id 2 stays pending */

    /* Another thread is now mid-write on the deferred replay */
    test_client.replay_busy = 1;
    test_client.replay_stat.isWriteActive = 1;
    test_client.write.isActive = 1;
    test_client.write_owner = other;
    test_client.write_owner_valid = 1;

    g_canned_len = 0;
    g_canned_pos = 0;
    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(1, test_client.replay_stat.isWriteActive);
    ASSERT_EQ(1, test_client.write.isActive);
    ASSERT_EQ(1, g_order_pub_count);

    test_client.replay_busy = 0;
    test_client.replay_stat.isWriteActive = 0;
    test_client.write.isActive = 0;
    test_client.write_owner_valid = 0;
}
#endif

#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_MULTITHREAD) && \
    defined(WOLFMQTT_NONBLOCK) && defined(WOLFMQTT_THREAD_ID_T) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
#define REPLAY_OWNER_FRAME_BYTES 8
static pthread_mutex_t g_replay_owner_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_replay_owner_cond = PTHREAD_COND_INITIALIZER;
static int g_replay_owner_step;
static int g_replay_owner_rc;
static int g_replay_owner_still_active;

static void replay_owner_set_step(int step)
{
    (void)pthread_mutex_lock(&g_replay_owner_mutex);
    g_replay_owner_step = step;
    (void)pthread_cond_broadcast(&g_replay_owner_cond);
    (void)pthread_mutex_unlock(&g_replay_owner_mutex);
}

static void replay_owner_wait_step(int step)
{
    (void)pthread_mutex_lock(&g_replay_owner_mutex);
    while (g_replay_owner_step < step) {
        (void)pthread_cond_wait(&g_replay_owner_cond, &g_replay_owner_mutex);
    }
    (void)pthread_mutex_unlock(&g_replay_owner_mutex);
}

/* Takes lockSend for the deferred re-send and leaves it paused mid-write,
 * then, once told to, makes the next client call as that owner. */
static void* replay_owner_thread(void* arg)
{
    int i;

    (void)arg;
    g_replay_owner_rc = replay_pause_deferred_write();
    replay_owner_set_step(1);
    replay_owner_wait_step(2);
    g_canned_len = 0;
    g_canned_pos = 0;
    for (i = 0; i < 3 && test_client.replay_stat.isWriteActive; i++) {
        (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    g_replay_owner_still_active = test_client.replay_stat.isWriteActive;
    return NULL;
}

/* The connection is torn down from a thread other than the one whose
 * deferred re-send is paused mid-write. The tearing-down thread holds no
 * lockSend, so it must neither scrub the owner's frame nor release the
 * owner's lock; the owner gives the writer back on its next call, and the
 * message is still owed to a resumed Session [MQTT-4.4.0-1]. */
TEST(replay_paused_write_kept_for_owner_on_foreign_disconnect)
{
    pthread_t owner;
    byte frame[REPLAY_OWNER_FRAME_BYTES];
    byte zero[REPLAY_OWNER_FRAME_BYTES];

    g_replay_owner_step = 0;
    g_replay_owner_rc = -1;
    g_replay_owner_still_active = 1;
    ASSERT_EQ(0, pthread_create(&owner, NULL, replay_owner_thread, NULL));
    replay_owner_wait_step(1);
    if (g_replay_owner_rc != 0) {
        replay_owner_set_step(2);
        (void)pthread_join(owner, NULL);
    }
    ASSERT_EQ(0, g_replay_owner_rc);
    /* The paused frame is the re-sent PUBLISH (type 3) */
    ASSERT_EQ(0x30, test_client.tx_buf[0] & 0xF0);
    XMEMCPY(frame, test_client.tx_buf, sizeof(frame));

    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_PERSISTENT_SESSION);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    /* Still the owner's: frame intact, lockSend still held by it */
    ASSERT_EQ(1, test_client.replay_stat.isWriteActive);
    ASSERT_EQ(1, test_client.write.isActive);
    ASSERT_EQ(1, test_client.replay_cancel);
    ASSERT_MEM_EQ(frame, test_client.tx_buf, sizeof(frame));

    replay_owner_set_step(2);
    ASSERT_EQ(0, pthread_join(owner, NULL));
    /* The owner dropped the frame and released the writer */
    ASSERT_EQ(0, g_replay_owner_still_active);
    ASSERT_EQ(0, test_client.write.isActive);
    ASSERT_EQ(0, test_client.replay_cancel);
    XMEMSET(zero, 0, sizeof(zero));
    ASSERT_MEM_EQ(zero, test_client.tx_buf, sizeof(zero));

    g_order_pub_count = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, replay_reconnect_rm1());
    /* Message 2 is still owed and is re-sent on the new connection */
    ASSERT_EQ(1, g_order_pub_count);
    ASSERT_EQ(2, g_order_pub_ids[0]);
}
#endif

/* A streamed publish delivers its payload through the application callback, so
 * the client holds no copy to rebuild from. The slot still tracks the Packet
 * Identifier for a QoS 2 PUBREL, but the PUBLISH itself must not be replayed
 * from a stale chunk buffer. */
TEST(reconnect_does_not_replay_streamed_publish)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    XMEMSET(g_replay_stream_buf, 0, sizeof(g_replay_stream_buf));
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* network error: no PUBACK */

    /* buffer_len is the staging chunk, total_len the whole message: the
     * client only ever sees one chunk at a time. */
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 0x4321;
    publish.topic_name = "sensor/temp";
    publish.buffer = g_replay_stream_buf;
    publish.buffer_len = (word32)REPLAY_STREAM_CHUNK;
    publish.total_len = (word32)REPLAY_BIG_PAYLOAD_LEN;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish, replay_stream_cb);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_replay_frames); /* the CONNECT only */
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
}

/* MqttClient_Replay_Add gives up on the copy for a streamed publish, a v5
 * publish carrying properties, and an oversized one, but the slot it already
 * claimed stays in use and a PUBREL can still be recorded against it. The tag
 * that says which connection the entry belongs to therefore has to be set
 * before those returns, or a send admitted during a handshake is mistaken for
 * the previous Session's and re-sent. */
TEST(replay_uncopied_slot_still_tagged_to_this_connection)
{
    int rc;
    int i;
    int slot = -1;
    MqttConnect connect;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    XMEMSET(g_replay_stream_buf, 0, sizeof(g_replay_stream_buf));
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* network error: no PUBACK */

    /* Streamed: buffer_len is one chunk, total_len the whole message, so the
     * store has nothing to copy. */
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 0x4321;
    publish.topic_name = "sensor/temp";
    publish.buffer = g_replay_stream_buf;
    publish.buffer_len = (word32)REPLAY_STREAM_CHUNK;
    publish.total_len = (word32)REPLAY_BIG_PAYLOAD_LEN;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish, replay_stream_cb);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    for (i = 0; i < MQTT_MAX_REPLAY_MSGS; i++) {
        if (test_client.replay[i].packet_id == 0x4321) {
            slot = i;
            break;
        }
    }
    /* The slot is in use even though the copy was skipped. */
    ASSERT_TRUE(slot >= 0);
    ASSERT_EQ(0, (int)test_client.replay[slot].haveCopy);
    /* And it is tagged to this connection. */
    ASSERT_EQ(1, (int)test_client.replay[slot].onThisConn);
}

/* An entry the replay cannot rebuild is dropped from the Session, so nothing
 * will ever acknowledge it and the Packet Identifier the reconnect reserved for
 * it must be given back [MQTT-2.3.1-3]. Left reserved, the next legitimate
 * PUBLISH reusing that identifier is refused with MQTT_CODE_ERROR_PACKET_ID
 * for the rest of the connection. */
TEST(reconnect_dropped_replay_frees_packet_id)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    /* v3.1.1 PUBACK for packet id 0x1234, for the reuse attempt below. */
    static const byte puback[] = { 0x40, 0x02, 0x12, 0x34 };
    static byte small[] = "hi";

    rc = test_init_client(); /* tx_buf_len = TEST_TX_BUF_SIZE (256) */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    /* Retained, but too large to rebuild in one tx_buf pass: the replay drops
     * it rather than putting a truncated packet on the wire. */
    XMEMSET(g_replay_big_payload, 0x5A, sizeof(g_replay_big_payload));
    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        g_replay_big_payload, (word32)REPLAY_BIG_PAYLOAD_LEN);
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_replay_frames); /* the CONNECT only: the entry was dropped */

    /* The identifier is free again, so a new PUBLISH may take it. */
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        small, (word32)(sizeof(small) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

/* [MQTT-3.1.3-2] The ClientId identifies the Client and its Session, so
 * outbound Session state belongs to the ClientId that created it. A Session
 * Present answer for a different ClientId is a different Session: replaying
 * into it would inject one Session's messages into another. */
TEST(reconnect_with_new_client_id_does_not_replay)
{
    int rc;
    int i;
    byte connack[4];
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Same client object, different ClientId, server says Session Present. */
    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_replay_frames); /* CONNECT + the replay for this ClientId */

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "a_different_client";

    connack[0] = 0x20;
    connack[1] = 0x02;
    connack[2] = 0x01; /* Session Present */
    connack[3] = 0x00;
    test_net.write = replay_mock_write;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The CONNECT only: the previous ClientId's message is not this Session's
     * state and must not be injected into it. */
    ASSERT_EQ(1, g_replay_frames);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
}

/* [MQTT-3.1.3-2] The Session is identified by the ClientId itself, not by a
 * digest of it. "OjQrQFStC" and "ly5wBaLsB" share a 32-bit FNV-1a value, so a
 * client keyed on that hash would treat the second as a resumption of the
 * first and replay one identity's messages into the other's Session. */
TEST(reconnect_with_hash_colliding_client_id_does_not_replay)
{
    int rc;
    int i;
    byte connack[4];
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Establish a Session as the first of the two colliding ClientIds. */
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;
    connack[0] = 0x20; connack[1] = 0x02; connack[2] = 0x00; connack[3] = 0x00;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "OjQrQFStC";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Reconnect as the colliding ClientId, server reports Session Present. */
    replay_mock_reset();
    connack[2] = 0x01;
    test_net.write = replay_mock_write;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "ly5wBaLsB";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* The CONNECT only: this is a different Session. */
    ASSERT_EQ(1, g_replay_frames);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
}

/* Section 3.3.3 allows a zero-byte PUBLISH payload, and [MQTT-4.4.0-1] asks
 * for an unacknowledged one back like any other. It must be retained rather
 * than treated as a payload the client could not copy. */
TEST(reconnect_replays_unacked_zero_length_payload)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp", NULL, 0);
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* CONNECT plus the replayed empty PUBLISH, complete on the wire. */
    ASSERT_EQ(2, g_replay_frames);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH, g_replay_types[1]);
    ASSERT_EQ(g_replay_declared[1], g_replay_written[1]);
}

/* An entry the replay can never re-send must not keep its Packet Identifier
 * reserved for the life of the connection: nothing will ever acknowledge it
 * [MQTT-2.3.1-3]. */
TEST(reconnect_unreplayable_entry_frees_packet_id)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static const byte puback[] = { 0x40, 0x02, 0x43, 0x21 };
    static byte small[] = "hi";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    /* Streamed publish: the payload goes out through the callback, so the
     * client keeps no copy and the message cannot be replayed. */
    XMEMSET(g_replay_stream_buf, 0, sizeof(g_replay_stream_buf));
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read; /* network error: no PUBACK */

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 0x4321;
    publish.topic_name = "sensor/temp";
    publish.buffer = g_replay_stream_buf;
    publish.buffer_len = (word32)REPLAY_STREAM_CHUNK;
    publish.total_len = (word32)REPLAY_BIG_PAYLOAD_LEN;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish, replay_stream_cb);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_replay_frames); /* the CONNECT only */

    /* The identifier is free again, so a new PUBLISH may take it. */
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;

    init_qos_publish(&publish, MQTT_QOS_1, 0x4321, "sensor/temp",
        small, (word32)(sizeof(small) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

#if WOLFMQTT_MAX_QOS >= 2
/* Count how many in-flight slots hold packet_id. */
static int send_id_reserved(word16 packet_id)
{
    int i;
    int n = 0;

    for (i = 0; i < MQTT_MAX_SEND_INFLIGHT; i++) {
        if (test_client.send_inflight[i].packet_id == packet_id) {
            n++;
        }
    }
    return n;
}

/* [MQTT-2.3.1-3] A Packet Identifier is reusable only once the exchange it
 * belongs to completes. A QoS 2 exchange completes on PUBCOMP, so a PUBACK
 * naming that identifier is the wrong acknowledgement and must not end it
 * early - the reservation has to survive it. */
TEST(qos2_publish_id_not_released_by_stray_puback)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* PUBREC for 0x2233: the client answers PUBREL and waits for PUBCOMP. */
    static const byte pubrec[] = { 0x50, 0x02, 0x22, 0x33 };
    /* A PUBACK naming the same identifier, which belongs to no QoS 1
     * exchange on this connection. */
    static const byte puback[] = { 0x40, 0x02, 0x22, 0x33 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;

    init_qos_publish(&publish, MQTT_QOS_2, 0x2233, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    /* No PUBCOMP, so the exchange is still open and the id still reserved. */
    ASSERT_TRUE(rc != MQTT_CODE_SUCCESS);
    ASSERT_EQ(1, send_id_reserved(0x2233));

    /* Feed the stray PUBACK through the read path. */
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 5 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, 10);
    }

    /* The QoS 2 exchange completes on PUBCOMP, so it is still outstanding. */
    ASSERT_EQ(1, send_id_reserved(0x2233));
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* A replay that fails on the transport must not leave the MqttConnect looking
 * like a resume. The bundled examples reuse one MqttConnect across reconnects,
 * so a leftover resume marker would make the replay the first packet of the
 * next Network Connection instead of a CONNECT [MQTT-3.1.0-1]. */
TEST(failed_replay_does_not_skip_next_connect)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Frame 1 is the CONNECT, frame 2 the replayed PUBLISH: fail that one. */
    replay_mock_reset();
    g_replay_fail_at = 2;
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_replay_frames);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Reconnect on the same MqttConnect object, as the examples do. The first
     * packet on the new connection must be the CONNECT. */
    replay_mock_reset();
    test_net.write = replay_mock_write;
    test_net.read = mock_net_read_canned;
    g_canned_pos = 0;
    /* No test_client_connect_sent() here: MqttClient_NetDisconnect cleared
     * MQTT_CLIENT_FLAG_CONNECT_SENT, which is what a real reconnect looks
     * like, and what the CONNECT-once guard [MQTT-3.1.0-2] requires. */
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_replay_frames >= 1);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
}

#ifdef WOLFMQTT_NONBLOCK
/* A replay that has to be resumed returns to the caller before the tail of
 * MqttClient_Connect, so the auto keep-alive scheduler has to be armed on that
 * path too. Otherwise the application is told the connect succeeded, no
 * PINGREQ is ever sent, and the broker drops the client at 1.5x the keep-alive
 * interval [MQTT-3.1.2-24]. */
TEST(replay_resume_arms_keep_alive)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Establish the Session before publishing: outbound Session state is
     * bound to the ClientId that created it [MQTT-3.1.3-2], so a client that
     * never completed a handshake has nothing to resume. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x1234, "sensor/temp",
        payload, (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    test_client.keep_alive_sec = 0;

    /* Defer frame 2 (the replayed PUBLISH) once so the connect returns
     * MQTT_CODE_CONTINUE and the application has to call it again. */
    replay_mock_reset();
    g_replay_cont_at = 2;
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_replay_cont_done); /* the resume path really ran */
    ASSERT_EQ(2, g_replay_frames);

    /* Armed from the CONNECT the application asked for. */
    ASSERT_EQ(60, (int)test_client.keep_alive_sec);
}
#endif /* WOLFMQTT_NONBLOCK */
/* Publish MQTT_MAX_REPLAY_MSGS unacknowledged QoS 1 messages, filling the
 * replay pool, then attempt one more. Returns the result of the extra
 * publish; *frames_out reports whether it reached the wire. */
static int run_publish_past_replay_pool(int* frames_out)
{
    int rc;
    int i;
    int frames_before;
    MqttPublish publish[MQTT_MAX_REPLAY_MSGS + 1];
    static byte payload[] = "hello";

    for (i = 0; i < MQTT_MAX_REPLAY_MSGS; i++) {
        init_qos_publish(&publish[i], MQTT_QOS_1, (word16)(i + 1), "t",
            payload, (word32)(sizeof(payload) - 1));
        rc = run_publish_unacked(&publish[i]);
        if (rc != MQTT_CODE_ERROR_NETWORK) {
            return rc;
        }
    }
    init_qos_publish(&publish[i], MQTT_QOS_1, (word16)(i + 1), "t",
        payload, (word32)(sizeof(payload) - 1));
    frames_before = g_frames_written;
    rc = run_publish_unacked(&publish[i]);
    *frames_out = g_frames_written - frames_before;
    return rc;
}

/* [MQTT-4.4.0-1] requires every unacknowledged QoS > 0 PUBLISH to be re-sent
 * when a persistent Session resumes. With the replay pool full there is no
 * copy to re-send, so on a CleanSession 0 connection the publish is refused
 * before it reaches the wire instead of being sent unrecoverable. */
TEST(publish_refused_when_replay_pool_full_on_persistent_session)
{
    int rc;
    int frames = -1;
    MqttConnect connect;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    rc = run_publish_past_replay_pool(&frames);

    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0, frames);
}

/* Feed fixed v3.1.1 PUBREC frames (MQTT 3.1.1 section 3.5: 0x50, Remaining
 * Length 2, Packet Identifier) through MqttClient_WaitMessage until all are
 * consumed. */
static int run_wait_pubrecs(const byte* frames, int frames_len)
{
    int rc = MQTT_CODE_SUCCESS;
    int i;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frames, (size_t)frames_len);
    g_canned_len = frames_len;
    g_canned_pos = 0;
    for (i = 0; i < 40 && g_canned_pos < g_canned_len; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
        if (rc != MQTT_CODE_SUCCESS && rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    return rc;
}

/* The replay pool holds this client's own unacknowledged QoS > 0 PUBLISHes
 * [MQTT-4.4.0-1]. A PUBREC naming an identifier the client never published
 * is not part of its Session state (MQTT 5.0 section 3.6.2.1 calls it Packet
 * Identifier not found), so it must not take a pool slot: a server sending
 * one per slot would otherwise make every later QoS > 0 publish on this
 * persistent Session fail for lack of room. */
TEST(unsolicited_pubrec_does_not_fill_replay_pool)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    byte pubrecs[4 * MQTT_MAX_REPLAY_MSGS];
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    ASSERT_TRUE((int)sizeof(pubrecs) <= (int)sizeof(g_canned_buf));
    for (i = 0; i < MQTT_MAX_REPLAY_MSGS; i++) {
        pubrecs[4 * i] = 0x50;
        pubrecs[4 * i + 1] = 0x02;
        pubrecs[4 * i + 2] = 0x02;
        pubrecs[4 * i + 3] = (byte)(0x01 + i); /* ids 0x0201.. */
    }
    rc = run_wait_pubrecs(pubrecs, (int)sizeof(pubrecs));
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(g_canned_len, g_canned_pos);

    init_qos_publish(&publish, MQTT_QOS_1, 0x0300, "t", payload,
        (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    /* Sent and left unacknowledged, not refused for lack of a slot. */
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
}

/* A PUBREC is the QoS 2 response; for the identifier of an outstanding QoS 1
 * PUBLISH it does not advance that exchange. The QoS 1 message is still
 * unacknowledged, so a resumed Session must re-send the PUBLISH
 * [MQTT-4.4.0-1], not a PUBREL. */
TEST(pubrec_for_qos1_id_keeps_publish_replay)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* PUBREC for Packet Identifier 0x0110, the QoS 1 publish below. */
    static const byte pubrec[] = { 0x50, 0x02, 0x01, 0x10 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    ASSERT_EQ(MQTT_CODE_SUCCESS, run_initial_connect(&connect));

    init_qos_publish(&publish, MQTT_QOS_1, 0x0110, "sensor/temp", payload,
        (word32)(sizeof(payload) - 1));
    rc = run_publish_unacked(&publish);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    (void)run_wait_pubrecs(pubrec, (int)sizeof(pubrec));
    ASSERT_EQ(g_canned_len, g_canned_pos);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));
    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    ASSERT_EQ(2, g_replay_frames);
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH, g_replay_types[1]);
}

#ifdef WOLFMQTT_V5
/* MQTT 5.0 section 3.2.2.3.2: a Session Expiry Interval in CONNACK replaces
 * the one requested in CONNECT. When the server negotiates it down to 0 the
 * Session ends with the connection, so the replay pool must not cap how many
 * messages are in flight. */
TEST(publish_allowed_past_replay_pool_when_connack_ends_session)
{
    int rc;
    int i;
    int frames = -1;
    MqttConnect connect;
    MqttProp* prop;
    /* v5 CONNACK: flags 0, reason 0, Properties length 5: Session Expiry
     * Interval (0x11) = 0. Remaining Length 8. */
    static const byte connack[] = {
        0x20, 0x08, 0x00, 0x00, 0x05, 0x11, 0x00, 0x00, 0x00, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "replay_client";
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    prop = MqttProps_Add(&connect.props);
    ASSERT_NOT_NULL(prop);
    prop->type = MQTT_PROP_SESSION_EXPIRY_INTERVAL;
    prop->data_int = 60;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    (void)MqttProps_Free(connect.props);
    connect.props = NULL;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = run_publish_past_replay_pool(&frames);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, frames);
}
#endif /* WOLFMQTT_V5 */

#if WOLFMQTT_MAX_QOS >= 2
/* A QoS 2 PUBLISH can leave without a replay slot (here a CleanSession 1
 * connection sends it unretained while the pool is full). When its PUBREC
 * arrives after a slot has freed, the PUBREL state must still be recorded
 * for it [MQTT-4.4.0-1]: the client's own in-flight reservation awaiting
 * PUBCOMP identifies it as this client's QoS 2 message. */
TEST(pubrec_for_unslotted_qos2_records_pubrel)
{
    int rc;
    int i;
    int found = 0;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };
    /* PUBACK for id 1 (MQTT 3.1.1 section 3.4), then PUBREC for id
     * MQTT_MAX_REPLAY_MSGS + 1 (section 3.5). */
    byte acks[8] = { 0x40, 0x02, 0x00, 0x01, 0x50, 0x02, 0x00, 0x00 };
    word16 qos2_id = (word16)(MQTT_MAX_REPLAY_MSGS + 1);

    acks[6] = (byte)(qos2_id >> 8);
    acks[7] = (byte)qos2_id;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Fill the pool with QoS 1 messages, then send the QoS 2 one. */
    for (i = 0; i < MQTT_MAX_REPLAY_MSGS; i++) {
        init_qos_publish(&publish, MQTT_QOS_1, (word16)(i + 1), "t",
            payload, (word32)(sizeof(payload) - 1));
        ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&publish));
    }
    init_qos_publish(&publish, MQTT_QOS_2, qos2_id, "t", payload,
        (word32)(sizeof(payload) - 1));
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, run_publish_unacked(&publish));

    rc = run_wait_pubrecs(acks, (int)sizeof(acks));
    ASSERT_EQ(g_canned_len, g_canned_pos);

    for (i = 0; i < MQTT_MAX_REPLAY_MSGS; i++) {
        if (test_client.replay[i].packet_id == qos2_id &&
                test_client.replay[i].qos == MQTT_QOS_2 &&
                test_client.replay[i].pubrelSent) {
            found = 1;
        }
    }
    ASSERT_TRUE(found);
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* A CleanSession 1 Session ends with the Network Connection, so nothing is
 * ever replayed and a full pool must not limit how many messages are in
 * flight. */
TEST(publish_allowed_past_replay_pool_on_clean_session)
{
    int rc;
    int i;
    int frames = -1;
    MqttConnect connect;
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "replay_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = run_publish_past_replay_pool(&frames);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, frames);
}

#endif /* !WOLFMQTT_NO_SESSION_REPLAY && WOLFMQTT_MAX_QOS >= 1 */


/* ============================================================================
 * MqttClient_Disconnect Tests
 * ============================================================================ */

TEST(disconnect_null_client)
{
    int rc;

    rc = MqttClient_Disconnect(NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * MqttClient_GetProtocolVersion Tests
 * ============================================================================ */

TEST(get_protocol_version_default)
{
    int rc;
    int version;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    version = MqttClient_GetProtocolVersion(&test_client);
    /* Default protocol version should be 4 (v3.1.1) or 5 (v5.0) depending
     * on build options */
#ifdef WOLFMQTT_V5
    ASSERT_EQ(MQTT_CONNECT_PROTOCOL_LEVEL_5, version);
#else
    ASSERT_EQ(MQTT_CONNECT_PROTOCOL_LEVEL_4, version);
#endif
}

TEST(get_protocol_version_string)
{
    int rc;
    const char* version_str;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    version_str = MqttClient_GetProtocolVersionString(&test_client);
    ASSERT_NOT_NULL(version_str);
    /* Should be "v3.1.1" or "v5" depending on build options */
#ifdef WOLFMQTT_V5
    ASSERT_STR_EQ("v5", version_str);
#else
    ASSERT_STR_EQ("v3.1.1", version_str);
#endif
}

/* ============================================================================
 * MqttClient_Ping Tests
 * ============================================================================ */

TEST(ping_null_client)
{
    int rc;

    rc = MqttClient_Ping(NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

static int mock_net_read_ping_timeout(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)buf_len;
    (void)timeout_ms;
    return MQTT_CODE_ERROR_TIMEOUT;
}

TEST(ping_response_timeout_disconnects_network)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    g_disconnect_calls = 0;
    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_ping_timeout;
    test_net.disconnect = mock_net_disconnect_counting;

    rc = MqttClient_Ping(&test_client);

    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    ASSERT_EQ(1, g_frames_written);
    ASSERT_EQ(1, g_disconnect_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}

#if defined(WOLFMQTT_MULTITHREAD) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
typedef struct PingTimeoutRaceCtx {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    MqttPublish publish;
    byte payload;
    int read_waiting;
    int writer_active;
    int disconnect_calls;
    int disconnect_during_write;
    int sync_error;
    int ping_rc;
    int publish_rc;
} PingTimeoutRaceCtx;

static int mock_net_write_ping_timeout_race(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    PingTimeoutRaceCtx* race = (PingTimeoutRaceCtx*)context;
    struct timespec deadline;
    int wait_rc = 0;

    (void)timeout_ms;
    if (buf_len > 0 && (buf[0] >> 4) == MQTT_PACKET_TYPE_PING_REQ) {
        return buf_len;
    }

    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    race->writer_active = 1;
    if (pthread_cond_broadcast(&race->cond) != 0 ||
            clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
        race->sync_error = 1;
        race->writer_active = 0;
        (void)pthread_mutex_unlock(&race->mutex);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    deadline.tv_sec++;
    while (race->disconnect_calls == 0 && wait_rc == 0) {
        wait_rc = pthread_cond_timedwait(&race->cond, &race->mutex,
            &deadline);
    }
    if (wait_rc != 0 && wait_rc != ETIMEDOUT) {
        race->sync_error = 1;
    }
    race->writer_active = 0;
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return buf_len;
}

static int mock_net_read_ping_timeout_race(void *context, byte* buf,
    int buf_len, int timeout_ms)
{
    PingTimeoutRaceCtx* race = (PingTimeoutRaceCtx*)context;

    (void)buf;
    (void)buf_len;
    (void)timeout_ms;
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    race->read_waiting = 1;
    if (pthread_cond_broadcast(&race->cond) != 0) {
        race->sync_error = 1;
        (void)pthread_mutex_unlock(&race->mutex);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    while (race->writer_active == 0) {
        if (pthread_cond_wait(&race->cond, &race->mutex) != 0) {
            race->sync_error = 1;
            (void)pthread_mutex_unlock(&race->mutex);
            return MQTT_CODE_ERROR_SYSTEM;
        }
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return MQTT_CODE_ERROR_TIMEOUT;
}

static int mock_net_disconnect_ping_timeout_race(void *context)
{
    PingTimeoutRaceCtx* race = (PingTimeoutRaceCtx*)context;

    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    race->disconnect_calls++;
    if (race->writer_active != 0) {
        race->disconnect_during_write = 1;
    }
    if (pthread_cond_broadcast(&race->cond) != 0 ||
            pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return MQTT_CODE_SUCCESS;
}

static void* ping_timeout_race_ping_thread(void* arg)
{
    PingTimeoutRaceCtx* race = (PingTimeoutRaceCtx*)arg;

    race->ping_rc = MqttClient_Ping(&test_client);
    return NULL;
}

static void* ping_timeout_race_publish_thread(void* arg)
{
    PingTimeoutRaceCtx* race = (PingTimeoutRaceCtx*)arg;

    race->publish_rc = MqttClient_Publish(&test_client, &race->publish);
    return NULL;
}

TEST(ping_timeout_waits_for_concurrent_writer)
{
    PingTimeoutRaceCtx race;
    pthread_t ping_thread;
    pthread_t publish_thread;
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    XMEMSET(&race, 0, sizeof(race));
    ASSERT_EQ(0, pthread_mutex_init(&race.mutex, NULL));
    ASSERT_EQ(0, pthread_cond_init(&race.cond, NULL));

    race.publish.topic_name = "race/topic";
    race.publish.qos = MQTT_QOS_0;
    race.publish.buffer = &race.payload;
    race.publish.total_len = 1;
    test_net.context = &race;
    test_net.write = mock_net_write_ping_timeout_race;
    test_net.read = mock_net_read_ping_timeout_race;
    test_net.disconnect = mock_net_disconnect_ping_timeout_race;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    ASSERT_EQ(0, pthread_create(&ping_thread, NULL,
        ping_timeout_race_ping_thread, &race));
    ASSERT_EQ(0, pthread_mutex_lock(&race.mutex));
    while (race.read_waiting == 0) {
        ASSERT_EQ(0, pthread_cond_wait(&race.cond, &race.mutex));
    }
    ASSERT_EQ(0, pthread_mutex_unlock(&race.mutex));
    ASSERT_EQ(0, pthread_create(&publish_thread, NULL,
        ping_timeout_race_publish_thread, &race));

    ASSERT_EQ(0, pthread_join(ping_thread, NULL));
    ASSERT_EQ(0, pthread_join(publish_thread, NULL));
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, race.ping_rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.publish_rc);
    ASSERT_EQ(1, race.disconnect_calls);
    ASSERT_EQ(0, race.disconnect_during_write);
    ASSERT_EQ(0, race.sync_error);

    ASSERT_EQ(0, pthread_cond_destroy(&race.cond));
    ASSERT_EQ(0, pthread_mutex_destroy(&race.mutex));
}
#endif

/* ============================================================================
 * MqttClient_Subscribe Tests
 * ============================================================================ */

TEST(subscribe_null_client)
{
    int rc;
    MqttSubscribe subscribe;

    XMEMSET(&subscribe, 0, sizeof(subscribe));

    rc = MqttClient_Subscribe(NULL, &subscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(subscribe_null_subscribe)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = MqttClient_Subscribe(&test_client, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * MqttClient_Unsubscribe Tests
 * ============================================================================ */

TEST(unsubscribe_null_client)
{
    int rc;
    MqttUnsubscribe unsubscribe;

    XMEMSET(&unsubscribe, 0, sizeof(unsubscribe));

    rc = MqttClient_Unsubscribe(NULL, &unsubscribe);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(unsubscribe_null_unsubscribe)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = MqttClient_Unsubscribe(&test_client, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* ============================================================================
 * MqttClient_Publish Tests
 * ============================================================================ */

TEST(publish_null_client)
{
    int rc;
    MqttPublish publish;

    XMEMSET(&publish, 0, sizeof(publish));

    rc = MqttClient_Publish(NULL, &publish);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

TEST(publish_null_publish)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = MqttClient_Publish(&test_client, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* Streaming-publish chunk regression. The payload is larger than the
 * client tx buffer and its length is not a multiple of it, so the callback loop
 * must send a short final chunk. The backing buffer holds the valid payload
 * followed by a guard region; the guard bytes must never reach the wire. */
#define PUB_STREAM_VALID_LEN   300  /* > tx_buf (256), not a multiple of it */
#define PUB_STREAM_GUARD_LEN   256
#define PUB_STREAM_FILL        0xAA
#define PUB_STREAM_GUARD       0xEE

#define PUB_MULTI_TOTAL_LEN    700  /* > buffer_len: 300 + 300 + 100 fills */

static byte pub_stream_backing[PUB_STREAM_VALID_LEN + PUB_STREAM_GUARD_LEN];
static byte pub_stream_wire[1024];
static int  pub_stream_wire_len;
/* Length of the first write (the fixed header). Recorded so payload-byte counts
 * can skip it and stay independent of the header's encoded byte values. */
static int  pub_stream_hdr_len;

static int mock_net_write_accum(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (pub_stream_wire_len == 0) {
        pub_stream_hdr_len = buf_len; /* first write is the fixed header */
    }
    if (buf != NULL && buf_len > 0 &&
            pub_stream_wire_len + buf_len <= (int)sizeof(pub_stream_wire)) {
        XMEMCPY(pub_stream_wire + pub_stream_wire_len, buf, (size_t)buf_len);
        pub_stream_wire_len += buf_len;
    }
    return buf_len; /* accept the whole chunk */
}

TEST(publish_null_payload_rejected_before_write)
{
    MqttPublish publish;
    word32 buffer_len;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    test_net.write = mock_net_write_accum;

    for (buffer_len = 0; buffer_len <= 1; buffer_len++) {
        pub_stream_wire_len = 0;
        XMEMSET(&publish, 0, sizeof(publish));
        publish.qos = MQTT_QOS_0;
        publish.retain = 1;
        publish.topic_name = "t";
        publish.buffer_len = buffer_len;
        publish.total_len = 1;

        ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG,
            MqttClient_Publish(&test_client, &publish));
        ASSERT_EQ(0, pub_stream_wire_len);
    }
}

#ifndef WOLFMQTT_NONBLOCK
static int mock_net_fail_third_write(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    if (pub_stream_wire_len == 2 * TEST_TX_BUF_SIZE) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    return mock_net_write_accum(context, buf, buf_len, timeout_ms);
}

TEST(publish_blocking_buffer_position)
{
    MqttPublish publish;
    byte payload[PUB_MULTI_TOTAL_LEN];
    word32 failed_position;
    int payload_offset;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    pub_stream_wire_len = 0;
    test_net.write = mock_net_fail_third_write;

    for (i = 0; i < PUB_MULTI_TOTAL_LEN; i++) {
        payload[i] = (byte)(i % 251);
    }
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = payload;
    publish.buffer_len = PUB_MULTI_TOTAL_LEN;
    publish.total_len = PUB_MULTI_TOTAL_LEN;

    /* The first write includes the header. The second is all payload. */
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK,
        MqttClient_Publish(&test_client, &publish));
    ASSERT_EQ(2 * TEST_TX_BUF_SIZE, pub_stream_wire_len);
    ASSERT_EQ(pub_stream_hdr_len, TEST_TX_BUF_SIZE);
    failed_position = publish.buffer_pos;

    pub_stream_wire_len = 0;
    test_net.write = mock_net_write_accum;
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_Publish(&test_client, &publish));
    ASSERT_EQ(PUB_MULTI_TOTAL_LEN, publish.buffer_pos);

    payload_offset = pub_stream_wire_len - PUB_MULTI_TOTAL_LEN;
    ASSERT_TRUE(payload_offset > 0);
    ASSERT_EQ(2 * TEST_TX_BUF_SIZE - payload_offset, failed_position);
    ASSERT_TRUE(payload_offset < pub_stream_hdr_len);
    ASSERT_TRUE(pub_stream_hdr_len < pub_stream_wire_len);
    ASSERT_EQ(0, XMEMCMP(payload,
        pub_stream_wire + payload_offset, PUB_MULTI_TOTAL_LEN));
}
#endif

/* Fills up to buffer_len bytes per call, tracking the total already sent via
 * publish->buffer_pos, so a payload larger than the fill buffer drives multiple
 * callback invocations (the outer streaming loop). */
static int pub_multifill_cb(MqttPublish* publish)
{
    word32 remaining = publish->total_len - publish->buffer_pos;
    word32 n = (remaining < publish->buffer_len) ? remaining :
                publish->buffer_len;
    XMEMSET(publish->buffer, PUB_STREAM_FILL, (size_t)n);
    return (int)n;
}

static int pub_full_buffer_cb(MqttPublish* publish)
{
    XMEMSET(publish->buffer, PUB_STREAM_FILL, publish->buffer_len);
    return (int)publish->buffer_len;
}

/* Fills only the valid region of the callback buffer, leaving the guard bytes
 * that follow it untouched. */
static int pub_stream_cb(MqttPublish* publish)
{
    XMEMSET(publish->buffer, PUB_STREAM_FILL, PUB_STREAM_VALID_LEN);
    return PUB_STREAM_VALID_LEN;
}

/* The streaming-publish callback loop must copy only the bytes that
 * remain on the final chunk. Before the fix the last copy reused the clamped
 * tx_buf_len and read past publish->buffer, leaking adjacent memory onto the
 * wire and over-sending the payload. Drive a 300-byte payload through a 256-byte
 * tx buffer and assert none of the guard bytes past the payload reach the wire. */
TEST(publish_stream_cb_final_chunk_no_overrun)
{
    int rc, i, guard_seen = 0;
    MqttPublish publish;

    rc = test_init_client(); /* tx_buf_len = TEST_TX_BUF_SIZE (256) */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    pub_stream_wire_len = 0;
    XMEMSET(pub_stream_wire, 0, sizeof(pub_stream_wire));
    XMEMSET(pub_stream_backing, PUB_STREAM_GUARD, sizeof(pub_stream_backing));
    test_net.write = mock_net_write_accum;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = pub_stream_backing;
    publish.buffer_len = PUB_STREAM_VALID_LEN;
    publish.total_len = PUB_STREAM_VALID_LEN;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish, pub_stream_cb);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* No guard byte (past the declared payload) may have reached the wire. */
    for (i = 0; i < pub_stream_wire_len; i++) {
        if (pub_stream_wire[i] == PUB_STREAM_GUARD) {
            guard_seen = 1;
            break;
        }
    }
    ASSERT_FALSE(guard_seen);

    /* Exactly the declared payload was transported (the header is a handful of
     * bytes); the buggy path over-sent a full extra tx_buf chunk. */
    ASSERT_TRUE(pub_stream_wire_len <= PUB_STREAM_VALID_LEN + 16);
}

/* Multi-fill coverage: when total_len > buffer_len the callback is
 * invoked repeatedly, so the outer loop must advance buffer_pos by each fill and
 * recompute intBuf_cb_len per fill. Drive a 700-byte payload through a 300-byte
 * callback buffer and 256-byte tx buffer; assert the whole payload is
 * transported exactly once, with no guard bytes. */
TEST(publish_stream_cb_multifill_full_payload)
{
    int rc, i, fill_seen = 0, guard_seen = 0;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    pub_stream_wire_len = 0;
    pub_stream_hdr_len = 0;
    XMEMSET(pub_stream_wire, 0, sizeof(pub_stream_wire));
    XMEMSET(pub_stream_backing, PUB_STREAM_GUARD, sizeof(pub_stream_backing));
    test_net.write = mock_net_write_accum;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = pub_stream_backing;
    publish.buffer_len = PUB_STREAM_VALID_LEN; /* 300 bytes per callback fill */
    publish.total_len = PUB_MULTI_TOTAL_LEN;   /* 700 total -> 3 fills */

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 40 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish, pub_multifill_cb);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Skip the header bytes; count only the payload region. */
    for (i = pub_stream_hdr_len; i < pub_stream_wire_len; i++) {
        if (pub_stream_wire[i] == PUB_STREAM_FILL) fill_seen++;
        if (pub_stream_wire[i] == PUB_STREAM_GUARD) guard_seen++;
    }
    ASSERT_EQ(PUB_MULTI_TOTAL_LEN, fill_seen);
    ASSERT_EQ(0, guard_seen);
}

/* A callback may fill its whole buffer on every invocation. The library must
 * limit the final fill to the remaining declared payload length. */
TEST(publish_stream_cb_overreturn_clamped_to_total)
{
    int rc;
    int i;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    pub_stream_wire_len = 0;
    pub_stream_hdr_len = 0;
    XMEMSET(pub_stream_wire, 0, sizeof(pub_stream_wire));
    XMEMSET(pub_stream_backing, 0, sizeof(pub_stream_backing));
    test_net.write = mock_net_write_accum;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = pub_stream_backing;
    publish.buffer_len = PUB_STREAM_VALID_LEN;
    publish.total_len = PUB_MULTI_TOTAL_LEN;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 40 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish,
            pub_full_buffer_cb);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(PUB_MULTI_TOTAL_LEN,
        pub_stream_wire_len - pub_stream_hdr_len);
}

#ifdef WOLFMQTT_NONBLOCK
/* Forces exactly one partial (short) write on the first payload-sized chunk so
 * MqttPacket_Write returns MQTT_CODE_CONTINUE and the publish re-enters
 * mid-chunk. Each write's accepted bytes are appended to the wire capture. */
static int pub_resume_did_partial;
static int mock_net_write_resume(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    int n = buf_len;
    (void)context; (void)timeout_ms;
    if (!pub_resume_did_partial && buf_len >= 64) {
        n = 100; /* accept only part of the first chunk -> CONTINUE */
        pub_resume_did_partial = 1;
    }
    if (pub_stream_wire_len == 0) {
        pub_stream_hdr_len = n; /* first write is the fixed header */
    }
    if (buf != NULL && n > 0 &&
            pub_stream_wire_len + n <= (int)sizeof(pub_stream_wire)) {
        XMEMCPY(pub_stream_wire + pub_stream_wire_len, buf, (size_t)n);
        pub_stream_wire_len += n;
    }
    return n;
}

/* Non-blocking resume: when the transport partially accepts a chunk the
 * streaming publish re-enters mid-fill. The callback fill length must survive
 * that re-entry (via publish->intBuf_cb_len); otherwise the resumed loop drops
 * the payload tail and re-sends the head, over-sending and desyncing framing.
 * Assert exactly the declared payload (all fill bytes, no guard bytes) reaches
 * the wire. */
TEST(publish_stream_cb_nonblock_resume_no_tail_drop)
{
    int rc, i, fill_seen = 0, guard_seen = 0;
    MqttPublish publish;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    pub_stream_wire_len = 0;
    pub_stream_hdr_len = 0;
    pub_resume_did_partial = 0;
    XMEMSET(pub_stream_wire, 0, sizeof(pub_stream_wire));
    XMEMSET(pub_stream_backing, PUB_STREAM_GUARD, sizeof(pub_stream_backing));
    test_net.write = mock_net_write_resume;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = pub_stream_backing;
    publish.buffer_len = PUB_STREAM_VALID_LEN;
    publish.total_len = PUB_STREAM_VALID_LEN;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 40 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_ex(&test_client, &publish, pub_stream_cb);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Skip the header bytes; count only the payload region. */
    for (i = pub_stream_hdr_len; i < pub_stream_wire_len; i++) {
        if (pub_stream_wire[i] == PUB_STREAM_FILL) fill_seen++;
        if (pub_stream_wire[i] == PUB_STREAM_GUARD) guard_seen++;
    }
    /* Exactly the declared payload, transported once, with no guard bytes. */
    ASSERT_EQ(PUB_STREAM_VALID_LEN, fill_seen);
    ASSERT_EQ(0, guard_seen);
}
#endif /* WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
static int g_nb_wire_len;

static int mock_net_write_count(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    if (buf_len > 0) {
        g_nb_wire_len += buf_len;
    }
    return buf_len;
}

/* A nonblocking, non-callback PUBLISH whose buffer_len is the buffer capacity
 * (larger than total_len) is complete once total_len payload bytes are sent,
 * the length its Remaining Length was encoded from (MQTT 3.1.1 section
 * 2.2.3). It must then report success and release the writer, not return
 * MQTT_CODE_PUB_CONTINUE. Wire: 0x30, VBI 0xDB 0x04 (603), Topic "t", 600
 * payload bytes. */
TEST(publish_nonblock_buffer_len_above_total_len_completes)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[800];

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_count;
    test_net.read = mock_net_read;
    g_nb_wire_len = 0;

    XMEMSET(payload, 'F', sizeof(payload));
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = payload;
    publish.total_len = 600;
    publish.buffer_len = (word32)sizeof(payload);

    rc = MQTT_CODE_PUB_CONTINUE;
    for (i = 0; i < 20 && (rc == MQTT_CODE_CONTINUE ||
            rc == MQTT_CODE_PUB_CONTINUE); i++) {
        rc = MqttClient_Publish(&test_client, &publish);
        if (g_nb_wire_len == 1 + 2 + 603) {
            break;
        }
    }
    ASSERT_EQ(1 + 2 + 603, g_nb_wire_len);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, test_client.write.isActive);
}
#endif /* WOLFMQTT_NONBLOCK */

#ifndef WOLFMQTT_NONBLOCK
static int g_count_wire_len;
static int g_count_wire_guard;

/* Accepts every write, counting the bytes and any 'G' guard bytes. */
static int mock_net_write_count_guard(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    int i;
    (void)context; (void)timeout_ms;
    if (buf != NULL && buf_len > 0) {
        g_count_wire_len += buf_len;
        for (i = 0; i < buf_len; i++) {
            if (buf[i] == 'G') {
                g_count_wire_guard++;
            }
        }
    }
    return buf_len;
}

/* MQTT 3.1.1 section 2.2.3: the bytes after the fixed header must equal the
 * Remaining Length. A blocking, non-callback PUBLISH whose buffer_len is the
 * buffer capacity (larger than total_len) must send only total_len payload
 * bytes. Wire: 0x30, Remaining Length 603 (VBI 0xDB 0x04), Topic "t", then
 * 600 payload bytes; the 200 'G' bytes past total_len must never be sent. */
TEST(publish_blocking_buffer_len_above_total_len_sends_total_len)
{
    int rc;
    MqttPublish publish;
    static byte payload[800];

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_count_guard;
    test_net.read = mock_net_read;
    g_count_wire_len = 0;
    g_count_wire_guard = 0;

    XMEMSET(payload, 'F', 600);
    XMEMSET(&payload[600], 'G', 200);
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = payload;
    publish.total_len = 600;
    publish.buffer_len = (word32)sizeof(payload);

    rc = MqttClient_Publish(&test_client, &publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1 + 2 + 603, g_count_wire_len);
    ASSERT_EQ(0, g_count_wire_guard);
}
#endif /* !WOLFMQTT_NONBLOCK */

static byte g_connect_wire[512];
static int  g_connect_wire_len;

static int mock_net_write_capture(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf != NULL && buf_len > 0 &&
            g_connect_wire_len + buf_len <= (int)sizeof(g_connect_wire)) {
        XMEMCPY(g_connect_wire + g_connect_wire_len, buf, (size_t)buf_len);
        g_connect_wire_len += buf_len;
    }
    return buf_len; /* accept the whole chunk */
}

/* A PUBLISH whose fixed and variable header exactly fill tx_buf leaves no room
 * for payload in the first write. The whole payload must then follow in later
 * writes instead of the client issuing an empty write after the header. */
TEST(publish_header_fills_tx_buf_sends_payload)
{
    int rc;
    int i;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* CONNACK v3.1.1: type=0x20, remain=2, flags=0x00, return_code=0x00. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };
    /* MQTT 3.1.1 section 3.3: PUBLISH QoS 0, Remaining Length 8, Topic Name
     * "t" (length 1), no Packet Identifier, payload "hello". */
    static const byte expected[] = {
        0x30, 0x08, 0x00, 0x01, 't', 'h', 'e', 'l', 'l', 'o'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Fixed header (2) plus Topic Name (3) exactly fill tx_buf */
    test_client.tx_buf_len = 5;
    test_net.write = mock_net_write_capture;
    g_connect_wire_len = 0;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && (rc == MQTT_CODE_CONTINUE ||
            rc == MQTT_CODE_PUB_CONTINUE); i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    test_client.tx_buf_len = TEST_TX_BUF_SIZE;

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(expected), g_connect_wire_len);
    ASSERT_EQ(0, XMEMCMP(expected, g_connect_wire, sizeof(expected)));
}

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_THREAD_ID_T)
/* WaitType stops a read twice. The repeat, after the first released lockRecv,
 * must not reset the read state of a reader that has since taken it, or that
 * reader would no longer be known to own lockRecv. */
TEST(read_stop_repeat_keeps_new_reader_state)
{
    MqttMsgStat first;
    MqttMsgStat second;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    XMEMSET(&first, 0, sizeof(first));
    XMEMSET(&second, 0, sizeof(second));

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttReadStart(&test_client, &first));
    MqttReadStop(&test_client, &first);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttReadStart(&test_client, &second));
    MqttReadStop(&test_client, &first);

    ASSERT_EQ(1, test_client.read.isActive);
    ASSERT_EQ(1, test_client.read_owner_valid);
    ASSERT_EQ(1, second.isReadActive);
    MqttReadStop(&test_client, &second);
    ASSERT_EQ(0, test_client.read.isActive);
    ASSERT_EQ(0, test_client.read_owner_valid);
}
#endif

#if defined(WOLFMQTT_V5) && WOLFMQTT_MAX_QOS >= 1
/* Drives one QoS>0 publish to completion against the canned-response mock and
 * returns the final MqttClient_Publish result. The caller stages the broker's
 * PUBACK/PUBCOMP (plus any intermediate PUBREC for QoS 2) in g_canned_buf. */
static int run_publish_with_canned_resp(MqttPublish* publish,
    const byte* resp, int resp_len, byte proto_level)
{
    int rc;
    int i;

    rc = test_init_client();
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    test_client_connect_sent();
    test_client.protocol_level = proto_level;

    g_pubrel_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, resp, (size_t)resp_len);
    g_canned_len = resp_len;
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, publish);
    }
    return rc;
}

/* A v5 broker can ACK a QoS 1 PUBLISH at the protocol layer yet still reject
 * the message with a PUBACK reason code >= 0x80 (ACL deny, quota, invalid
 * topic/payload). MqttClient_Publish must surface that as
 * MQTT_CODE_ERROR_PUBLISH_REJECTED rather than MQTT_CODE_SUCCESS, else the
 * application proceeds as if the message was delivered. This pins the
 * detection that the publish path previously lacked (known issue 3626). */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_v5_broker_rejection_returns_publish_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBACK: type=0x40, remain=3, packet_id=7, reason=0x87 NOT_AUTHORIZED */
    static const byte puback[] = { 0x40, 0x03, 0x00, 0x07, 0x87 };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 7;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, puback, (int)sizeof(puback),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);

    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);
    ASSERT_EQ(MQTT_REASON_NOT_AUTHORIZED, publish.resp.reason_code);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* A v5 PUBACK with reason code Success (0x00) means the broker accepted the
 * message; MqttClient_Publish must still return success and not false-trip the
 * new rejection check. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_v5_success_returns_success)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBACK: type=0x40, remain=3, packet_id=8, reason=0x00 Success */
    static const byte puback[] = { 0x40, 0x03, 0x00, 0x08, 0x00 };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 8;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, puback, (int)sizeof(puback),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_REASON_SUCCESS, publish.resp.reason_code);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* Not every non-zero v5 reason code is a rejection: the high bit distinguishes
 * error (>= 0x80) from success-class codes. A broker legitimately returns
 * 0x10 No matching subscribers for a QoS 1 PUBLISH that matched no
 * subscriptions, and the message WAS accepted. The check uses
 * (reason_code & 0x80) precisely so 0x10 stays a success; this pins that
 * boundary against a regression to e.g. (reason_code != 0). */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_qos1_v5_no_matching_subscribers_returns_success)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBACK: type=0x40, remain=3, packet_id=12, reason=0x10 No match sub */
    static const byte puback[] = { 0x40, 0x03, 0x00, 0x0C, 0x10 };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 12;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, puback, (int)sizeof(puback),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_REASON_NO_MATCH_SUB, publish.resp.reason_code);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

#if WOLFMQTT_MAX_QOS >= 2
/* A QoS-capped build refuses a QoS 2 publish before it reaches the wire, so
 * every test below that drives a QoS 2 handshake is capped to match. */

/* QoS 2 completes the PUBLISH -> PUBREC -> PUBREL -> PUBCOMP handshake. A v5
 * broker can reject at the PUBCOMP with a reason code >= 0x80 (e.g. 0x92
 * Packet Identifier not found); MqttClient_Publish must surface that as
 * MQTT_CODE_ERROR_PUBLISH_REJECTED. The mock serves a success PUBREC followed
 * by the failing PUBCOMP, and accepts the client's PUBREL. */
TEST(publish_qos2_v5_broker_rejection_returns_publish_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* PUBREC (success, no reason byte): type=0x50, remain=2, packet_id=9.
     * PUBCOMP (reject): type=0x70, remain=3, packet_id=9, reason=0x92. */
    static const byte resp[] = {
        0x50, 0x02, 0x00, 0x09,
        0x70, 0x03, 0x00, 0x09, 0x92
    };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 9;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, resp, (int)sizeof(resp),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);

    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);
    ASSERT_EQ(MQTT_REASON_PACKET_ID_NOT_FOUND, publish.resp.reason_code);
    /* The PUBREC succeeded, so the handshake must have advanced to PUBREL
     * before the PUBCOMP rejection arrived. */
    ASSERT_TRUE(g_pubrel_written);
}

/* QoS 2 full happy path: success PUBREC -> PUBREL -> success PUBCOMP must
 * return MQTT_CODE_SUCCESS. The post-wait rejection check now runs for every
 * v5 QoS 2 publish, so this pins that a terminal success PUBCOMP is not
 * false-tripped and that the handshake emits a PUBREL. */
TEST(publish_qos2_v5_success_returns_success)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* PUBREC success (no reason byte): type=0x50, remain=2, packet_id=14.
     * PUBCOMP success (no reason byte): type=0x70, remain=2, packet_id=14. */
    static const byte resp[] = {
        0x50, 0x02, 0x00, 0x0E,
        0x70, 0x02, 0x00, 0x0E
    };
    static const byte success_pubrel[] = { 0x62, 0x02, 0x00, 0x0E };
    static const byte stray_pubrec[] = { 0x50, 0x02, 0x00, 0x0E };
    static const byte unknown_pubrel[] = {
        0x62, 0x03, 0x00, 0x0E, MQTT_REASON_PACKET_ID_NOT_FOUND
    };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 14;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, resp, (int)sizeof(resp),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_REASON_SUCCESS, publish.resp.reason_code);
    ASSERT_TRUE(g_pubrel_written);
    ASSERT_EQ((int)sizeof(success_pubrel), connect_mock_xfer);
    ASSERT_MEM_EQ(success_pubrel, connect_mock_sent, sizeof(success_pubrel));

    /* The matching PUBCOMP completed the tracked flow. Repeating its PUBREC
     * through the generic receive path must now report the ID as unknown. */
    XMEMCPY(g_canned_buf, stray_pubrec, sizeof(stray_pubrec));
    g_canned_len = (int)sizeof(stray_pubrec);
    g_canned_pos = 0;
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(unknown_pubrel), connect_mock_xfer);
    ASSERT_MEM_EQ(unknown_pubrel, connect_mock_sent, sizeof(unknown_pubrel));
}

/* The primary QoS 2 rejection point is the PUBREC: a v5 broker reports
 * authorization/quota/topic/payload failures there with a reason code >= 0x80.
 * Per [MQTT-4.3.3] the sender must not send PUBREL and the exchange is
 * complete, so MqttClient_Publish must return MQTT_CODE_ERROR_PUBLISH_REJECTED
 * directly from the PUBREC rather than emitting an illegal PUBREL and blocking
 * for a PUBCOMP that never arrives. The mock serves only the failing PUBREC. */
TEST(publish_qos2_v5_pubrec_rejection_returns_publish_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBREC: type=0x50, remain=3, packet_id=11, reason=0x87 NOT_AUTHORIZED */
    static const byte pubrec[] = { 0x50, 0x03, 0x00, 0x0B, 0x87 };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 11;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, pubrec, (int)sizeof(pubrec),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);

    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);
    ASSERT_EQ(MQTT_REASON_NOT_AUTHORIZED, publish.resp.reason_code);
    /* Per [MQTT-4.3.3] a PUBREC reason code >= 0x80 ends the exchange: the
     * client must NOT emit a PUBREL. Directly pin that no PUBREL was written. */
    ASSERT_FALSE(g_pubrel_written);
}

/* [MQTT-2.3.1-3] A Packet Identifier is available for reuse once the exchange
 * it belongs to is complete. A rejecting PUBREC completes the QoS 2 exchange
 * ([MQTT-4.3.3]: no PUBREL, no PUBCOMP), so the identifier must be released
 * there. Left reserved, the next legitimate PUBLISH reusing it is refused with
 * MQTT_CODE_ERROR_PACKET_ID. */
TEST(publish_qos2_v5_pubrec_reject_frees_packet_id)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBREC: type=0x50, remain=3, packet_id=11, reason=0x87. */
    static const byte pubrec[] = { 0x50, 0x03, 0x00, 0x0B, 0x87 };
    /* v5 PUBACK for the second (QoS 1) publish reusing the same id. */
    static const byte puback[] = { 0x40, 0x03, 0x00, 0x0B, 0x00 };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 11;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, pubrec, (int)sizeof(pubrec),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);
    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);

    /* Same identifier, new message: the rejected exchange is over, so this
     * must be accepted rather than refused as still in flight. */
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 11;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

#ifndef WOLFMQTT_NO_SESSION_REPLAY
/* The server explicitly rejected the message, so it is no longer Session state
 * [MQTT-4.4.0-1] asks to be re-sent. Replaying it would push a PUBLISH with
 * DUP=1 that the broker already refused. */
TEST(publish_qos2_v5_pubrec_reject_not_replayed_on_reconnect)
{
    int rc;
    MqttConnect connect;
    MqttPublish publish;
    static byte payload[] = "hello";
    static const byte pubrec[] = { 0x50, 0x03, 0x00, 0x0B, 0x87 };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 11;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = run_publish_with_canned_resp(&publish, pubrec, (int)sizeof(pubrec),
        MQTT_CONNECT_PROTOCOL_LEVEL_5);
    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    replay_mock_reset();
    rc = run_reconnect_with(&connect, 1, replay_mock_write);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_replay_frames); /* the CONNECT only */
    ASSERT_EQ(MQTT_PACKET_TYPE_CONNECT, g_replay_types[0]);
}
#endif /* !WOLFMQTT_NO_SESSION_REPLAY */

/* [MQTT-4.9] A PUBREC rejection (reason >= 0x80) ends the QoS 2 exchange and
 * frees the reserved Receive Maximum unit. MqttPublishMsg must credit it back
 * on this path, which surfaces as PUBLISH_REJECTED rather than SUCCESS; without
 * that credit a non-multithread build leaks one unit per rejection. */
TEST(publish_qos2_v5_pubrec_reject_restores_receive_max)
{
    int rc;
    int i;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBREC: type=0x50, remain=3, packet_id=15 (0x0F), reason=0x87. */
    static const byte pubrec[] = { 0x50, 0x03, 0x00, 0x0F, 0x87 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 15;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish(&test_client, &publish);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);
    /* The reserved unit was credited back, not leaked. */
    ASSERT_EQ(1, test_client.server_recv_max);
}

/* [MQTT-4.3.3-10] A session the server resumes (Clean Start = 0 answered with
 * Session Present = 1) keeps its inbound QoS 2 dedup state across reconnect, so
 * a server retransmit still awaiting PUBREL is not delivered to the application
 * a second time. */
/* Drive one CONNECT to completion against a canned CONNACK carrying the given
 * Session Present bit, so a test can establish which ClientId owns the
 * client's Session state before manipulating it. */
static int run_connect_client_id(MqttConnect* connect, const char* client_id,
    int session_present)
{
    int rc;
    int i;
    byte connack[4];

    connack[0] = 0x20;
    connack[1] = 0x02;
    connack[2] = (byte)(session_present ? 0x01 : 0x00);
    connack[3] = 0x00;

    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(connect, 0, sizeof(*connect));
    connect->keep_alive_sec = 60;
    connect->clean_session = (byte)(session_present ? 0 : 1);
    connect->client_id = client_id;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, connect);
    }
    return rc;
}

TEST(connect_clean0_preserves_qos2_dedup)
{
    int rc;
    int i;
    MqttConnect connect;
    /* v3.1.1 CONNACK: Session Present = 1 (resume), accepted. */
    static const byte connack[] = { 0x20, 0x02, 0x01, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;

    /* First connection under this ClientId, so the dedup table below belongs
     * to the Session the reconnect resumes [MQTT-3.1.3-2]. */
    rc = run_connect_client_id(&connect, "test_client", 0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* That connection left an inbound QoS 2 id awaiting PUBREL. */
    test_client.recv_qos2_pending[0] = 9;

    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(9, test_client.recv_qos2_pending[0]);
}

/* [MQTT-3.1.3-2] the ClientId identifies the Session state. Reusing one
 * MqttClient object under a new ClientId must not let the previous Session's
 * pending QoS 2 ids suppress delivery for the new one, even when the server
 * answers Session Present = 1 for the new ClientId. */
TEST(connect_clientid_change_clears_qos2_dedup)
{
    int rc;
    int i;
    MqttConnect connect;
    /* v3.1.1 CONNACK: Session Present = 1 (resume), accepted. */
    static const byte connack[] = { 0x20, 0x02, 0x01, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect;

    rc = run_connect_client_id(&connect, "client_A", 0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_NetDisconnect(&test_client));

    /* Session state left behind by ClientId "client_A". */
    test_client.recv_qos2_pending[0] = 9;

    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "client_B";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, test_client.recv_qos2_pending[0]);
}

/* Clean Start = 1 clears the inbound QoS 2 dedup state, since packet ids
 * restart for a fresh session. */
TEST(connect_clean1_clears_qos2_dedup)
{
    int rc;
    int i;
    MqttConnect connect;
    /* v3.1.1 CONNACK: Session Present = 0, accepted. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    test_client.recv_qos2_pending[0] = 9;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, test_client.recv_qos2_pending[0]);
}

/* The server, not the client, decides whether a session resumes. A Clean Start
 * = 0 request answered with Session Present = 0 is a fresh session, so stale
 * inbound QoS 2 dedup state must be dropped; otherwise it would suppress a new
 * PUBLISH that reuses one of those packet ids [MQTT-4.3.3-10]. */
TEST(connect_resume_declined_clears_qos2_dedup)
{
    int rc;
    int i;
    MqttConnect connect;
    /* v3.1.1 CONNACK: Session Present = 0 (server declined resume), accepted. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
    /* A prior connection left an inbound QoS 2 id awaiting PUBREL. */
    test_client.recv_qos2_pending[0] = 9;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 0;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, test_client.recv_qos2_pending[0]);
}

/* Point *props at the property block of the captured v5 CONNECT and return its
 * length, or -1 if the frame is truncated. Layout: type byte, Remaining Length
 * (VBI), 10-byte variable header ("MQTT" + level + flags + keep alive), then
 * the Property Length (VBI) and the properties themselves. */
static int connect_wire_props(const byte* wire, int len, const byte** props)
{
    int pos = 1; /* past the fixed header type byte */
    int prop_len = 0;
    int shift = 0;

    while (pos < len && (wire[pos] & 0x80)) {
        pos++;
    }
    pos++;     /* final Remaining Length byte */
    pos += 10; /* v5 variable header */
    while (pos < len) {
        prop_len |= (int)(wire[pos] & 0x7F) << shift;
        shift += 7;
        if (!(wire[pos] & 0x80)) {
            pos++;
            break;
        }
        pos++;
    }
    if (pos > len || prop_len > len - pos) {
        return -1;
    }
    *props = wire + pos;
    return prop_len;
}


/* [MQTT-3.3.4] The inbound QoS 2 dedup table holds MQTT_MAX_RECV_QOS2 packet
 * ids; without an advertised Receive Maximum a server may keep more QoS 2
 * PUBLISHes un-PUBRELed than fit, and the ids that go untracked lose duplicate
 * suppression [MQTT-4.3.3-10]. A v5 CONNECT must therefore carry Receive
 * Maximum (0x21) set to the table size. */
TEST(connect_v5_advertises_receive_max)
{
    int rc;
    int i;
    int prop_len;
    const byte* props = NULL;
    MqttConnect connect;
    /* v5 CONNACK: accepted, Session Present = 0, no properties. */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    g_connect_wire_len = 0;
    test_net.write = mock_net_write_capture;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Receive Maximum is the only property, so the block is exactly the
     * identifier plus its two-byte value. */
    prop_len = connect_wire_props(g_connect_wire, g_connect_wire_len, &props);
    ASSERT_EQ(3, prop_len);
    ASSERT_EQ(MQTT_PROP_RECEIVE_MAX, props[0]);
    ASSERT_EQ((MQTT_MAX_RECV_QOS2 >> 8) & 0xFF, props[1]);
    ASSERT_EQ(MQTT_MAX_RECV_QOS2 & 0xFF, props[2]);

    /* The client added no property to the caller's list. */
    ASSERT_NULL(connect.props);
}

/* An application that set its own Receive Maximum keeps it: the client must not
 * override the explicit choice, nor emit the property twice, nor leave its own
 * node linked into the caller's list once the CONNECT is encoded. */
TEST(connect_v5_app_receive_max_preserved)
{
    int rc;
    int i;
    int prop_len;
    const byte* props = NULL;
    MqttConnect connect;
    MqttProp app_prop;
    /* v5 CONNACK: accepted, Session Present = 0, no properties. */
    static const byte connack[] = { 0x20, 0x03, 0x00, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    g_connect_wire_len = 0;
    test_net.write = mock_net_write_capture;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&app_prop, 0, sizeof(app_prop));
    app_prop.type = MQTT_PROP_RECEIVE_MAX;
    app_prop.data_short = 5;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";
    connect.props = &app_prop;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Still a single Receive Maximum, carrying the application's value. */
    prop_len = connect_wire_props(g_connect_wire, g_connect_wire_len, &props);
    ASSERT_EQ(3, prop_len);
    ASSERT_EQ(MQTT_PROP_RECEIVE_MAX, props[0]);
    ASSERT_EQ(0, props[1]);
    ASSERT_EQ(5, props[2]);

    /* The caller's list is exactly as it was handed in. */
    ASSERT_TRUE(connect.props == &app_prop);
    ASSERT_NULL(app_prop.next);
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* A v3.1.1 PUBACK carries no reason code, so the rejection check must not run
 * for protocol level < 5. Pre-seed resp.reason_code with a failure byte to
 * prove the protocol_level guard prevents a stale value from being misread as
 * a broker rejection. */
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_v311_ack_not_misread_as_rejected)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";
    /* v3.1.1 PUBACK: type=0x40, remain=2, packet_id=10 (no reason code). */
    static const byte puback[] = { 0x40, 0x02, 0x00, 0x0A };

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 10;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;
    /* Stale failure byte that must be ignored for a v3.1.1 ACK. */
    publish.resp.reason_code = MQTT_REASON_NOT_AUTHORIZED;

    rc = run_publish_with_canned_resp(&publish, puback, (int)sizeof(puback),
        MQTT_CONNECT_PROTOCOL_LEVEL_4);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    WOLFMQTT_MAX_QOS >= 2
/* Pins the documented WOLFMQTT_MULTITHREAD divergence for a QoS 2 PUBREC
 * rejection. A write-only publish registers a pending response for the PUBCOMP
 * and returns without reading; a separate "reading thread" (simulated here by
 * MqttClient_WaitMessage) then processes the rejecting PUBREC. Expected, per
 * the code comment in MqttClient_HandlePacket and the ChangeLog:
 *   - the reading thread receives MQTT_CODE_ERROR_PUBLISH_REJECTED directly;
 *   - no PUBREL is emitted ([MQTT-4.3.3]);
 *   - the PUBREC reason code is decoded into the shared client->msg object, not
 *     the publisher's MqttPublish, because RespList_Find matches PUBREC against
 *     the PUBCOMP-keyed pendResp and finds nothing — so the publisher's
 *     publish.resp is left untouched and it must rely on the reader to observe
 *     the rejection. This test locks that behavior so a future change can't
 *     silently alter it. */
TEST(publish_qos2_v5_pubrec_rejection_multithread_reader)
{
    int rc;
    int i;
    /* static so the registered pendResp does not point into freed stack after
     * the call returns (the client is zeroed by setup() before the next test;
     * MqttClient_DeInit does not walk the pending-response list). */
    static MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBREC: type=0x50, remain=3, packet_id=13, reason=0x87 NOT_AUTHORIZED */
    static const byte pubrec[] = { 0x50, 0x03, 0x00, 0x0D, 0x87 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    g_pubrel_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;

    /* Write-only QoS 2 publish: sends PUBLISH, registers the PUBCOMP pending
     * response, returns CONTINUE without reading (response is another thread's
     * job). */
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 13;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* Reading thread processes the rejecting PUBREC. */
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);
    ASSERT_FALSE(g_pubrel_written);
    /* The publisher's own struct is NOT updated on this path. */
    ASSERT_EQ(MQTT_REASON_SUCCESS, publish.resp.reason_code);
}

/* A reader thread must recognize the PUBCOMP-keyed pending entry as the
 * outbound state for an intermediate PUBREC, then stop recognizing it after
 * the matching PUBCOMP completes and the publisher consumes that response. */
TEST(publish_qos2_v5_pubrec_state_multithread_reader)
{
    int rc;
    int i;
    static MqttPublish publish;
    static byte payload[] = "hello";
    static const byte pubrec[] = { 0x50, 0x02, 0x00, 0x0F };
    static const byte pubcomp[] = { 0x70, 0x02, 0x00, 0x0F };
    static const byte success_pubrel[] = { 0x62, 0x02, 0x00, 0x0F };
    static const byte unknown_pubrel[] = {
        0x62, 0x03, 0x00, 0x0F, MQTT_REASON_PACKET_ID_NOT_FOUND
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 15;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;
    connect_mock_xfer = 0;
    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ((int)sizeof(success_pubrel), connect_mock_xfer);
    ASSERT_MEM_EQ(success_pubrel, connect_mock_sent, sizeof(success_pubrel));

    XMEMCPY(g_canned_buf, pubcomp, sizeof(pubcomp));
    g_canned_len = (int)sizeof(pubcomp);
    g_canned_pos = 0;
    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ((int)sizeof(pubcomp), g_canned_pos);

    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NULL(test_client.firstPendResp);

    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));
    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(unknown_pubrel), connect_mock_xfer);
    ASSERT_MEM_EQ(unknown_pubrel, connect_mock_sent, sizeof(unknown_pubrel));
}
#endif /* WOLFMQTT_MULTITHREAD && WOLFMQTT_NONBLOCK && WOLFMQTT_MAX_QOS >= 2 */

#ifdef WOLFMQTT_MULTITHREAD
/* The write-only Receive Maximum lifecycle (reserve, enforce, release) is
 * exercised only where the ack is tracked to completion: a non-blocking
 * multithread build. A blocking multithread write-only reports success while
 * abandoning the ack, so it does not reserve (see MqttPublishMsg). */
#ifdef WOLFMQTT_NONBLOCK
/* [MQTT-3.3.4-9] Receive Maximum bounds unacknowledged QoS>0 PUBLISH packets,
 * and MqttClient_Publish_WriteOnly must honor it like any other publish. With
 * the quota exhausted, a write-only QoS 1 publish must be refused before
 * anything reaches the wire rather than slipping through unreserved. */
TEST(publish_writeonly_v5_receive_max_quota_exhausted_rejects)
{
    int rc;
    MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 0; /* quota exhausted */

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);

    ASSERT_EQ(MQTT_CODE_ERROR_SERVER_PROP, rc);
    ASSERT_EQ(0, g_frames_written);
}

/* A write-only QoS 1 publish reserves a Receive Maximum unit; when a reading
 * thread later processes the PUBACK, the unit must be credited back so the
 * reservation does not leak and permanently shrink the quota. */
TEST(publish_writeonly_v5_receive_max_released_on_puback)
{
    int rc;
    int i;
    /* static so the registered pendResp does not point into freed stack. */
    static MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBACK: type=0x40, remain=3, packet_id=21 (0x15), reason=0x00. */
    static const byte puback[] = { 0x40, 0x03, 0x00, 0x15, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 21;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    /* Drive the write-only publish to completion. It returns CONTINUE under
     * WOLFMQTT_NONBLOCK and SUCCESS in a blocking MT build; either way the unit
     * is reserved and outstanding until the reader processes the ack. */
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
#ifdef WOLFMQTT_NONBLOCK
    /* Under NONBLOCK the unit stays reserved until the reader acks it; a
     * blocking multithread build releases it at the give-up point instead. */
    ASSERT_EQ(0, test_client.server_recv_max);
#endif

    /* Reading thread processes the PUBACK. */
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    /* The reserved unit was credited back rather than leaked. */
    ASSERT_EQ(1, test_client.server_recv_max);
}

#if WOLFMQTT_MAX_QOS >= 2
/* A write-only QoS 2 publish reserves a unit; a broker rejection at the PUBREC
 * stage (reason >= 0x80) ends the exchange with no PUBCOMP, so the unit must
 * still be credited back rather than leaked. */
TEST(publish_writeonly_v5_receive_max_released_on_pubrec_reject)
{
    int rc;
    int i;
    static MqttPublish publish;
    static byte payload[] = "hello";
    /* v5 PUBREC: type=0x50, remain=3, packet_id=22 (0x16), reason=0x97. */
    static const byte pubrec[] = { 0x50, 0x03, 0x00, 0x16, 0x97 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_2;
    publish.packet_id = 22;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
#ifdef WOLFMQTT_NONBLOCK
    /* Under NONBLOCK the unit stays reserved until the reader acks it; a
     * blocking multithread build releases it at the give-up point instead. */
    ASSERT_EQ(0, test_client.server_recv_max);
#endif

    /* Reading thread processes the rejecting PUBREC. */
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    /* The reserved unit was credited back despite the rejection. */
    ASSERT_EQ(1, test_client.server_recv_max);
#ifdef WOLFMQTT_NONBLOCK
    /* Under NONBLOCK the write-only pending response is left for the reader, so
     * it must be completed with the rejection (so a poll observes it instead of
     * spinning) and its quota back-reference cleared. In a blocking build the
     * give-up path already removed it, so there is nothing left to inspect. */
    ASSERT_NOT_NULL(test_client.firstPendResp);
    ASSERT_TRUE(test_client.firstPendResp->packetDone);
    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED,
        test_client.firstPendResp->packet_ret);
    ASSERT_NULL(test_client.firstPendResp->recvQuotaStat);

    /* The documented contract, exercised through the public API rather than the
     * internal node: the publisher's next poll must return the rejection, not
     * another MQTT_CODE_CONTINUE. */
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_PUBLISH_REJECTED, rc);
#endif
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */
#endif /* WOLFMQTT_NONBLOCK */

#ifndef WOLFMQTT_NONBLOCK
/* In a multithread build without NONBLOCK, MqttClient_Publish_WriteOnly reports
 * SUCCESS while the ack is still outstanding. The caller may then free its
 * MqttPublish (here on the stack), so no pending response may still reference
 * it. Because the ack cannot be tracked to completion in this build, no
 * Receive Maximum unit is reserved for it, so none can be orphaned. */
TEST(publish_writeonly_v5_no_dangling_pendresp_on_success)
{
    int rc;
    MqttPublish publish; /* automatic storage: must not stay referenced */
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 23;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* No dangling reference to the soon-freed stack object. */
    ASSERT_NULL(test_client.firstPendResp);
    /* No unit was reserved, so the quota is untouched. */
    ASSERT_EQ(1, test_client.server_recv_max);
}

#if defined(WOLFMQTT_PROPERTY_CB) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
/* A reader thread that matches a PUBACK to a write-only publish decodes into
 * that publish object outside lockClient. The publisher must not return, and so
 * let its caller free the object, until that reader is done with it. The v5
 * property callback runs inside the decode, so it parks the reader there. */
typedef struct WriteOnlyAckRaceCtx {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    MqttPublish publish;
    int ack_pos;
    int published;
    int in_decode;
    int publish_returned;
    int returned_during_decode;
    int sync_error;
    int publish_rc;
    int acks;          /* copies of g_race_puback to serve */
    int prop_calls;
    int next_read;     /* reader entered the read after the acks */
    int returned_during_next_read;
    int reader_done;
} WriteOnlyAckRaceCtx;

/* PUBACK, MQTT 5.0 section 3.4: Packet Identifier 23, Reason Code 0x00 and a
 * Reason String property (0x1F) "ok" so the property callback runs. */
static const byte g_race_puback[] = {
    0x40, 0x09,             /* PUBACK, Remaining Length 9 */
    0x00, 0x17,             /* Packet Identifier 23 */
    0x00,                   /* Reason Code: Success */
    0x05,                   /* Property Length 5 */
    0x1F, 0x00, 0x02,       /* Reason String, length 2 */
    'o', 'k'
};

/* Wait on the race condition variable until *flag is set or one second
 * passes. Called with race->mutex held. */
static void writeonly_ack_race_wait(WriteOnlyAckRaceCtx* race,
    const int* flag)
{
    struct timespec deadline;
    int wait_rc = 0;

    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
        race->sync_error = 1;
        return;
    }
    deadline.tv_sec++;
    while (*flag == 0 && wait_rc == 0) {
        wait_rc = pthread_cond_timedwait(&race->cond, &race->mutex,
            &deadline);
    }
    if (wait_rc != 0 && wait_rc != ETIMEDOUT) {
        race->sync_error = 1;
    }
}

/* Holds the PUBLISH write until the reader is inside the PUBACK decode, so the
 * publisher checks its pending response at the worst moment. */
static int mock_net_write_writeonly_ack_race(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)context;

    (void)timeout_ms;
    if (buf_len > 0 && (buf[0] >> 4) == MQTT_PACKET_TYPE_PUBLISH) {
        if (pthread_mutex_lock(&race->mutex) != 0) {
            race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
        race->published = 1;
        if (pthread_cond_broadcast(&race->cond) != 0) {
            race->sync_error = 1;
        }
        writeonly_ack_race_wait(race, &race->in_decode);
        if (race->in_decode == 0) {
            race->sync_error = 1;
        }
        if (pthread_mutex_unlock(&race->mutex) != 0) {
            race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
    }
    return buf_len;
}

/* Serves the PUBACK once the PUBLISH is out, then reports an idle timeout. */
static int mock_net_read_writeonly_ack_race(void *context, byte* buf,
    int buf_len, int timeout_ms)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)context;
    int n;

    (void)timeout_ms;
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    writeonly_ack_race_wait(race, &race->published);
    n = (int)sizeof(g_race_puback) - race->ack_pos;
    if (race->published == 0 || n <= 0) {
        n = MQTT_CODE_ERROR_TIMEOUT;
    }
    else {
        if (n > buf_len) {
            n = buf_len;
        }
        XMEMCPY(buf, g_race_puback + race->ack_pos, n);
        race->ack_pos += n;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return n;
}

/* Runs on the reader thread while it decodes into the publisher's object. */
static int writeonly_ack_race_prop_cb(MqttClient* client, MqttProp* head,
    void* ctx)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)ctx;

    (void)client;
    (void)head;
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    race->in_decode = 1;
    if (pthread_cond_broadcast(&race->cond) != 0) {
        race->sync_error = 1;
    }
    writeonly_ack_race_wait(race, &race->publish_returned);
    race->returned_during_decode = race->publish_returned;
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return MQTT_CODE_SUCCESS;
}

static void* writeonly_ack_race_reader_thread(void* arg)
{
    (void)arg;
    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    return NULL;
}

static void* writeonly_ack_race_publish_thread(void* arg)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)arg;
    int rc;

    rc = MqttClient_Publish_WriteOnly(&test_client, &race->publish, NULL);
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return NULL;
    }
    race->publish_rc = rc;
    race->publish_returned = 1;
    if (pthread_cond_broadcast(&race->cond) != 0 ||
            pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
    }
    return NULL;
}

TEST(publish_writeonly_waits_for_reader_decoding_ack)
{
    static WriteOnlyAckRaceCtx race;
    static byte payload[] = "hello";
    pthread_t reader_thread;
    pthread_t publish_thread;
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    XMEMSET(&race, 0, sizeof(race));
    ASSERT_EQ(0, pthread_mutex_init(&race.mutex, NULL));
    ASSERT_EQ(0, pthread_cond_init(&race.cond, NULL));

    race.publish.qos = MQTT_QOS_1;
    race.publish.packet_id = 23;
    race.publish.topic_name = "test/topic";
    race.publish.buffer = payload;
    race.publish.total_len = (word32)(sizeof(payload) - 1);
    race.publish.buffer_len = race.publish.total_len;
    race.publish_rc = MQTT_CODE_ERROR_SYSTEM;
    test_net.context = &race;
    test_net.write = mock_net_write_writeonly_ack_race;
    test_net.read = mock_net_read_writeonly_ack_race;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_SetPropertyCallback(&test_client,
        writeonly_ack_race_prop_cb, &race));

    ASSERT_EQ(0, pthread_create(&reader_thread, NULL,
        writeonly_ack_race_reader_thread, &race));
    ASSERT_EQ(0, pthread_create(&publish_thread, NULL,
        writeonly_ack_race_publish_thread, &race));
    ASSERT_EQ(0, pthread_join(publish_thread, NULL));
    ASSERT_EQ(0, pthread_join(reader_thread, NULL));

    ASSERT_EQ(0, race.sync_error);
    ASSERT_EQ(1, race.in_decode);
    /* The publisher did not return while the reader was inside its object. */
    ASSERT_EQ(0, race.returned_during_decode);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.publish_rc);
    ASSERT_NULL(test_client.firstPendResp);

    ASSERT_EQ(0, pthread_cond_destroy(&race.cond));
    ASSERT_EQ(0, pthread_mutex_destroy(&race.mutex));
}

/* Serves race->acks copies of g_race_puback once the PUBLISH is out. The read
 * after them waits for the publisher to return, as a dedicated reader blocks
 * in its next read, then reports an idle timeout. */
static int mock_net_read_writeonly_acks(void *context, byte* buf,
    int buf_len, int timeout_ms)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)context;
    int total;
    int n;
    int i;

    (void)timeout_ms;
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    writeonly_ack_race_wait(race, &race->published);
    total = (int)sizeof(g_race_puback) * race->acks;
    n = total - race->ack_pos;
    if (race->published == 0) {
        n = MQTT_CODE_ERROR_TIMEOUT;
    }
    else if (n <= 0) {
        race->next_read = 1;
        if (pthread_cond_broadcast(&race->cond) != 0) {
            race->sync_error = 1;
        }
        writeonly_ack_race_wait(race, &race->publish_returned);
        race->returned_during_next_read = race->publish_returned;
        n = MQTT_CODE_ERROR_TIMEOUT;
    }
    else {
        if (n > buf_len) {
            n = buf_len;
        }
        for (i = 0; i < n; i++) {
            buf[i] = g_race_puback[(race->ack_pos + i) %
                (int)sizeof(g_race_puback)];
        }
        race->ack_pos += n;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return n;
}

/* Parks the reader in the decode of the last ack until the publisher returns
 * or one second passes. Earlier acks pass straight through. */
static int writeonly_last_ack_prop_cb(MqttClient* client, MqttProp* head,
    void* ctx)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)ctx;

    (void)client;
    (void)head;
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    race->prop_calls++;
    if (race->prop_calls == race->acks) {
        race->in_decode = 1;
        if (pthread_cond_broadcast(&race->cond) != 0) {
            race->sync_error = 1;
        }
        writeonly_ack_race_wait(race, &race->publish_returned);
        race->returned_during_decode = race->publish_returned;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return MQTT_CODE_SUCCESS;
}

/* Sets up a write-only QoS 1 publish raced against a WaitMessage reader that
 * receives race->acks PUBACKs for it, runs both threads and joins them. */
static int writeonly_acks_run(WriteOnlyAckRaceCtx* race, int acks,
    MqttPropertyCb prop_cb)
{
    static byte payload[] = "hello";
    pthread_t reader_thread;
    pthread_t publish_thread;

    if (test_init_client() != MQTT_CODE_SUCCESS) {
        return -1;
    }
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    XMEMSET(race, 0, sizeof(*race));
    if (pthread_mutex_init(&race->mutex, NULL) != 0 ||
            pthread_cond_init(&race->cond, NULL) != 0) {
        return -1;
    }
    race->acks = acks;
    race->publish.qos = MQTT_QOS_1;
    race->publish.packet_id = 23;
    race->publish.topic_name = "test/topic";
    race->publish.buffer = payload;
    race->publish.total_len = (word32)(sizeof(payload) - 1);
    race->publish.buffer_len = race->publish.total_len;
    race->publish_rc = MQTT_CODE_ERROR_SYSTEM;
    test_net.context = race;
    test_net.write = mock_net_write_writeonly_ack_race;
    test_net.read = mock_net_read_writeonly_acks;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    if (MqttClient_SetPropertyCallback(&test_client, prop_cb, race) !=
            MQTT_CODE_SUCCESS) {
        return -1;
    }
    if (pthread_create(&reader_thread, NULL,
            writeonly_ack_race_reader_thread, race) != 0) {
        return -1;
    }
    if (pthread_create(&publish_thread, NULL,
            writeonly_ack_race_publish_thread, race) != 0) {
        (void)pthread_join(reader_thread, NULL);
        return -1;
    }
    if (pthread_join(publish_thread, NULL) != 0 ||
            pthread_join(reader_thread, NULL) != 0) {
        return -1;
    }
    if (pthread_cond_destroy(&race->cond) != 0 ||
            pthread_mutex_destroy(&race->mutex) != 0) {
        return -1;
    }
    return 0;
}

/* Lets the publisher reach its wait before the reader leaves the decode. */
static int writeonly_brief_ack_prop_cb(MqttClient* client, MqttProp* head,
    void* ctx)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)ctx;
    struct timespec pause;

    (void)client;
    (void)head;
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    race->prop_calls++;
    race->in_decode = 1;
    if (pthread_cond_broadcast(&race->cond) != 0) {
        race->sync_error = 1;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    pause.tv_sec = 0;
    pause.tv_nsec = 100 * 1000 * 1000;
    (void)nanosleep(&pause, NULL);
    return MQTT_CODE_SUCCESS;
}

#ifdef WOLFMQTT_SEM_SIGNAL
/* A dedicated reader retakes lockRecv for its next blocking read as soon as it
 * finishes the ack. A publisher waiting for that decode to end must be woken
 * by it, not left waiting until the reader's next read returns. */
TEST(publish_writeonly_not_held_by_reader_next_read)
{
    static WriteOnlyAckRaceCtx race;

    ASSERT_EQ(0, writeonly_acks_run(&race, 1, writeonly_brief_ack_prop_cb));
    ASSERT_EQ(0, race.sync_error);
    ASSERT_EQ(1, race.in_decode);
    ASSERT_EQ(1, race.next_read);
    ASSERT_EQ(1, race.returned_during_next_read);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.publish_rc);
    ASSERT_NULL(test_client.firstPendResp);
}
#endif

/* A duplicate PUBACK matches the entry the first one already completed, and
 * the reader decodes it into the same publish object. The publisher must not
 * take the completed entry and return while that decode runs. */
TEST(publish_writeonly_waits_for_duplicate_ack_decode)
{
    static WriteOnlyAckRaceCtx race;

    ASSERT_EQ(0, writeonly_acks_run(&race, 2, writeonly_last_ack_prop_cb));
    ASSERT_EQ(0, race.sync_error);
    ASSERT_EQ(2, race.prop_calls);
    ASSERT_EQ(1, race.in_decode);
    ASSERT_EQ(0, race.returned_during_decode);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.publish_rc);
    ASSERT_NULL(test_client.firstPendResp);
}

/* Holds the PUBLISH write until the reader has failed on the PUBACK. */
static int mock_net_write_after_reader(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)context;

    (void)timeout_ms;
    if (buf_len > 0 && (buf[0] >> 4) == MQTT_PACKET_TYPE_PUBLISH) {
        if (pthread_mutex_lock(&race->mutex) != 0) {
            race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
        race->published = 1;
        if (pthread_cond_broadcast(&race->cond) != 0) {
            race->sync_error = 1;
        }
        writeonly_ack_race_wait(race, &race->reader_done);
        if (race->reader_done == 0) {
            race->sync_error = 1;
        }
        if (pthread_mutex_unlock(&race->mutex) != 0) {
            race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
    }
    return buf_len;
}

/* Fails the decode of the PUBACK after the reader has claimed the entry. */
static int failing_ack_prop_cb(MqttClient* client, MqttProp* head, void* ctx)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)ctx;

    (void)client;
    (void)head;
    race->prop_calls++;
    return MQTT_CODE_ERROR_SYSTEM;
}

static void* failing_ack_reader_thread(void* arg)
{
    WriteOnlyAckRaceCtx* race = (WriteOnlyAckRaceCtx*)arg;

    (void)MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return NULL;
    }
    race->reader_done = 1;
    if (pthread_cond_broadcast(&race->cond) != 0 ||
            pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
    }
    return NULL;
}

/* A reader that fails while decoding into another thread's entry must release
 * its claim, or the owner would wait forever for the decode to end. */
TEST(publish_writeonly_after_reader_decode_error)
{
    static WriteOnlyAckRaceCtx race;
    static byte payload[] = "hello";
    pthread_t reader_thread;
    pthread_t publish_thread;
    struct timespec deadline;
    int wait_rc = 0;
    int returned;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    XMEMSET(&race, 0, sizeof(race));
    ASSERT_EQ(0, pthread_mutex_init(&race.mutex, NULL));
    ASSERT_EQ(0, pthread_cond_init(&race.cond, NULL));
    race.publish.qos = MQTT_QOS_1;
    race.publish.packet_id = 23;
    race.publish.topic_name = "test/topic";
    race.publish.buffer = payload;
    race.publish.total_len = (word32)(sizeof(payload) - 1);
    race.publish.buffer_len = race.publish.total_len;
    race.publish_rc = MQTT_CODE_ERROR_SYSTEM;
    test_net.context = &race;
    race.acks = 1;
    test_net.write = mock_net_write_after_reader;
    test_net.read = mock_net_read_writeonly_acks;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_SetPropertyCallback(&test_client,
        failing_ack_prop_cb, &race));

    ASSERT_EQ(0, pthread_create(&reader_thread, NULL,
        failing_ack_reader_thread, &race));
    ASSERT_EQ(0, pthread_create(&publish_thread, NULL,
        writeonly_ack_race_publish_thread, &race));
    ASSERT_EQ(0, pthread_join(reader_thread, NULL));

    ASSERT_EQ(0, clock_gettime(CLOCK_REALTIME, &deadline));
    deadline.tv_sec += 2;
    ASSERT_EQ(0, pthread_mutex_lock(&race.mutex));
    while (race.publish_returned == 0 && wait_rc == 0) {
        wait_rc = pthread_cond_timedwait(&race.cond, &race.mutex, &deadline);
    }
    returned = race.publish_returned;
    ASSERT_EQ(0, pthread_mutex_unlock(&race.mutex));
    if (!returned) {
        /* Stuck waiting: leave the thread behind rather than hang the run. */
        (void)pthread_detach(publish_thread);
        test_client_inited = 0;
    }
    ASSERT_EQ(1, returned);
    ASSERT_EQ(0, pthread_join(publish_thread, NULL));
    ASSERT_EQ(0, race.sync_error);
    ASSERT_EQ(1, race.prop_calls);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.publish_rc);
    ASSERT_NULL(test_client.firstPendResp);
    ASSERT_EQ(0, pthread_cond_destroy(&race.cond));
    ASSERT_EQ(0, pthread_mutex_destroy(&race.mutex));
}

#ifdef WOLFMQTT_THREAD_ID_T
/* A property callback runs on the thread that holds lockRecv while it decodes
 * an ack. Client calls from it that would wait on that lock must refuse with
 * MQTT_CODE_ERROR_STAT rather than self-deadlock. The publish runs on its own
 * thread so a deadlock fails the test instead of hanging it. */
#define CB_REENTRY_CANCEL         0
#define CB_REENTRY_NET_DISCONNECT 1

typedef struct CbReentryCtx {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    MqttPublish publish;
    int action;
    int cb_called;
    int cb_rc;
    int publish_rc;
    int done;
} CbReentryCtx;

static int cb_reentry_prop_cb(MqttClient* client, MqttProp* head, void* ctx)
{
    CbReentryCtx* reentry = (CbReentryCtx*)ctx;

    (void)head;
    reentry->cb_called = 1;
    if (reentry->action == CB_REENTRY_CANCEL) {
        reentry->cb_rc = MqttClient_CancelMessage(client,
            (MqttObject*)&reentry->publish);
    }
    else {
        reentry->cb_rc = MqttClient_NetDisconnect_Wait(client);
    }
    return MQTT_CODE_SUCCESS;
}

static void* cb_reentry_publish_thread(void* arg)
{
    CbReentryCtx* reentry = (CbReentryCtx*)arg;
    int rc;

    rc = MqttClient_Publish(&test_client, &reentry->publish);
    (void)pthread_mutex_lock(&reentry->mutex);
    reentry->publish_rc = rc;
    reentry->done = 1;
    (void)pthread_cond_broadcast(&reentry->cond);
    (void)pthread_mutex_unlock(&reentry->mutex);
    return NULL;
}

/* Runs a blocking QoS 1 publish whose PUBACK carries a property, with the
 * property callback doing reentry->action. Returns 0 once the publish
 * finished, or -1 if it is still stuck after two seconds. */
static int cb_reentry_run(CbReentryCtx* reentry, int action)
{
    static byte payload[] = "hello";
    pthread_t publish_thread;
    struct timespec deadline;
    int wait_rc = 0;
    int finished;

    if (test_init_client() != MQTT_CODE_SUCCESS) {
        return -1;
    }
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    XMEMSET(reentry, 0, sizeof(*reentry));
    if (pthread_mutex_init(&reentry->mutex, NULL) != 0 ||
            pthread_cond_init(&reentry->cond, NULL) != 0) {
        return -1;
    }
    reentry->action = action;
    reentry->cb_rc = MQTT_CODE_SUCCESS;
    reentry->publish.qos = MQTT_QOS_1;
    reentry->publish.packet_id = 23;
    reentry->publish.topic_name = "test/topic";
    reentry->publish.buffer = payload;
    reentry->publish.total_len = (word32)(sizeof(payload) - 1);
    reentry->publish.buffer_len = reentry->publish.total_len;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, g_race_puback, sizeof(g_race_puback));
    g_canned_len = (int)sizeof(g_race_puback);
    g_canned_pos = 0;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    if (MqttClient_SetPropertyCallback(&test_client, cb_reentry_prop_cb,
            reentry) != MQTT_CODE_SUCCESS) {
        return -1;
    }

    if (pthread_create(&publish_thread, NULL, cb_reentry_publish_thread,
            reentry) != 0 ||
            clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
        return -1;
    }
    deadline.tv_sec += 2;
    (void)pthread_mutex_lock(&reentry->mutex);
    while (reentry->done == 0 && wait_rc == 0) {
        wait_rc = pthread_cond_timedwait(&reentry->cond, &reentry->mutex,
            &deadline);
    }
    finished = reentry->done;
    (void)pthread_mutex_unlock(&reentry->mutex);
    if (!finished) {
        /* Deadlocked: leave the thread behind rather than hang the run. */
        (void)pthread_detach(publish_thread);
        test_client_inited = 0;
        return -1;
    }
    (void)pthread_join(publish_thread, NULL);
    (void)pthread_cond_destroy(&reentry->cond);
    (void)pthread_mutex_destroy(&reentry->mutex);
    return 0;
}

TEST(cancel_from_own_ack_property_cb_refuses)
{
    static CbReentryCtx reentry;

    ASSERT_EQ(0, cb_reentry_run(&reentry, CB_REENTRY_CANCEL));
    ASSERT_EQ(1, reentry.cb_called);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, reentry.cb_rc);
    /* The refused cancel left the exchange intact, so it completes. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, reentry.publish_rc);
    ASSERT_NULL(test_client.firstPendResp);
}

TEST(net_disconnect_wait_from_property_cb_refuses)
{
    static CbReentryCtx reentry;

    ASSERT_EQ(0, cb_reentry_run(&reentry, CB_REENTRY_NET_DISCONNECT));
    ASSERT_EQ(1, reentry.cb_called);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, reentry.cb_rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, reentry.publish_rc);
}

static pthread_mutex_t g_pub_cb_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_pub_cb_cond = PTHREAD_COND_INITIALIZER;
static int g_pub_cb_disconnect_rc;
static int g_pub_cb_disconnect_called;
static int g_pub_cb_disconnect_done;

/* Runs while the publish holds lockSend. */
static int pub_cb_net_disconnect_wait(MqttPublish* publish)
{
    g_pub_cb_disconnect_called = 1;
    g_pub_cb_disconnect_rc = MqttClient_NetDisconnect_Wait(&test_client);
    XMEMSET(publish->buffer, 'x', publish->buffer_len);
    return (int)publish->buffer_len;
}

static void* pub_cb_disconnect_thread(void* arg)
{
    MqttPublish* publish = (MqttPublish*)arg;

    (void)MqttClient_Publish_ex(&test_client, publish,
        pub_cb_net_disconnect_wait);
    (void)pthread_mutex_lock(&g_pub_cb_mutex);
    g_pub_cb_disconnect_done = 1;
    (void)pthread_cond_broadcast(&g_pub_cb_cond);
    (void)pthread_mutex_unlock(&g_pub_cb_mutex);
    return NULL;
}

TEST(net_disconnect_wait_from_publish_payload_cb_refuses)
{
    static byte payload[8];
    static MqttPublish publish;
    pthread_t publish_thread;
    struct timespec deadline;
    int wait_rc = 0;
    int finished;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    test_net.write = mock_net_write_accept;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    g_pub_cb_disconnect_rc = MQTT_CODE_SUCCESS;
    g_pub_cb_disconnect_called = 0;
    g_pub_cb_disconnect_done = 0;
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_0;
    publish.topic_name = "t";
    publish.buffer = payload;
    publish.buffer_len = (word32)sizeof(payload);
    publish.total_len = (word32)sizeof(payload);

    ASSERT_EQ(0, pthread_create(&publish_thread, NULL,
        pub_cb_disconnect_thread, &publish));
    ASSERT_EQ(0, clock_gettime(CLOCK_REALTIME, &deadline));
    deadline.tv_sec += 2;
    ASSERT_EQ(0, pthread_mutex_lock(&g_pub_cb_mutex));
    while (g_pub_cb_disconnect_done == 0 && wait_rc == 0) {
        wait_rc = pthread_cond_timedwait(&g_pub_cb_cond, &g_pub_cb_mutex,
            &deadline);
    }
    finished = g_pub_cb_disconnect_done;
    ASSERT_EQ(0, pthread_mutex_unlock(&g_pub_cb_mutex));
    if (!finished) {
        /* Deadlocked: leave the thread behind rather than hang the run. */
        (void)pthread_detach(publish_thread);
        test_client_inited = 0;
    }
    ASSERT_EQ(1, finished);
    ASSERT_EQ(0, pthread_join(publish_thread, NULL));
    ASSERT_EQ(1, g_pub_cb_disconnect_called);
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, g_pub_cb_disconnect_rc);
}
#endif /* WOLFMQTT_THREAD_ID_T */
#endif /* WOLFMQTT_PROPERTY_CB && (__MACH__ || WOLFMQTT_POSIX_SEMAPHORES) */
#endif /* !WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
/* Cancelling a write-only publish whose ack is still outstanding must NOT credit
 * the reserved Receive Maximum unit: the PUBLISH may already be on the wire,
 * where the server keeps counting it [MQTT-4.9], so crediting it locally could
 * push the client past the negotiated quota. The unit stays held until the ack
 * arrives or the connection resets server_recv_max. The conservative leak is the
 * safe failure; over-crediting an on-wire packet is not. */
TEST(publish_writeonly_v5_cancel_holds_receive_max)
{
    int rc;
    int i;
    static MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 24;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
    /* Reserved, ack still outstanding (returned CONTINUE). */
    ASSERT_EQ(0, test_client.server_recv_max);

    MqttClient_CancelMessage(&test_client, (MqttObject*)&publish);

    /* The cancel removed the pending response but did NOT credit the unit: the
     * PUBLISH may be on the wire, so the quota stays held (conservative). */
    ASSERT_EQ(0, test_client.server_recv_max);
    ASSERT_NULL(test_client.firstPendResp);

    /* Ownership of that unit left the message object, so reusing it does not
     * inherit a reservation it no longer owns. */
    ASSERT_EQ(0, (int)publish.stat.recvQuotaHeld);
}

/* [MQTT-4.9] A reserved Receive Maximum unit belongs to the connection that
 * charged it. MqttClient_NetDisconnect drops the pending responses without
 * crediting - the next connect re-negotiates the quota - so it must also drop
 * ownership from the message objects. A publish object reused after a
 * reconnect that kept its recvQuotaHeld would skip the decrement and put one
 * more PUBLISH in flight than the new connection allows. */
TEST(disconnect_clears_recv_quota_ownership)
{
    int rc;
    int i;
    static MqttPublish publish;
    static byte payload[] = "hello";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read;

    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 30;
    publish.topic_name = "test/topic";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
    ASSERT_EQ(0, test_client.server_recv_max);
    ASSERT_EQ(1, (int)publish.stat.recvQuotaHeld);

    rc = MqttClient_NetDisconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NULL(test_client.firstPendResp);
    ASSERT_EQ(0, (int)publish.stat.recvQuotaHeld);

    /* Stand in for the reconnect that re-negotiates the quota, then reuse the
     * same object: it must reserve again rather than ride the stale flag. The
     * NetDisconnect above ended the Network Connection, so the new one needs
     * its own CONNECT before any publish [MQTT-3.1.0-1]. */
    test_client_connect_sent();
    test_client.server_recv_max = 1;
    test_client.server_recv_max_negotiated = 1;
    publish.stat.write = MQTT_MSG_BEGIN;
    publish.stat.read = MQTT_MSG_BEGIN;
    publish.packet_id = 31;
    publish.buffer_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    }
    ASSERT_EQ(0, test_client.server_recv_max);
}
#endif /* WOLFMQTT_NONBLOCK */
#endif /* WOLFMQTT_MULTITHREAD */
#endif /* WOLFMQTT_V5 */

/* Regression test for MQTT Packet Identifier in-use collision check. The
 * MQTT spec (3.1.1 section 2.3.1, 5.0 section 2.2.1) requires that a new QoS-related
 * Control Packet use a Packet Identifier that is not currently in use;
 * the identifier only becomes reusable after the matching acknowledgement
 * flow completes. Before the fix, MqttClient_RespList_Add only checked
 * that the same MqttPendResp object pointer was not already in the list -
 * it did not reject a different pending entry that reused an in-flight
 * Packet Identifier. The repro requires both MULTITHREAD (so the pending
 * response list is in use) and NONBLOCK (so the write-only publish leaves
 * the pendResp in the list across the call boundary). */
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK)
#if WOLFMQTT_MAX_QOS >= 1
TEST(publish_writeonly_rejects_duplicate_in_flight_packet_id)
{
    int rc;
    int i;
    MqttPublish publish1, publish2;
    static byte payload1[] = "hello1";
    static byte payload2[] = "hello2";
    /* v3.1.1 PUBACK for packet id 7. */
    static const byte puback[] = { 0x40, 0x02, 0x00, 0x07 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    /* Mock writes accept everything so the publish state machine reaches
     * MQTT_MSG_WAIT and returns MQTT_CODE_CONTINUE while the pendResp is
     * still registered. */
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));
    test_net.write = mock_net_write_accept;

    /* First publish: QoS 1, packet_id=7. After this returns, the
     * pendResp for PUBLISH_ACK with packet_id=7 remains in the list. */
    XMEMSET(&publish1, 0, sizeof(publish1));
    publish1.qos = MQTT_QOS_1;
    publish1.packet_id = 7;
    publish1.topic_name = "test/topic1";
    publish1.buffer = payload1;
    publish1.total_len = (word32)(sizeof(payload1) - 1);
    publish1.buffer_len = publish1.total_len;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish1, NULL);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* Second publish reusing the same packet_id must be rejected. Without
     * the fix this returned MQTT_CODE_CONTINUE and silently registered a
     * second pendResp with the same Packet Identifier. */
    XMEMSET(&publish2, 0, sizeof(publish2));
    publish2.qos = MQTT_QOS_1;
    publish2.packet_id = 7;
    publish2.topic_name = "test/topic2";
    publish2.buffer = payload2;
    publish2.total_len = (word32)(sizeof(payload2) - 1);
    publish2.buffer_len = publish2.total_len;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish2, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);

    /* A different packet_id is allowed even while packet_id=7 is in use. */
    publish2.packet_id = 8;
    publish2.stat.write = MQTT_MSG_BEGIN;
    publish2.buffer_pos = 0;
    rc = MqttClient_Publish_WriteOnly(&test_client, &publish2, NULL);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* Cancelling publish1 does NOT hand its Packet Identifier back: the
     * PUBLISH is already on the wire, so the server may still answer it and
     * that PUBACK would complete whatever new exchange had taken the
     * identifier. [MQTT-2.3.1-3] makes it reusable only once the
     * acknowledgement has been processed. */
    rc = MqttClient_CancelMessage(&test_client, (MqttObject*)&publish1);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    XMEMSET(&publish1, 0, sizeof(publish1));
    publish1.qos = MQTT_QOS_1;
    publish1.packet_id = 7;
    publish1.topic_name = "test/topic1";
    publish1.buffer = payload1;
    publish1.total_len = (word32)(sizeof(payload1) - 1);
    publish1.buffer_len = publish1.total_len;
    rc = MqttClient_Publish_WriteOnly(&test_client, &publish1, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);

    /* Processing the acknowledgement is what releases it. */
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, puback, sizeof(puback));
    g_canned_len = (int)sizeof(puback);
    g_canned_pos = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 5 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, 10);
    }

    publish1.stat.write = MQTT_MSG_BEGIN;
    publish1.buffer_pos = 0;
    rc = MqttClient_Publish_WriteOnly(&test_client, &publish1, NULL);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* Cleanup remaining pending responses. */
    (void)MqttClient_CancelMessage(&test_client, (MqttObject*)&publish1);
    (void)MqttClient_CancelMessage(&test_client, (MqttObject*)&publish2);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* Cross-packet-type collision: an in-flight SUBSCRIBE_ACK and a new QoS 1
 * publish must not share a Packet Identifier. The MQTT spec treats the
 * in-use set as global across all packet types that carry a Packet
 * Identifier, so the check in MqttClient_RespList_Add must reject the
 * collision regardless of whether the existing entry is a PUBLISH_ACK,
 * SUBSCRIBE_ACK, UNSUBSCRIBE_ACK, etc. This test guards against a future
 * narrowing of the check to a single packet_type family. */
#if WOLFMQTT_MAX_QOS >= 1
static int mock_net_read_continue(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    /* Return 0 bytes - under WOLFMQTT_NONBLOCK the socket layer translates
     * this into MQTT_CODE_CONTINUE so MqttClient_Subscribe returns with
     * its pendResp still registered. */
    return 0;
}

TEST(subscribe_in_flight_blocks_publish_with_same_packet_id)
{
    int rc;
    MqttSubscribe subscribe;
    MqttTopic topics[1];
    MqttPublish publish;
    static byte payload[] = "payload";

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_continue;

    /* Issue a SUBSCRIBE that writes successfully but cannot complete the
     * SUBACK read; the pendResp for SUBSCRIBE_ACK + packet_id=42 is left
     * in the list. */
    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(topics, 0, sizeof(topics));
    topics[0].topic_filter = "test/topic";
    topics[0].qos = MQTT_QOS_0;
    subscribe.packet_id = 42;
    subscribe.topic_count = 1;
    subscribe.topics = topics;

    rc = MqttClient_Subscribe(&test_client, &subscribe);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* A QoS 1 publish reusing packet_id=42 must be rejected even though
     * the in-flight entry is for SUBSCRIBE_ACK, not PUBLISH_ACK. */
    XMEMSET(&publish, 0, sizeof(publish));
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 42;
    publish.topic_name = "test/publish";
    publish.buffer = payload;
    publish.total_len = (word32)(sizeof(payload) - 1);
    publish.buffer_len = publish.total_len;

    rc = MqttClient_Publish_WriteOnly(&test_client, &publish, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);

    /* Cleanup. */
    (void)MqttClient_CancelMessage(&test_client, (MqttObject*)&subscribe);
    (void)MqttClient_CancelMessage(&test_client, (MqttObject*)&publish);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */
#endif /* WOLFMQTT_MULTITHREAD && WOLFMQTT_NONBLOCK */


/* ============================================================================
 * MqttClient_WaitMessage Tests
 * ============================================================================ */

TEST(wait_message_null_client)
{
    int rc;

    rc = MqttClient_WaitMessage(NULL, 1000);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
}

/* Stage `frame` as a server-pushed packet and drive MqttClient_WaitMessage to
 * completion against the canned-response mock. The client is initialized with a
 * NULL msg_cb (test_init_client passes NULL). Returns the terminal result. */
static int run_wait_message_with_frame(const byte* frame, int frame_len)
{
    int rc;
    int i;

    rc = test_init_client();
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
#ifdef WOLFMQTT_V5
    /* Decode the v3.1.1-format frame below without expecting v5 properties. */
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    g_pubresp_written = 0;
    g_last_ack_written = MQTT_PACKET_TYPE_RESERVED;
    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frame, (size_t)frame_len);
    g_canned_len = frame_len;
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    return rc;
}

#if WOLFMQTT_MAX_QOS >= 1
/* An inbound QoS 1 PUBLISH is a protocol error when WOLFMQTT_MAX_QOS is 0 */
/* #6217: a client initialized with a NULL msg_cb that receives a QoS 1 PUBLISH
 * used to silently drain and discard the payload, return MQTT_CODE_SUCCESS, and
 * then send a PUBACK telling the broker the message was delivered. The
 * application never saw the message yet the broker considered it acknowledged.
 * MqttClient_Publish_ReadPayload now returns MQTT_CODE_ERROR_CALLBACK when no
 * callback is registered, so MqttClient_HandlePacket does not populate an ACK
 * and no PUBACK is sent. */
TEST(wait_message_qos1_null_msg_cb_errors_no_ack)
{
    int rc;
    /* v3.1.1 QoS1 PUBLISH: type|qos1=0x32, remain=7, topic "a" (0x0001 'a'),
     * packet_id=7 (0x0007), payload "hi". */
    static const byte publish_qos1[] = { 0x32, 0x07, 0x00, 0x01, 'a',
                                         0x00, 0x07, 'h', 'i' };

    rc = run_wait_message_with_frame(publish_qos1, (int)sizeof(publish_qos1));

    /* Pre-fix this returned MQTT_CODE_SUCCESS. */
    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    /* The broker must NOT be told the message was delivered. Pre-fix a PUBACK
     * was emitted here, falsely confirming delivery of a dropped message. */
    ASSERT_FALSE(g_pubresp_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* #6217 (QoS 0 half): a QoS 0 PUBLISH carries no acknowledgement, so the false
 * ACK does not apply, but with a NULL msg_cb the message was still silently
 * dropped with MQTT_CODE_SUCCESS. The caller now receives a distinct error
 * instead of believing nothing arrived. */
TEST(wait_message_qos0_null_msg_cb_errors)
{
    int rc;
    /* v3.1.1 QoS0 PUBLISH: type=0x30, remain=5, topic "a" (0x0001 'a'),
     * payload "hi" (no packet id for QoS 0). */
    static const byte publish_qos0[] = { 0x30, 0x05, 0x00, 0x01, 'a', 'h', 'i' };

    rc = run_wait_message_with_frame(publish_qos0, (int)sizeof(publish_qos0));

    /* Pre-fix this returned MQTT_CODE_SUCCESS while discarding the message. */
    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    /* QoS 0 never acknowledges, with or without the fix. */
    ASSERT_FALSE(g_pubresp_written);
}

#if WOLFMQTT_MAX_QOS >= 2
/* #6217 (QoS 2): a QoS 2 incoming PUBLISH with no msg_cb must error without
 * sending the PUBREC. QoS 2 is where the suppressed acknowledgement matters
 * most: a false PUBREC starts a delivery handshake the broker then completes
 * for a message the application never received. */
TEST(wait_message_qos2_null_msg_cb_errors_no_ack)
{
    int rc;
    /* v3.1.1 QoS2 PUBLISH: type|qos2=0x34, remain=7, topic "a" (0x0001 'a'),
     * packet_id=9 (0x0009), payload "hi". */
    static const byte publish_qos2[] = { 0x34, 0x07, 0x00, 0x01, 'a',
                                         0x00, 0x09, 'h', 'i' };

    rc = run_wait_message_with_frame(publish_qos2, (int)sizeof(publish_qos2));

    /* Pre-fix this returned MQTT_CODE_SUCCESS. */
    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    /* No PUBREC may be sent: pre-fix one was, falsely starting a QoS 2
     * handshake for a dropped message. */
    ASSERT_FALSE(g_pubresp_written);
}
#endif

#if (WOLFMQTT_MAX_QOS >= 2) && (MQTT_MAX_RECV_QOS2 < 65535)
/* [MQTT-4.3.3-10] A new QoS 2 packet id cannot be delivered when the full
 * dedup table cannot record it. MQTT 3.1.1 cannot reject the PUBLISH in-band,
 * so report an error without sending a successful PUBREC. */
TEST(wait_message_qos2_full_dedup_table_v311_errors_no_ack)
{
    int rc;
    int i;
    word16 new_id = (word16)(MQTT_MAX_RECV_QOS2 + 1);
    /* v3.1.1 QoS2 PUBLISH: type|qos2=0x34, remain=7, topic "a" (0x0001 'a'),
     * packet_id filled below, payload "hi". new_id is one past the ids used to
     * fill the table, so it is a genuinely new, untrackable exchange. */
    byte publish_qos2[] = { 0x34, 0x07, 0x00, 0x01, 'a', 0x00, 0x00, 'h', 'i' };
    publish_qos2[5] = (byte)(new_id >> 8);
    publish_qos2[6] = (byte)(new_id & 0xFF);

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_client.msg_cb = mock_msg_cb;
    g_dedup_msg_cb_calls = 0;

    /* Occupy every dedup slot with distinct in-flight ids awaiting PUBREL. */
    for (i = 0; i < MQTT_MAX_RECV_QOS2; i++) {
        test_client.recv_qos2_pending[i] = (word16)(i + 1);
    }

    g_pubresp_written = 0;
    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_qos2, sizeof(publish_qos2));
    g_canned_len = (int)sizeof(publish_qos2);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(0, g_dedup_msg_cb_calls);
    ASSERT_FALSE(g_pubresp_written);
    ASSERT_EQ(0, g_frames_written);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}

#ifdef WOLFMQTT_V5
/* The MQTT 5 counterpart keeps the connection: an untrackable new QoS 2 id is
 * refused on the PUBREC with Quota Exceeded (0x97), so the peer ends the
 * exchange and may retry once a tracking slot frees. The message is still not
 * delivered to the application. */
TEST(wait_message_qos2_full_dedup_table_v5_rejects_with_pubrec)
{
    int rc;
    int i;
    word16 new_id = (word16)(MQTT_MAX_RECV_QOS2 + 1);
    /* v5 QoS2 PUBLISH: type|qos2=0x34, remain=8, topic "a" (0x0001 'a'),
     * packet_id filled below, prop_len=0, payload "hi". */
    byte publish_qos2[] = { 0x34, 0x08, 0x00, 0x01, 'a', 0x00, 0x00, 0x00,
                            'h', 'i' };
    publish_qos2[5] = (byte)(new_id >> 8);
    publish_qos2[6] = (byte)(new_id & 0xFF);

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_client.msg_cb = mock_msg_cb;
    g_dedup_msg_cb_calls = 0;

    for (i = 0; i < MQTT_MAX_RECV_QOS2; i++) {
        test_client.recv_qos2_pending[i] = (word16)(i + 1);
    }

    g_pubresp_written = 0;
    g_last_ack_written = MQTT_PACKET_TYPE_RESERVED;
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_qos2, sizeof(publish_qos2));
    g_canned_len = (int)sizeof(publish_qos2);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    /* Not delivered, but a PUBREC carrying Quota Exceeded is sent and the
     * connection stays up. connect_mock_sent[4] is the PUBREC reason byte
     * (0x50, remlen, id_hi, id_lo, reason). */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, g_dedup_msg_cb_calls);
    ASSERT_TRUE(g_pubresp_written);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REC, g_last_ack_written);
    ASSERT_EQ(MQTT_REASON_QUOTA_EXCEEDED, connect_mock_sent[4]);
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* The quota-rejection reason is written into the publish object to reach the
 * outgoing PUBREC. On a caller-owned MqttObject (the public WaitMessage_ex path)
 * it must be cleared afterwards, or a later PUBLISH reusing the object would
 * inherit the rejection and send a spurious negative PUBREC. */
TEST(wait_message_ex_qos2_quota_reason_not_retained)
{
    int rc;
    int i;
    MqttObject obj;
    word16 new_id = (word16)(MQTT_MAX_RECV_QOS2 + 1);
    /* v5 QoS2 PUBLISH for a new, untrackable id: type|qos2=0x34, remain=8,
     * topic "a", packet_id, prop_len=0, "hi". */
    byte publish_qos2[] = { 0x34, 0x08, 0x00, 0x01, 'a', 0x00, 0x00, 0x00,
                            'h', 'i' };
    publish_qos2[5] = (byte)(new_id >> 8);
    publish_qos2[6] = (byte)(new_id & 0xFF);

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_client.msg_cb = mock_msg_cb;
    g_dedup_msg_cb_calls = 0;

    for (i = 0; i < MQTT_MAX_RECV_QOS2; i++) {
        test_client.recv_qos2_pending[i] = (word16)(i + 1);
    }

    XMEMSET(&obj, 0, sizeof(obj));
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_qos2, sizeof(publish_qos2));
    g_canned_len = (int)sizeof(publish_qos2);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage_ex(&test_client, &obj, TEST_CMD_TIMEOUT_MS);
    }

    /* The PUBREC carried Quota Exceeded, but the caller object must not retain
     * it (pre-fix it stayed 0x97 and leaked into the next reuse). */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_REASON_QUOTA_EXCEEDED, connect_mock_sent[4]);
    ASSERT_EQ(MQTT_REASON_SUCCESS, obj.publish.resp.reason_code);
}
#endif /* WOLFMQTT_V5 */
#endif /* WOLFMQTT_MAX_QOS >= 2 && MQTT_MAX_RECV_QOS2 < 65535 */

#ifdef WOLFMQTT_V5
#if WOLFMQTT_MAX_QOS >= 1
/* An inbound QoS 1 PUBLISH is a protocol error when WOLFMQTT_MAX_QOS is 0 */
/* #6217 property-leak regression: a v5 incoming PUBLISH carrying properties must
 * not leak its retained property list when there is no msg_cb. The decoder keeps
 * the property list to be freed after the callback; on the no-callback error
 * path MqttClient_HandlePacket must still free it (skipping the free leaked the
 * static property pool, or the heap under WOLFMQTT_DYN_PROP). Asserts the error
 * is returned, no PUBACK is sent, and the retained property list was released.
 * Uses protocol level 5 so the property bytes are actually parsed (the shared
 * helper forces level 4 to keep its frames v3.1.1). */
TEST(wait_message_v5_props_null_msg_cb_frees_props)
{
    int rc;
    int i;
    /* v5 QoS1 PUBLISH: type|qos1=0x32, remain=0x0A, topic "a" (0x0001 'a'),
     * packet_id=9 (0x0009), prop_len=2, Payload Format Indicator (0x01)=0,
     * payload "hi". */
    static const byte publish_v5[] = { 0x32, 0x0A, 0x00, 0x01, 'a',
                                       0x00, 0x09, 0x02, 0x01, 0x00,
                                       'h', 'i' };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    g_pubresp_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_v5, sizeof(publish_v5));
    g_canned_len = (int)sizeof(publish_v5);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    ASSERT_FALSE(g_pubresp_written);
    /* The retained v5 property list must have been freed on the error path;
     * pre-fix it leaked, leaving publish->props non-NULL. */
    ASSERT_NULL(test_client.msg.publish.props);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */
#endif /* WOLFMQTT_V5 */

/* Message callback that fails on call number g_msg_cb_fail_on (1-based). */
static int g_msg_cb_fail_calls;
static int g_msg_cb_fail_on;
static int test_failing_message_cb(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    g_msg_cb_fail_calls++;
    return (g_msg_cb_fail_calls == g_msg_cb_fail_on) ?
        MQTT_CODE_ERROR_CALLBACK : MQTT_CODE_SUCCESS;
}

/* Drive a PUBLISH whose payload spans several rx_buf reads into a message
 * callback that fails on call fail_on, with the transport marked connected.
 * Returns the terminal WaitMessage result. */
static int run_wait_message_cb_fails_mid_payload(int fail_on)
{
    /* rx_buf smaller than the payload, so it is delivered in chunks */
    static byte small_rx_buf[16];
    int rc;
    int i;
    /* v3.1.1 QoS 0 PUBLISH: type=0x30, Remaining Length 33, topic "a"
     * (0x0001 'a'), 30-byte payload (no packet id for QoS 0). */
    static const byte publish_qos0[] = {
        0x30, 0x21, 0x00, 0x01, 'a',
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'
    };

    rc = MqttClient_Init(&test_client, &test_net, test_failing_message_cb,
        test_tx_buf, TEST_TX_BUF_SIZE, small_rx_buf,
        (int)sizeof(small_rx_buf), TEST_CMD_TIMEOUT_MS);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    test_client_inited = 1;
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT);

    g_msg_cb_fail_calls = 0;
    g_msg_cb_fail_on = fail_on;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_qos0, sizeof(publish_qos0));
    g_canned_len = (int)sizeof(publish_qos0);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    return rc;
}

/* A message callback error with payload still unread leaves the rest of the
 * PUBLISH in the transport, so the next read would parse payload bytes as a
 * fixed header. MqttMsgCb documents that a non-success return causes a net
 * disconnect: the client must stop reporting the connection as usable. */
TEST(wait_message_cb_error_first_chunk_clears_connected)
{
    int rc;

    rc = run_wait_message_cb_fails_mid_payload(1);

    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    ASSERT_EQ(1, g_msg_cb_fail_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}

TEST(wait_message_cb_error_later_chunk_clears_connected)
{
    int rc;

    rc = run_wait_message_cb_fails_mid_payload(2);

    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    ASSERT_EQ(2, g_msg_cb_fail_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* Delivers for the positive-control test below, counted in
 * g_msg_cb_calls. */
static int test_accept_message_cb(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    g_msg_cb_calls++;
    return MQTT_CODE_SUCCESS;
}

/* MQTT 3.1.1 section 2.2.3: once a PUBLISH is abandoned mid-payload, the
 * bytes left on the transport are not a packet boundary. Here they hold a
 * forged complete PUBLISH (stream bytes 16-21: 0x30 0x04 0x00 0x01 'z' '!')
 * inside the real 30-byte payload. After the callback error the client must
 * refuse to read or send on this stream until it reconnects, so the forged
 * packet is never parsed or delivered. */
TEST(wait_message_after_lost_stream_refuses_io)
{
    static byte small_rx_buf[16];
    int rc;
    int i;
    int frames;
    static const byte stream[] = {
        0x30, 0x21, 0x00, 0x01, 'a',
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
        0x30, 0x04, 0x00, 0x01, 'z', '!',
        '7', '8', '9',
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'
    };

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_Init(&test_client, &test_net,
        test_failing_message_cb, test_tx_buf, TEST_TX_BUF_SIZE, small_rx_buf,
        (int)sizeof(small_rx_buf), TEST_CMD_TIMEOUT_MS));
    test_client_inited = 1;
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT);
    g_msg_cb_fail_calls = 0;
    g_msg_cb_fail_on = 1;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, stream, sizeof(stream));
    g_canned_len = (int)sizeof(stream);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    ASSERT_EQ(16, g_canned_pos);

    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_TRUE(rc < 0);
    ASSERT_EQ(16, g_canned_pos);
    ASSERT_EQ(0, g_msg_cb_calls);

    frames = g_frames_written;
    rc = MqttClient_Ping(&test_client);
    ASSERT_TRUE(rc < 0);
    ASSERT_EQ(frames, g_frames_written);
}

/* MqttClient_WaitMessage waits on the client's shared msg object. Once a
 * packet that needs no reply (here an unsolicited PUBACK, MQTT 3.1.1 section
 * 3.4) has been handled, the next call must read the next packet, not handle
 * the PUBACK again. Frames: PUBACK id 9, then a QoS 0 PUBLISH on "t". */
TEST(wait_message_reads_each_packet_once)
{
    int rc;
    static const byte frames[] = {
        0x40, 0x02, 0x00, 0x09,
        0x30, 0x04, 0x00, 0x01, 't', 'x'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT);
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frames, sizeof(frames));
    g_canned_len = (int)sizeof(frames);
    g_canned_pos = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(4, g_canned_pos);

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(g_canned_len, g_canned_pos);
    ASSERT_EQ(1, g_msg_cb_calls);
}

#ifdef WOLFMQTT_NONBLOCK
static int g_partial_vbi_read_step;
static byte g_partial_vbi_publish[131];

static int mock_net_read_partial_vbi_timeout(void* context, byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    switch (g_partial_vbi_read_step++) {
        case 0:
            if (buf_len != 2) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            XMEMCPY(buf, g_partial_vbi_publish, 2);
            return 2;
        case 1:
            return MQTT_CODE_CONTINUE;
        case 2:
            return MQTT_CODE_ERROR_TIMEOUT;
        case 3:
            if (buf_len != 1) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            buf[0] = g_partial_vbi_publish[2];
            return 1;
        case 4:
            if (buf_len != 128) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            XMEMCPY(buf, &g_partial_vbi_publish[3], 128);
            return 128;
        default:
            return MQTT_CODE_CONTINUE;
    }
}

static int g_partial_suback_step;

/* First SUBACK byte, then would-block, then a transport timeout. */
static int mock_net_read_partial_suback_timeout(void* context, byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    (void)buf_len;
    switch (g_partial_suback_step++) {
        case 0:
            buf[0] = 0x90; /* SUBACK fixed header, first byte */
            return 1;
        case 1:
            return MQTT_CODE_CONTINUE;
        default:
            return MQTT_CODE_ERROR_TIMEOUT;
    }
}

/* A request API ends its wait on a timeout, so a partly read header can never
 * be resumed by it. The reader must be released (and the stream marked lost,
 * MQTT 3.1.1 section 2.2.3) rather than left holding lockRecv for a wait
 * object the request has already reset, which would block every later read. */
TEST(subscribe_nonblock_timeout_mid_header_releases_reader)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topic;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_partial_suback_timeout;
    g_partial_suback_step = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "t";
    topic.qos = MQTT_QOS_0;
    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_TRUE(rc < 0);
    ASSERT_NE(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(0, test_client.read.isActive);
    ASSERT_EQ(0, subscribe.ack.stat.isReadActive);
}

static int g_same_call_step;

/* Two fixed header bytes whose Remaining Length continues (0x80), then a
 * transport timeout on the next byte, both within one MqttPacket_Read call.
 * Then the rest of g_partial_vbi_publish: VBI byte 0x01 and 128 body bytes. */
static int mock_net_read_header_then_timeout(void* context, byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    switch (g_same_call_step++) {
        case 0:
            if (buf_len != 2) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            XMEMCPY(buf, g_partial_vbi_publish, 2);
            return 2;
        case 1:
            return MQTT_CODE_ERROR_TIMEOUT;
        case 2:
            if (buf_len != 1) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            buf[0] = g_partial_vbi_publish[2];
            return 1;
        case 3:
            if (buf_len != 128) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            XMEMCPY(buf, &g_partial_vbi_publish[3], 128);
            return 128;
        default:
            return MQTT_CODE_CONTINUE;
    }
}

/* A request API whose read consumed part of a fixed header and timed out in
 * the same call cannot resume it, so the stream is lost (MQTT 3.1.1 section
 * 2.2.3) whatever state the wait object was left in. */
TEST(subscribe_nonblock_timeout_same_call_as_header_bytes_loses_stream)
{
    int rc;
    int i;
    MqttSubscribe subscribe;
    MqttTopic topic;

    g_partial_vbi_publish[0] = 0x90; /* SUBACK */
    g_partial_vbi_publish[1] = 0x80; /* Remaining Length continues */
    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_header_then_timeout;
    g_same_call_step = 0;

    XMEMSET(&subscribe, 0, sizeof(subscribe));
    XMEMSET(&topic, 0, sizeof(topic));
    topic.topic_filter = "t";
    topic.qos = MQTT_QOS_0;
    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Subscribe(&test_client, &subscribe);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, test_client.read.isActive);
    ASSERT_TRUE((MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_STREAM_LOST) != 0);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* MqttClient_WaitMessage resumes a fixed header whose bytes and timeout came
 * in the same read, instead of restarting at a new packet and parsing the
 * rest of this one. The fixture is the v3.1.1 QoS 0 PUBLISH of
 * wait_message_timeout_preserves_partial_vbi (Remaining Length 0x80 0x01). */
TEST(wait_message_timeout_same_call_as_header_bytes_resumes)
{
    int rc;

    XMEMSET(g_partial_vbi_publish, 'x', sizeof(g_partial_vbi_publish));
    g_partial_vbi_publish[0] = 0x30;
    g_partial_vbi_publish[1] = 0x80;
    g_partial_vbi_publish[2] = 0x01;
    g_partial_vbi_publish[3] = 0x00;
    g_partial_vbi_publish[4] = 0x02;
    g_partial_vbi_publish[5] = 'a';
    g_partial_vbi_publish[6] = 'b';

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    test_net.read = mock_net_read_header_then_timeout;
    g_same_call_step = 0;
    g_msg_cb_calls = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_msg_cb_calls);
}

/* A transport timeout is resumable and must not destroy a partially received
 * MQTT fixed header. The fixture is a v3.1.1 QoS 0 PUBLISH whose Remaining
 * Length is the two-byte VBI 0x80 0x01 (128). The mock pauses after 0x80,
 * times out on the first retry, then supplies the rest of the fixed packet. */
TEST(wait_message_timeout_preserves_partial_vbi)
{
    int rc;

    XMEMSET(g_partial_vbi_publish, 'x', sizeof(g_partial_vbi_publish));
    g_partial_vbi_publish[0] = 0x30;
    g_partial_vbi_publish[1] = 0x80;
    g_partial_vbi_publish[2] = 0x01;
    g_partial_vbi_publish[3] = 0x00;
    g_partial_vbi_publish[4] = 0x02;
    g_partial_vbi_publish[5] = 'a';
    g_partial_vbi_publish[6] = 'b';

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    test_net.read = mock_net_read_partial_vbi_timeout;
    g_partial_vbi_read_step = 0;
    g_msg_cb_calls = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_msg_cb_calls);
}
#endif /* WOLFMQTT_NONBLOCK */

#ifndef WOLFMQTT_NONBLOCK
/* Blocking-build read mock: hands out g_timeout_frame up to g_timeout_after
 * bytes in total, then reports MQTT_CODE_ERROR_TIMEOUT. */
static const byte* g_timeout_frame;
static int g_timeout_after;
static int g_timeout_pos;

static int mock_net_read_then_timeout(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    int n;

    (void)context;
    (void)timeout_ms;
    n = g_timeout_after - g_timeout_pos;
    if (n <= 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    if (n > buf_len) {
        n = buf_len;
    }
    XMEMCPY(buf, g_timeout_frame + g_timeout_pos, (size_t)n);
    g_timeout_pos += n;
    return n;
}

static int run_wait_timeout_after(const byte* frame, int after)
{
    int rc;

    rc = test_init_client();
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT);
    test_net.read = mock_net_read_then_timeout;
    g_timeout_frame = frame;
    g_timeout_after = after;
    g_timeout_pos = 0;
    g_msg_cb_calls = 0;
    return MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
}

/* v3.1.1 QoS 0 PUBLISH: Remaining Length 5, topic "ab", payload "x". */
static const byte g_timeout_publish[] = {
    0x30, 0x05, 0x00, 0x02, 'a', 'b', 'x'
};

/* A blocking read cannot resume a packet: once it times out after consuming
 * part of one, the rest of that packet would be read as a new packet. The
 * wait must fail the connection, not report an ordinary idle timeout. Here
 * one byte of the fixed header arrives before the timeout. */
TEST(wait_message_blocking_timeout_mid_header_fails_connection)
{
    int rc = run_wait_timeout_after(g_timeout_publish, 1);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, g_msg_cb_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* Blocking-build read mock: hands out g_timeout_frame up to g_timeout_after
 * bytes in total, then reports a zero-byte read. */
static int mock_net_read_then_zero(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    int rc = mock_net_read_then_timeout(context, buf, buf_len, timeout_ms);

    return (rc == MQTT_CODE_ERROR_TIMEOUT) ? 0 : rc;
}

/* A zero-byte read after the fixed header arrived leaves the body on the
 * transport, so the stream has lost its framing (MQTT 3.1.1 section 2.2.3)
 * and must be refused for further reads, as after a mid-packet timeout. */
TEST(wait_message_blocking_zero_read_mid_body_loses_stream)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    (void)MqttClient_Flags(&test_client, 0,
        MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT);
    test_net.read = mock_net_read_then_zero;
    g_timeout_frame = g_timeout_publish;
    g_timeout_after = 2; /* fixed header only */
    g_timeout_pos = 0;
    g_msg_cb_calls = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, g_msg_cb_calls);
    ASSERT_TRUE((MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_STREAM_LOST) != 0);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* The same once the fixed header is complete and part of the body is in. */
TEST(wait_message_blocking_timeout_mid_body_fails_connection)
{
    int rc = run_wait_timeout_after(g_timeout_publish, 4);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, g_msg_cb_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}

/* Same for a timeout partway through a streamed payload larger than rx_buf:
 * the rest of the payload would be read as packets. Wire: v3.1.1 QoS 0
 * PUBLISH, Remaining Length 403 (VBI 0x93 0x03), Topic "a", 400 payload
 * bytes; only the first 300 stream bytes arrive before the timeout. */
TEST(wait_message_blocking_timeout_mid_payload_fails_connection)
{
    static byte frame[2 + 3 + 400];
    int rc;

    frame[0] = 0x30;
    frame[1] = 0x93;
    frame[2] = 0x03;
    frame[3] = 0x00;
    frame[4] = 0x01;
    frame[5] = 'a';
    XMEMSET(&frame[6], 'p', sizeof(frame) - 6);

    rc = run_wait_timeout_after(frame, 300);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_STREAM_LOST));
}

/* A timeout before any byte of a packet arrives is an ordinary idle wait and
 * leaves the connection up. */
TEST(wait_message_blocking_idle_timeout_keeps_connection)
{
    int rc = run_wait_timeout_after(g_timeout_publish, 0);

    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
        MQTT_CLIENT_FLAG_IS_CONNECTED));
}
#endif /* !WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_V5
/* The client advertises Topic Alias Maximum 0 and keeps no inbound alias table,
 * so an empty Topic Name paired with a Topic Alias is a non-conforming server
 * PUBLISH that cannot be resolved; it must be rejected, not delivered to the
 * callback with a zero-length topic. This fixed wire fixture reaches the
 * preliminary packet decode used by MqttClient_WaitMessage. */

TEST(wait_message_v5_empty_topic_with_alias_rejected)
{
    int rc;
    int i;
    static const byte publish_v5[] = {
        0x30, 0x07, 0x00, 0x00, 0x03, 0x23, 0x00, 0x01, 'x'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_v5, sizeof(publish_v5));
    g_canned_len = (int)sizeof(publish_v5);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, g_msg_cb_calls);
}

/* The client advertises Topic Alias Maximum 0, so any inbound Topic Alias, even
 * on a non-empty Topic Name, is a non-conforming server PUBLISH. The client
 * keeps no alias table and must reject it rather than accept the alias. Wire:
 * PUBLISH QoS 0, remain=9, topic "ta", props_len=3, TOPIC_ALIAS(35)=1,
 * payload "x". */
TEST(wait_message_v5_topic_alias_with_topic_rejected)
{
    int rc;
    int i;
    static const byte publish_v5[] = {
        0x30, 0x09, 0x00, 0x02, 't', 'a', 0x03, 0x23, 0x00, 0x01, 'x'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_v5, sizeof(publish_v5));
    g_canned_len = (int)sizeof(publish_v5);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, g_msg_cb_calls);
}
#endif /* WOLFMQTT_V5 */

/* Positive control for #6217: with a real msg_cb registered, an incoming QoS 1
 * PUBLISH must still be delivered to the callback AND acknowledged with a
 * PUBACK. The no-callback error is gated on msg_cb == NULL, so the normal
 * acknowledge path must be unchanged. Without this, every new test runs with a
 * NULL callback and only asserts the FALSE direction of g_pubresp_written, so a
 * regression that suppressed ACKs outright would go unnoticed. */
#ifdef WOLFMQTT_V5
#if WOLFMQTT_MAX_QOS >= 1
/* An inbound QoS 1 PUBLISH is a protocol error when WOLFMQTT_MAX_QOS is 0 */
/* Rejects the QoS 1 message (packet_id 7) with a Reason Code that is not valid
 * for PUBACK, and counts every delivery. */
static int g_bad_ack_cb_calls;
static int test_bad_puback_reason_cb(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg_new; (void)msg_done;
    g_bad_ack_cb_calls++;
    if (msg->packet_id == 7) {
        /* 0x01 is not in the PUBACK Reason Code table (MQTT 5.0 3.4.2.1). */
        msg->resp.reason_code = 0x01;
    }
    return MQTT_CODE_SUCCESS;
}

/* A local failure to encode the automatic PUBACK must not leave the wait object
 * parked in the ack state: the next wait has to read new packets instead of
 * retrying the same invalid acknowledgement forever. */
TEST(wait_message_ack_encode_failure_resets_wait_state)
{
    int rc;
    int i;
    /* v5 QoS 1 PUBLISH: remain=9, topic "a", packet_id 7, props len 0,
     * payload "h". Then v5 QoS 0 PUBLISH: remain=5, topic "b", props len 0,
     * payload "z". */
    static const byte frames[] = {
        0x32, 0x07, 0x00, 0x01, 'a', 0x00, 0x07, 0x00, 'h',
        0x30, 0x05, 0x00, 0x01, 'b', 0x00, 'z'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.msg_cb = test_bad_puback_reason_cb;
    g_bad_ack_cb_calls = 0;

    g_pubresp_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frames, sizeof(frames));
    g_canned_len = (int)sizeof(frames);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_PROPERTY, rc);
    ASSERT_EQ(1, g_bad_ack_cb_calls);
    ASSERT_EQ(0, g_pubresp_written);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.read);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.msg.stat.ack);
    ASSERT_EQ(0, test_client.msg.stat.isWriteActive);

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_bad_ack_cb_calls);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */
#endif /* WOLFMQTT_V5 */

/* Serves g_canned_buf, then fails the connection. */
static int mock_net_read_canned_then_error(void *context, byte* buf,
    int buf_len, int timeout_ms)
{
    int n = g_canned_len - g_canned_pos;
    (void)context; (void)timeout_ms;
    if (n <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n > buf_len) {
        n = buf_len;
    }
    XMEMCPY(buf, g_canned_buf + g_canned_pos, n);
    g_canned_pos += n;
    return n;
}

/* A transport failure after part of a packet arrived ends the receive, so
 * the partial packet - which can carry v5 AUTH authentication data - must
 * be scrubbed from rx_buf before the read is released, as it already is for
 * protocol errors. */
TEST(wait_message_network_error_after_partial_read_scrubs_rx_buf)
{
    int rc;
    int i;
    /* v3.1.1 QoS 0 PUBLISH declaring Remaining Length 20; only the first 10
     * bytes arrive before the connection fails. */
    static const byte partial[] = {
        0x30, 0x14, 0x00, 0x01, 't', 'S', 'E', 'C', 'R', 'E'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_net.read = mock_net_read_canned_then_error;
    XMEMCPY(g_canned_buf, partial, sizeof(partial));
    g_canned_len = (int)sizeof(partial);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, test_client.read.isActive);
    for (i = 0; i < TEST_RX_BUF_SIZE; i++) {
        ASSERT_EQ(0, test_rx_buf[i]);
    }
}

#if WOLFMQTT_MAX_QOS >= 1
/* An inbound QoS 1 PUBLISH is a protocol error when WOLFMQTT_MAX_QOS is 0 */
TEST(wait_message_qos1_with_msg_cb_delivers_and_acks)
{
    int rc;
    int i;
    /* v3.1.1 QoS1 PUBLISH: type|qos1=0x32, remain=7, topic "a" (0x0001 'a'),
     * packet_id=7 (0x0007), payload "hi". */
    static const byte publish_qos1[] = { 0x32, 0x07, 0x00, 0x01, 'a',
                                         0x00, 0x07, 'h', 'i' };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    /* Register a real callback so the normal deliver-and-ACK path is taken. */
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;

    g_pubresp_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_qos1, sizeof(publish_qos1));
    g_canned_len = (int)sizeof(publish_qos1);
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    /* The message was delivered to the callback and the PUBACK was sent. */
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_msg_cb_calls > 0);
    ASSERT_TRUE(g_pubresp_written);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

/* Stage `frame` as a server-pushed PUBLISH and drive MqttClient_WaitMessage
 * with a real msg_cb registered, so the message is delivered and the QoS
 * acknowledgement (if any) reaches the wire. The shared run_wait_message_with_
 * frame helper leaves msg_cb NULL, which now short-circuits with an error before
 * the ack selector runs, so it cannot observe which ack a received PUBLISH
 * produces; this variant can. Returns the terminal result. */
static int run_wait_publish_delivered(const byte* frame, int frame_len)
{
    int rc;
    int i;

    rc = test_init_client();
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
#ifdef WOLFMQTT_V5
    /* Decode the v3.1.1-format frames below without expecting v5 properties. */
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;

    g_pubresp_written = 0;
    g_last_ack_written = MQTT_PACKET_TYPE_RESERVED;
    g_last_ack_id = 0;
    g_frames_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frame, (size_t)frame_len);
    g_canned_len = frame_len;
    g_canned_pos = 0;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }
    return rc;
}

/* An incoming PUBLISH is acknowledged, and with which packet type, purely by its
 * QoS. MqttClient_HandlePacket decides this in two steps: it short-circuits with
 * `if (packet_qos == MQTT_QOS_0) break;` before any ack, then selects the ack
 * type with `resp->packet_type = (packet_qos == MQTT_QOS_1) ? PUBACK : PUBREC`.
 * The three tests below pin one QoS each and assert the exact ack the client put
 * on the wire. The mutations they catch:
 *   - `== MQTT_QOS_0` -> `!= MQTT_QOS_0`: a QoS 1/2 PUBLISH takes the no-ack
 *     break and is never acknowledged (caught by the QoS 1 and QoS 2 cases),
 *     while a QoS 0 PUBLISH falls through to emit a spurious PUBREC (caught by
 *     the QoS 0 case).
 *   - `== MQTT_QOS_1` -> `== MQTT_QOS_2`: a QoS 1 PUBLISH is acknowledged with a
 *     PUBREC, breaking the QoS 1 handshake (caught by the QoS 1 case).
 *   - Swapping the selector branches: QoS 1 emits PUBREC and QoS 2 emits PUBACK
 *     (caught by both the QoS 1 and QoS 2 cases).
 * The QoS 1 positive control above only checks g_pubresp_written, which both
 * PUBACK and PUBREC set, so it cannot tell the two ack types apart; these read
 * back the exact type and the echoed packet id. */
TEST(wait_message_qos0_publish_no_ack)
{
    int rc;
    /* v3.1.1 QoS0 PUBLISH: type=0x30, remain=5, topic "a" (0x0001 'a'),
     * payload "hi" (no packet id for QoS 0). */
    static const byte publish_qos0[] = { 0x30, 0x05, 0x00, 0x01, 'a', 'h', 'i' };

    rc = run_wait_publish_delivered(publish_qos0, (int)sizeof(publish_qos0));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_msg_cb_calls > 0);
    /* QoS 0 carries no acknowledgement. Nothing of any type may reach the
     * wire; inverting the QoS 0 guard would emit a spurious PUBREC here. */
    ASSERT_EQ(MQTT_PACKET_TYPE_RESERVED, g_last_ack_written);
    ASSERT_EQ(0, g_frames_written);
}

#if WOLFMQTT_MAX_QOS >= 1
/* An inbound QoS 1 PUBLISH is a protocol error when WOLFMQTT_MAX_QOS is 0 */
TEST(wait_message_qos1_publish_acks_puback)
{
    int rc;
    /* v3.1.1 QoS1 PUBLISH: type|qos1=0x32, remain=7, topic "a" (0x0001 'a'),
     * packet_id=7 (0x0007), payload "hi". */
    static const byte publish_qos1[] = { 0x32, 0x07, 0x00, 0x01, 'a',
                                         0x00, 0x07, 'h', 'i' };

    rc = run_wait_publish_delivered(publish_qos1, (int)sizeof(publish_qos1));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_msg_cb_calls > 0);
    /* QoS 1 completes in one step: a PUBACK echoing the PUBLISH packet id. */
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_ACK, g_last_ack_written);
    ASSERT_EQ(7, g_last_ack_id);
}
#endif /* WOLFMQTT_MAX_QOS >= 1 */

#if WOLFMQTT_MAX_QOS >= 2
TEST(wait_message_qos2_publish_acks_pubrec)
{
    int rc;
    /* v3.1.1 QoS2 PUBLISH: type|qos2=0x34, remain=7, topic "a" (0x0001 'a'),
     * packet_id=9 (0x0009), payload "hi". */
    static const byte publish_qos2[] = { 0x34, 0x07, 0x00, 0x01, 'a',
                                         0x00, 0x09, 'h', 'i' };

    rc = run_wait_publish_delivered(publish_qos2, (int)sizeof(publish_qos2));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_msg_cb_calls > 0);
    /* QoS 2 opens the handshake with a PUBREC echoing the PUBLISH packet id. */
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REC, g_last_ack_written);
    ASSERT_EQ(9, g_last_ack_id);
}
#endif

#if WOLFMQTT_MAX_QOS >= 2
/* [MQTT-4.3.3-10] Until the matching PUBREL is received, a retransmitted QoS 2
 * PUBLISH must be answered with another PUBREC but MUST NOT be delivered to the
 * application a second time. Two identical QoS 2 PUBLISH frames (both packet
 * id 9, no intervening PUBREL) arrive back to back; the message callback must
 * fire exactly once while both frames are acknowledged. Pre-fix the client had
 * no inbound QoS 2 dedup and delivered the duplicate, so g_msg_cb_calls was 2.
 * The dedup this asserts is compiled out below WOLFMQTT_MAX_QOS 2, so the test
 * is capped to match. */
TEST(wait_message_qos2_duplicate_publish_delivered_once)
{
    int rc = MQTT_CODE_SUCCESS;
    int i;
    /* Two v3.1.1 QoS2 PUBLISH frames, both packet_id=9, topic "a", payload
     * "hi": type|qos2=0x34, remain=7. */
    static const byte publish_qos2_dup[] = {
        0x34, 0x07, 0x00, 0x01, 'a', 0x00, 0x09, 'h', 'i',
        0x34, 0x07, 0x00, 0x01, 'a', 0x00, 0x09, 'h', 'i'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;

    g_pubresp_written = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_qos2_dup, sizeof(publish_qos2_dup));
    g_canned_len = (int)sizeof(publish_qos2_dup);
    g_canned_pos = 0;

    /* Each successful WaitMessage returns after one frame, so pump until both
     * staged frames are consumed or a real error is hit. */
    for (i = 0; i < 40 && g_canned_pos < g_canned_len; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
        if (rc != MQTT_CODE_SUCCESS && rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }

    /* Both PUBLISHes were acknowledged with a PUBREC, but the retransmit must
     * not have reached the application. */
    ASSERT_TRUE(g_pubresp_written);
    ASSERT_EQ(1, g_msg_cb_calls);
}

#ifdef WOLFMQTT_V5
/* Rejects every delivery with a v5 failure reason, which HandlePacket copies
 * into the outgoing PUBREC. */
static int test_reject_message_cb(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg_new; (void)msg_done;
    g_msg_cb_calls++;
    msg->resp.reason_code = MQTT_REASON_NOT_AUTHORIZED;
    return MQTT_CODE_SUCCESS;
}

/* [MQTT-4.3.3] A PUBREC carrying a reason code >= 0x80 ends the QoS 2 exchange:
 * no PUBREL follows, and the sender may reuse the packet id immediately. The
 * receiver must therefore NOT record that id as awaiting PUBREL - the entry
 * would never be cleared, holding a dedup slot forever and suppressing the next
 * PUBLISH that legitimately reuses the id. Two v5 QoS 2 PUBLISHes share packet
 * id 9; the callback rejects both, so both must reach the application. */
TEST(wait_message_qos2_rejected_publish_not_deduped)
{
    int rc = MQTT_CODE_SUCCESS;
    int i;
    /* Two v5 QoS2 PUBLISH frames, both packet_id=9, topic "a", prop_len=0,
     * payload "hi": type|qos2=0x34, remain=8. */
    static const byte publish_v5_qos2[] = {
        0x34, 0x08, 0x00, 0x01, 'a', 0x00, 0x09, 0x00, 'h', 'i',
        0x34, 0x08, 0x00, 0x01, 'a', 0x00, 0x09, 0x00, 'h', 'i'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_client.msg_cb = test_reject_message_cb;
    g_msg_cb_calls = 0;

    g_pubresp_written = 0;
    g_last_ack_written = MQTT_PACKET_TYPE_RESERVED;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, publish_v5_qos2, sizeof(publish_v5_qos2));
    g_canned_len = (int)sizeof(publish_v5_qos2);
    g_canned_pos = 0;

    for (i = 0; i < 40 && g_canned_pos < g_canned_len; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
        if (rc != MQTT_CODE_SUCCESS && rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }

    /* The rejected id was never tracked, so the second PUBLISH is a fresh
     * message and must be delivered, not suppressed as a duplicate. */
    ASSERT_EQ(2, g_msg_cb_calls);
    ASSERT_EQ(0, test_client.recv_qos2_pending[0]);

    /* Both were answered with a rejecting PUBREC. The second one carries the
     * reason only because its delivery actually happened; a suppressed
     * redelivery would leave the reason at success and shorten the frame. */
    ASSERT_TRUE(g_pubresp_written);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REC, g_last_ack_written);
    ASSERT_EQ(9, g_last_ack_id);
    /* v5 PUBREC: type, remain, id hi, id lo, reason. */
    ASSERT_EQ(5, connect_mock_xfer);
    ASSERT_EQ(MQTT_REASON_NOT_AUTHORIZED, connect_mock_sent[4]);
}
#endif /* WOLFMQTT_V5 */

/* [MQTT-4.3.3-10] A QoS 2 Packet Identifier is only suppressed as a duplicate
 * until its PUBREL arrives. After PUBREL the receiver must treat a PUBLISH
 * with the same identifier as a new Application Message and deliver it.
 * v3.1.1 frames: PUBLISH QoS 2 topic "a" id 9 payload "hi" (0x34, remain 7),
 * PUBREL id 9 (0x62, remain 2), then the same PUBLISH again. */
TEST(wait_message_qos2_pubrel_releases_dedup_entry)
{
    int rc = MQTT_CODE_SUCCESS;
    int i;
    static const byte frames[] = {
        0x34, 0x07, 0x00, 0x01, 'a', 0x00, 0x09, 'h', 'i',
        0x62, 0x02, 0x00, 0x09,
        0x34, 0x07, 0x00, 0x01, 'a', 0x00, 0x09, 'h', 'i'
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client.msg_cb = test_accept_message_cb;
    g_msg_cb_calls = 0;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, frames, sizeof(frames));
    g_canned_len = (int)sizeof(frames);
    g_canned_pos = 0;

    for (i = 0; i < 40 && g_canned_pos < g_canned_len; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
        if (rc != MQTT_CODE_SUCCESS && rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    ASSERT_EQ(g_canned_len, g_canned_pos);
    ASSERT_EQ(2, g_msg_cb_calls);
    /* The second exchange is awaiting its own PUBREL */
    ASSERT_EQ(9, test_client.recv_qos2_pending[0]);
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* The four PUBLISH-response packet types (PUBACK 4, PUBREC 5, PUBREL 6,
 * PUBCOMP 7) all decode through the same branch of MqttClient_HandlePacket, but
 * only PUBREC and PUBREL may advance the QoS handshake. The branch gates this
 * with `if (type != PUBREC && type != PUBREL) break;` before the
 * `resp->packet_type = type + 1` next-ack arithmetic, so an incoming:
 *   - PUBREC  (5) must emit a PUBREL  (6),
 *   - PUBREL  (6) must emit a PUBCOMP (7),
 *   - PUBACK  (4) must emit nothing (a QoS 1 transaction is already complete;
 *     advancing would put a spurious PUBREC on the wire), and
 *   - PUBCOMP (7) must emit nothing (a QoS 2 transaction is complete).
 * Each test drives one response type through MqttClient_WaitMessage and checks
 * the exact ack the client wrote. The mutations these catch:
 *   - Deleting the filter is caught by the PUBACK case: type 4 then advances to
 *     type 5 PUBREC, a valid pub-resp frame, which is written to the wire.
 *   - Widening the filter (&& -> ||, or == in place of one !=) is caught by the
 *     PUBREC and PUBREL cases: the handshake stops advancing and no PUBREL or
 *     PUBCOMP is emitted.
 * The PUBCOMP case cannot detect filter deletion on its own: a deleted filter
 * computes type 8 SUBSCRIBE, which the MqttIsPubRespPacket gate in
 * MqttClient_WaitType (src/mqtt_client.c) refuses to write, so nothing reaches
 * the wire either way. It still pins the correct terminal no-ack behavior and,
 * via g_frames_written, would catch any change that turned a PUBCOMP into an
 * outbound frame. The shared helper forces protocol level 4 so these v3.1.1
 * frames carry no reason code or properties. */
TEST(wait_message_pubrec_emits_pubrel)
{
    int rc;
    /* PUBREC v3.1.1: type=0x50, remain=2, packet_id=5. */
    static const byte pubrec[] = { 0x50, 0x02, 0x00, 0x05 };

    rc = run_wait_message_with_frame(pubrec, (int)sizeof(pubrec));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_REL, g_last_ack_written);
}

#ifdef WOLFMQTT_V5
/* [MQTT-3.6.2.1] permits 0x92 in PUBREL when the receiver has no matching
 * outbound QoS 2 flow. This fixed wire fixture is an unsolicited successful
 * PUBREC; the exact response must report that its Packet Identifier is unknown. */
TEST(wait_message_v5_unmatched_pubrec_reports_unknown_id)
{
    int rc;
    int i;
    static const byte pubrec[] = { 0x50, 0x02, 0x12, 0x34 };
    static const byte expected_pubrel[] = {
        0x62, 0x03, 0x12, 0x34, MQTT_REASON_PACKET_ID_NOT_FOUND
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(expected_pubrel), connect_mock_xfer);
    ASSERT_MEM_EQ(expected_pubrel, connect_mock_sent,
        sizeof(expected_pubrel));
}

#if WOLFMQTT_MAX_QOS >= 2
/* MQTT 5.0 section 3.6.2.1: 0x92 (Packet Identifier not found) reports a
 * Session State mismatch. A PUBREC for a QoS 2 PUBLISH this client still has
 * in flight (e.g. one re-sent by a resumed Session, which registers no
 * waiter) names an identifier the client owns, so its PUBREL carries
 * Success. v5 PUBREL Success with no properties may omit the Reason Code
 * (section 3.6.2.1), giving 0x62 0x02 <id>. */
TEST(wait_message_v5_owned_pubrec_without_waiter_reports_success)
{
    int rc;
    int i;
    static const byte pubrec[] = { 0x50, 0x02, 0x12, 0x34 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    /* The client's own QoS 2 PUBLISH 0x1234 is awaiting its PUBCOMP */
    test_client.send_inflight[0].packet_id = 0x1234;
    test_client.send_inflight[0].ack_type =
        (byte)MQTT_PACKET_TYPE_PUBLISH_COMP;
    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, pubrec, sizeof(pubrec));
    g_canned_len = (int)sizeof(pubrec);
    g_canned_pos = 0;
    connect_mock_xfer = 0;
    XMEMSET(connect_mock_sent, 0, sizeof(connect_mock_sent));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(connect_mock_xfer >= 4);
    ASSERT_EQ(0x62, connect_mock_sent[0]);
    ASSERT_EQ(0x12, connect_mock_sent[2]);
    ASSERT_EQ(0x34, connect_mock_sent[3]);
    if (connect_mock_xfer > 4) {
        ASSERT_EQ(MQTT_REASON_SUCCESS, connect_mock_sent[4]);
    }
}
#endif
#endif /* WOLFMQTT_V5 */

TEST(wait_message_pubrel_emits_pubcomp)
{
    int rc;
    /* PUBREL v3.1.1: type=0x62 (reserved flags 0x2 are required for PUBREL),
     * remain=2, packet_id=6. */
    static const byte pubrel[] = { 0x62, 0x02, 0x00, 0x06 };

    rc = run_wait_message_with_frame(pubrel, (int)sizeof(pubrel));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_PACKET_TYPE_PUBLISH_COMP, g_last_ack_written);
}

TEST(wait_message_puback_emits_no_ack)
{
    int rc;
    /* PUBACK v3.1.1: type=0x40, remain=2, packet_id=4. */
    static const byte puback[] = { 0x40, 0x02, 0x00, 0x04 };

    rc = run_wait_message_with_frame(puback, (int)sizeof(puback));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_PACKET_TYPE_RESERVED, g_last_ack_written);
    /* Nothing of any type may reach the wire. Pre-fix (filter deleted) a
     * spurious PUBREC was emitted here. */
    ASSERT_EQ(0, g_frames_written);
}

TEST(wait_message_pubcomp_emits_no_ack)
{
    int rc;
    /* PUBCOMP v3.1.1: type=0x70, remain=2, packet_id=7. */
    static const byte pubcomp[] = { 0x70, 0x02, 0x00, 0x07 };

    rc = run_wait_message_with_frame(pubcomp, (int)sizeof(pubcomp));

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_PACKET_TYPE_RESERVED, g_last_ack_written);
    /* A completed QoS 2 transaction emits no further frame of any type. */
    ASSERT_EQ(0, g_frames_written);
}

/* ============================================================================
 * Automatic keep-alive (PINGREQ) scheduling Tests
 * ============================================================================ */

#ifndef WOLFMQTT_NO_TIME
static int g_pingreq_writes;

/* Counts PINGREQ frames (fixed header C0 00) written to the wire. */
static int mock_net_write_count_ping(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf != NULL && buf_len >= 2 && buf[0] == 0xC0 && buf[1] == 0x00) {
        g_pingreq_writes++;
    }
    return buf_len;
}

/* Read side never delivers a packet, so the wait path stays idle. */
static int mock_net_read_timeout(void *context, byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_ERROR_TIMEOUT;
}

TEST(wait_message_auto_pings_on_keepalive_deadline)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Outbound link idle well past the negotiated keep-alive: the wait path
     * must inject a PINGREQ on its own. last_tx_time=0 with a real clock makes
     * the elapsed interval far exceed keep_alive_sec. */
    test_client.keep_alive_sec = 1;
    test_client.last_tx_time = 0;

    rc = MqttClient_WaitMessage(&test_client, 0);

    /* The core scheduled the keep-alive PINGREQ itself. The mock never answers
     * with a PINGRESP, so the unanswered ping is surfaced as a network error
     * (not a plain timeout) so callers can tell a dead link from an idle one. */
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_TRUE(g_pingreq_writes >= 1);

    /* With the timer now ahead of the clock (simulated fresh activity), a
     * second call must not ping again; with no ping due the wait reports an
     * ordinary idle timeout. This also covers the backward-clock re-baseline
     * guard. */
    g_pingreq_writes = 0;
    test_client.last_tx_time = 0xFFFFFFFFUL;
    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    ASSERT_EQ(0, g_pingreq_writes);
}

TEST(wait_message_no_autoping_when_keepalive_zero)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Keep-alive of zero disables the mechanism entirely. */
    test_client.keep_alive_sec = 0;
    test_client.last_tx_time = 0;

    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    ASSERT_EQ(0, g_pingreq_writes);
}

TEST(wait_message_no_autoping_when_flag_disables)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* A non-zero keep-alive is negotiated (so the broker still enforces it) and
     * the link is idle well past the deadline, but the application disabled the
     * core scheduler at runtime because it sends its own PINGREQ. No auto-ping
     * must be emitted, and the idle wait reports a plain timeout rather than a
     * keep-alive network error. */
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_NO_AUTO_KEEPALIVE);
    test_client.keep_alive_sec = 1;
    test_client.last_tx_time = 0;

    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    ASSERT_EQ(0, g_pingreq_writes);

    /* Clearing the flag re-enables the scheduler on the same client. */
    (void)MqttClient_Flags(&test_client, MQTT_CLIENT_FLAG_NO_AUTO_KEEPALIVE, 0);
    g_pingreq_writes = 0;
    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_TRUE(g_pingreq_writes >= 1);
}

TEST(wait_message_auto_pings_before_full_interval_with_margin)
{
    int rc;
    word32 now;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Idle for 90s of a 100s keep-alive: past the ~3/4 (75s) margin but short
     * of the full interval. The ping must fire early, not wait for the hard
     * deadline. This fails if the trigger is elapsed >= keep_alive_sec. Clamp
     * the subtraction so a monotonic clock near zero does not underflow
     * last_tx_time and silently exercise the backward-clock guard instead. */
    now = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_sec = 100;
    test_client.last_tx_time = (now > 90) ? (now - 90) : 0;

    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_TRUE(g_pingreq_writes >= 1);
}

TEST(wait_message_no_autoping_when_link_recently_active)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Outbound link active within the interval: elapsed (now - last_tx_time)
     * is small and stays below keep_alive_sec, so the elapsed >= keep_alive
     * branch must not fire. Exercises the common steady-state no-ping path. */
    test_client.keep_alive_sec = 3600;
    test_client.last_tx_time = WOLFMQTT_GET_TIME_S();

    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);
    ASSERT_EQ(0, g_pingreq_writes);
}

TEST(packet_write_refreshes_last_tx_time)
{
    int rc;
    word32 before;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Exercise the real MqttPacket_Write idle-timer stamp instead of poking
     * last_tx_time directly. With auto-ping armed, a full control-packet write
     * must record the send time so later outbound traffic defers the ping. The
     * PINGRESP never arrives, but the PINGREQ still writes through
     * MqttPacket_Write, which stamps last_tx_time on completion. */
    test_client.keep_alive_sec = 60;
    test_client.last_tx_time = 0; /* stale baseline the write must overwrite */

    before = WOLFMQTT_GET_TIME_S();
    (void)MqttClient_Ping(&test_client);

    /* The packet really went out, and the write path refreshed the timer to
     * roughly now (far above the seeded zero). */
    ASSERT_TRUE(g_pingreq_writes >= 1);
    ASSERT_TRUE(test_client.last_tx_time >= before);
}

TEST(packet_write_skips_last_tx_time_when_keepalive_zero)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Negative guard: with keep-alive disabled the write path must skip the
     * clock read entirely, so a full packet write leaves last_tx_time untouched
     * even though the PINGREQ itself is sent. Guards the keep_alive_sec != 0
     * condition on the stamp. */
    test_client.keep_alive_sec = 0;
    test_client.last_tx_time = 0;

    (void)MqttClient_Ping(&test_client);

    ASSERT_TRUE(g_pingreq_writes >= 1);
    ASSERT_EQ(0, test_client.last_tx_time);
}

TEST(wait_message_no_autoping_during_partial_read)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Deadline is well past, but a packet read is in progress: the ping must
     * not be injected mid-packet. Guards the partial-read check. */
    test_client.keep_alive_sec = 1;
    test_client.last_tx_time = 0;
    test_client.packet.stat = MQTT_PK_READ_HEAD;

    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(0, g_pingreq_writes);
    /* The guard must not swallow the wait result: it still reports the idle
     * read timeout rather than an unexpected success or wrong error. */
    ASSERT_EQ(MQTT_CODE_ERROR_TIMEOUT, rc);

    /* Restore so the state machine is clean for later assertions. */
    test_client.packet.stat = MQTT_PK_BEGIN;
}

TEST(wait_message_no_autoping_during_partial_payload)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Deadline is well past and the fixed header has been fully read
     * (packet.stat == MQTT_PK_BEGIN), but a payload read is still in progress
     * on the wait object. The ping must not be injected mid-payload; the
     * MQTT_PK_READ_HEAD guard alone does not cover this case. */
    test_client.keep_alive_sec = 1;
    test_client.last_tx_time = 0;
    test_client.packet.stat = MQTT_PK_BEGIN;
    test_client.msg.publish.stat.read = MQTT_MSG_PAYLOAD2;

    rc = MqttClient_WaitMessage(&test_client, 0);
    /* The guard suppressed the ping regardless of how the resumed read ends. */
    ASSERT_EQ(0, g_pingreq_writes);
    (void)rc;

    /* Restore so the state machine is clean for later assertions. */
    test_client.msg.publish.stat.read = MQTT_MSG_BEGIN;
}

#ifdef WOLFMQTT_MULTITHREAD
TEST(wait_message_no_autoping_when_read_active)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Deadline is well past, but a read is flagged active - under
     * WOLFMQTT_MULTITHREAD another thread would hold lockRecv and be advancing
     * client->packet. The mid-transfer guard, evaluated under lockClient, must
     * see read.isActive and suppress the ping (short-circuiting before it reads
     * packet.stat). Exercises the MULTITHREAD-only branch of the guard. */
    test_client.keep_alive_sec = 1;
    test_client.last_tx_time = 0;
    test_client.packet.stat = MQTT_PK_BEGIN; /* isActive alone must suppress */
    test_client.read.isActive = 1;

    rc = MqttClient_WaitMessage(&test_client, 0);

    /* No auto-ping was injected while a read was active. */
    ASSERT_EQ(0, g_pingreq_writes);
    (void)rc;

    /* Restore so the state machine is clean for later assertions. */
    test_client.read.isActive = 0;
}
#endif /* WOLFMQTT_MULTITHREAD */

TEST(wait_message_resumes_inflight_ping)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_timeout;

    /* Simulate a ping exchange left in progress (a WOLFMQTT_NONBLOCK ping whose
     * PINGRESP had not yet arrived), with the interval not yet re-elapsed. The
     * wait path must resume and complete that exchange instead of leaving the
     * ping state machine stuck at MQTT_MSG_WAIT and later re-entering it with
     * stale state. */
    test_client.keep_alive_sec = 3600;
    test_client.last_tx_time = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;

    rc = MqttClient_WaitMessage(&test_client, 0);

    /* Resume drove Ping_ex, which reset the state machine. No new PINGREQ was
     * encoded (the original was already sent), and the unanswered wait surfaced
     * as a network error. */
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.keep_alive_ping.stat.write);
    ASSERT_EQ(0, g_pingreq_writes);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
}

#ifdef WOLFMQTT_NONBLOCK
TEST(wait_message_nonblock_returns_continue_for_deferred_ping)
{
    int rc;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The keep-alive PINGREQ the wait path injects is a Control Packet
     * like any other, so it needs the post-CONNECT state [MQTT-3.1.0-1].
     * In practice keep_alive_sec is only armed by an accepted CONNACK. */
    test_client_connect_sent();

    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;

    /* An auto keep-alive ping is mid-exchange (PINGREQ already sent, PINGRESP
     * not yet arrived). The read side reports would-block, so under
     * WOLFMQTT_NONBLOCK the resumed ping cannot complete. WaitMessage must
     * return MQTT_CODE_CONTINUE to the caller rather than swallowing it (the
     * "&& rc != MQTT_CODE_CONTINUE" guard is compiled out under NONBLOCK), and
     * leave the ping in-flight so a later call resumes it. This is the caller-
     * visible liveness handoff that the blocking build deliberately hides. */
    test_client.keep_alive_sec = 3600;
    test_client.last_tx_time = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_ping_sent = test_client.last_tx_time;
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;

    rc = MqttClient_WaitMessage(&test_client, 0);

    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    /* Ping stays mid-exchange; no new PINGREQ was encoded. */
    ASSERT_EQ(MQTT_MSG_WAIT, test_client.keep_alive_ping.stat.write);
    ASSERT_EQ(0, g_pingreq_writes);

    /* Restore so the state machine is clean for later assertions. */
    test_client.keep_alive_ping.stat.write = MQTT_MSG_BEGIN;
}
#endif /* WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
/* MQTT 3.1.1 and 5.0 section 3.1.2.10: a Client that does not receive a
 * PINGRESP within a reasonable time should close the Network Connection. An
 * auto keep-alive PINGREQ sent two Keep Alive periods ago with no PINGRESP
 * since must end the connection, not return MQTT_CODE_CONTINUE forever. */
TEST(wait_message_nonblock_expired_keepalive_ping_disconnects)
{
    int rc;
    word32 now;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_disconnect_calls = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;
    test_net.disconnect = mock_net_disconnect_counting;

    now = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_sec = 10;
    test_client.last_tx_time = now;
    test_client.keep_alive_ping_sent = now - 20;
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;

    rc = MqttClient_WaitMessage(&test_client, 0);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_disconnect_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.keep_alive_ping.stat.write);
}
#endif /* WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
/* The keep-alive deadline must not discard a PINGRESP that is already
 * available: MQTT 3.1.1 and 5.0 section 3.13, a PINGRESP shows the Server is
 * alive. The pending ping is resumed first and the connection closed only if
 * the PINGRESP is still missing. */
TEST(wait_message_nonblock_keepalive_reads_pingresp_before_deadline_close)
{
    int rc;
    word32 now;
    static const byte pingresp[] = { 0xD0, 0x00 };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_disconnect_calls = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_canned;
    test_net.disconnect = mock_net_disconnect_counting;
    XMEMCPY(g_canned_buf, pingresp, sizeof(pingresp));
    g_canned_len = (int)sizeof(pingresp);
    g_canned_pos = 0;

    now = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_sec = 10;
    test_client.last_tx_time = now;
    test_client.keep_alive_ping_sent = now - 20;
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;

    rc = MqttClient_WaitMessage(&test_client, 0);

    ASSERT_NE(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, g_disconnect_calls);
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.keep_alive_ping.stat.write);
}

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_THREAD_ID_T)
/* An expired keep-alive ping on a thread that owns a paused write cannot close
 * the transport (MqttClient_NetDisconnect_Wait refuses to self-deadlock). The
 * connection must still be reported down and refuse further I/O, not stay
 * marked connected behind the network error. */
TEST(wait_message_expired_keepalive_teardown_refused_marks_unusable)
{
    int rc;
    word32 now;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_disconnect_calls = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;
    test_net.disconnect = mock_net_disconnect_counting;

    now = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_sec = 10;
    test_client.last_tx_time = now;
    test_client.keep_alive_ping_sent = now - 20;
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;
    /* This thread owns a paused application write. */
    test_client.write.isActive = 1;
    test_client.write_owner = WOLFMQTT_THREAD_SELF();
    test_client.write_owner_valid = 1;

    rc = MqttClient_WaitMessage(&test_client, 0);

    test_client.write.isActive = 0;
    test_client.write_owner_valid = 0;
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, g_disconnect_calls);
    ASSERT_EQ(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_STREAM_LOST));
}
#endif

#ifdef WOLFMQTT_MULTITHREAD
/* Multithreaded form of the case above: another thread's reader received the
 * PINGRESP and marked the keep-alive ping's pending response done, while the
 * ping's own state machine still waits. The owner must observe that response
 * rather than expire the ping past the deadline. */
TEST(wait_message_keepalive_honors_pingresp_done_by_other_reader)
{
    int rc;
    word32 now;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);

    g_disconnect_calls = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;
    test_net.disconnect = mock_net_disconnect_counting;

    now = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_sec = 10;
    test_client.last_tx_time = now;
    test_client.keep_alive_ping_sent = now - 20;
    XMEMSET(&test_client.keep_alive_ping, 0,
        sizeof(test_client.keep_alive_ping));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_RespList_Add(&test_client,
        MQTT_PACKET_TYPE_PING_RESP, 0, &test_client.keep_alive_ping.pendResp,
        &test_client.keep_alive_ping));
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;
    /* As set by the other thread's reader on a PINGRESP. */
    test_client.keep_alive_ping.pendResp.packet_ret = MQTT_CODE_SUCCESS;
    test_client.keep_alive_ping.pendResp.packetDone = 1;

    rc = MqttClient_WaitMessage(&test_client, 0);

    ASSERT_NE(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0, g_disconnect_calls);
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.keep_alive_ping.stat.write);
    ASSERT_TRUE(test_client.firstPendResp == NULL);
}
#endif /* WOLFMQTT_MULTITHREAD */

/* The client clock counts whole seconds, so a PINGREQ sent exactly
 * keep_alive_sec ticks ago may have been sent less than a full Keep Alive
 * period ago (MQTT 3.1.1 and 5.0 section 3.1.2.10). It must not expire until
 * one more tick has passed. */
TEST(wait_message_nonblock_keepalive_ping_not_expired_at_boundary)
{
    int rc = MQTT_CODE_SUCCESS;
    int tries;
    word32 now = 0;

    for (tries = 0; tries < 3; tries++) {
        ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
        test_client_connect_sent();
        (void)MqttClient_Flags(&test_client, 0,
            MQTT_CLIENT_FLAG_IS_CONNECTED);
        g_disconnect_calls = 0;
        test_net.write = mock_net_write_count_ping;
        test_net.read = mock_net_read_wouldblock;
        test_net.disconnect = mock_net_disconnect_counting;

        now = WOLFMQTT_GET_TIME_S();
        test_client.keep_alive_sec = 10;
        test_client.last_tx_time = now;
        test_client.keep_alive_ping_sent = now - 10;
        test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;

        rc = MqttClient_WaitMessage(&test_client, 0);
        /* Retry if the clock ticked during the call. */
        if (WOLFMQTT_GET_TIME_S() == now) {
            break;
        }
    }
    ASSERT_TRUE(tries < 3);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(0, g_disconnect_calls);
    ASSERT_EQ(MQTT_MSG_WAIT, test_client.keep_alive_ping.stat.write);
    test_client.keep_alive_ping.stat.write = MQTT_MSG_BEGIN;
}

static int g_ping_write_defer;

/* Defers the first g_ping_write_defer writes, then accepts and counts. */
static int mock_net_write_defer_ping(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    if (g_ping_write_defer > 0) {
        g_ping_write_defer--;
        return MQTT_CODE_CONTINUE;
    }
    return mock_net_write_count_ping(context, buf, buf_len, timeout_ms);
}

/* The PINGRESP can only be expected once the PINGREQ has been sent (MQTT 3.1.1
 * and 5.0 section 3.1.2.10). A keep-alive PINGREQ whose nonblocking write
 * finishes late must get a full Keep Alive period from then, not be expired
 * by the time its write started. */
TEST(wait_message_nonblock_keepalive_window_starts_after_deferred_write)
{
    int rc;
    word32 now;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    g_disconnect_calls = 0;
    g_pingreq_writes = 0;
    g_ping_write_defer = 1;
    test_net.write = mock_net_write_defer_ping;
    test_net.read = mock_net_read_wouldblock;
    test_net.disconnect = mock_net_disconnect_counting;

    now = WOLFMQTT_GET_TIME_S();
    test_client.keep_alive_sec = 10;
    test_client.last_tx_time = now - 20;

    /* The PINGREQ write starts and is deferred. */
    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(MQTT_MSG_HEADER, test_client.keep_alive_ping.stat.write);
    ASSERT_EQ(0, g_pingreq_writes);

    /* It finishes two Keep Alive periods after it started. */
    test_client.keep_alive_ping_sent = now - 20;
    rc = MqttClient_WaitMessage(&test_client, 0);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(1, g_pingreq_writes);
    ASSERT_EQ(0, g_disconnect_calls);
    ASSERT_NE(0, (int)(MqttClient_Flags(&test_client, 0, 0) &
                       MQTT_CLIENT_FLAG_IS_CONNECTED));
    ASSERT_EQ(MQTT_MSG_WAIT, test_client.keep_alive_ping.stat.write);
    ASSERT_TRUE(test_client.keep_alive_ping_sent >= now);
    (void)MqttClient_CancelMessage(&test_client,
        (MqttObject*)&test_client.keep_alive_ping);
}
#endif /* WOLFMQTT_NONBLOCK */

#ifdef WOLFMQTT_NONBLOCK
/* A MqttClient_Ping still waiting for its PINGRESP belongs to the old Network
 * Connection. MqttClient_Connect must cancel it, as it does the auto
 * keep-alive ping, so the next MqttClient_Ping sends a new PINGREQ instead of
 * waiting on a response the previous connection will never deliver. */
TEST(connect_cancels_pending_app_ping)
{
    int rc;
    int i;
    MqttConnect connect;
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client_connect_sent();
    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;

    rc = MqttClient_Ping(&test_client);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(1, g_pingreq_writes);
    ASSERT_NE(MQTT_MSG_BEGIN, test_client.ping.stat.write);

    /* Reconnect on a new Network Connection. */
    (void)MqttClient_Flags(&test_client, MQTT_CLIENT_FLAG_CONNECT_SENT, 0);
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;
    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 0;
    connect.clean_session = 1;
    connect.client_id = "test_client";
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.ping.stat.write);
    ASSERT_EQ(0, test_client.ping.stat.isReadActive);
    ASSERT_EQ(0, test_client.ping.stat.isWriteActive);

    test_net.read = mock_net_read_wouldblock;
    rc = MqttClient_Ping(&test_client);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(2, g_pingreq_writes);
}

#ifdef WOLFMQTT_MULTITHREAD
static void* app_ping_thread(void* arg)
{
    int* rc = (int*)arg;

    *rc = MqttClient_Ping(&test_client);
    return NULL;
}

#ifdef WOLFMQTT_THREAD_ID_T
/* Shared by the PINGREQ writer thread and the test thread; every field is
 * accessed with mutex held. */
typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int ping_in_write;     /* the PINGREQ write has started and is held */
    int release_ping;      /* the test lets the held PINGREQ write finish */
    int write_overlap;     /* a write started while the PINGREQ was held */
    int disconnect_writes;
    int sync_error;
} SlowPingCtx;

static SlowPingCtx g_slow_ping;

/* Holds a PINGREQ write open until the test releases it and flags any write
 * that starts meanwhile. */
static int mock_net_write_slow_ping(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    SlowPingCtx* sp = &g_slow_ping;

    (void)context;
    (void)timeout_ms;
    if (pthread_mutex_lock(&sp->mutex) != 0) {
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (sp->ping_in_write) {
        sp->write_overlap = 1;
    }
    if (buf != NULL && buf_len >= 1 && buf[0] == 0xE0) {
        sp->disconnect_writes++;
    }
    if (buf != NULL && buf_len >= 2 && buf[0] == 0xC0 && buf[1] == 0x00) {
        sp->ping_in_write = 1;
        if (pthread_cond_broadcast(&sp->cond) != 0) {
            sp->sync_error = 1;
        }
        while (sp->sync_error == 0 && sp->release_ping == 0) {
            if (pthread_cond_wait(&sp->cond, &sp->mutex) != 0) {
                sp->sync_error = 1;
            }
        }
        sp->ping_in_write = 0;
    }
    if (pthread_mutex_unlock(&sp->mutex) != 0) {
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return buf_len;
}

/* MqttClient_Disconnect must not cancel a MqttClient_Ping that another thread
 * is still executing: that would reset its state and release the write lock
 * it holds, letting the DISCONNECT be encoded into tx_buf and written while
 * the PINGREQ write is still in progress. */
TEST(disconnect_leaves_app_ping_active_in_other_thread)
{
    int rc;
    int ping_rc = MQTT_CODE_ERROR_SYSTEM;
    int i;
    pthread_t ping_thread;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    XMEMSET(&g_slow_ping, 0, sizeof(g_slow_ping));
    ASSERT_EQ(0, pthread_mutex_init(&g_slow_ping.mutex, NULL));
    ASSERT_EQ(0, pthread_cond_init(&g_slow_ping.cond, NULL));
    test_net.write = mock_net_write_slow_ping;
    test_net.read = mock_net_read_wouldblock;

    ASSERT_EQ(0, pthread_create(&ping_thread, NULL, app_ping_thread,
        &ping_rc));
    ASSERT_EQ(0, pthread_mutex_lock(&g_slow_ping.mutex));
    while (g_slow_ping.ping_in_write == 0 && g_slow_ping.sync_error == 0) {
        ASSERT_EQ(0, pthread_cond_wait(&g_slow_ping.cond,
            &g_slow_ping.mutex));
    }
    ASSERT_EQ(0, pthread_mutex_unlock(&g_slow_ping.mutex));

    /* The PINGREQ write is held open: the other thread owns lockSend */
    rc = MqttClient_Disconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(MQTT_MSG_HEADER, test_client.ping.stat.write);
    ASSERT_EQ(1, test_client.ping.stat.isWriteActive);

    ASSERT_EQ(0, pthread_mutex_lock(&g_slow_ping.mutex));
    g_slow_ping.release_ping = 1;
    ASSERT_EQ(0, pthread_cond_broadcast(&g_slow_ping.cond));
    ASSERT_EQ(0, pthread_mutex_unlock(&g_slow_ping.mutex));
    ASSERT_EQ(0, pthread_join(ping_thread, NULL));
    ASSERT_EQ(MQTT_CODE_CONTINUE, ping_rc);

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Disconnect(&test_client);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, pthread_mutex_lock(&g_slow_ping.mutex));
    ASSERT_EQ(0, g_slow_ping.write_overlap);
    ASSERT_EQ(1, g_slow_ping.disconnect_writes);
    ASSERT_EQ(0, g_slow_ping.sync_error);
    ASSERT_EQ(0, pthread_mutex_unlock(&g_slow_ping.mutex));
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.ping.stat.write);
    ASSERT_TRUE(test_client.firstPendResp == NULL);
    ASSERT_EQ(0, pthread_cond_destroy(&g_slow_ping.cond));
    ASSERT_EQ(0, pthread_mutex_destroy(&g_slow_ping.mutex));
}
#else
/* Every write would block, so a PINGREQ stays paused holding lockSend. */
static int mock_net_write_always_wouldblock(void *context, const byte* buf,
    int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_CONTINUE;
}

/* Without thread identities the owner of a held lock is unknown. A ping
 * paused by another thread holding lockSend must then be left to that
 * thread: cancelling it would release a lock this thread does not own. */
TEST(disconnect_leaves_paused_app_ping_without_thread_ids)
{
    int rc;
    int ping_rc = MQTT_CODE_ERROR_SYSTEM;
    pthread_t ping_thread;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    test_net.write = mock_net_write_always_wouldblock;
    test_net.read = mock_net_read_wouldblock;

    ASSERT_EQ(0, pthread_create(&ping_thread, NULL, app_ping_thread,
        &ping_rc));
    ASSERT_EQ(0, pthread_join(ping_thread, NULL));
    ASSERT_EQ(MQTT_CODE_CONTINUE, ping_rc);
    ASSERT_EQ(MQTT_MSG_HEADER, test_client.ping.stat.write);
    ASSERT_EQ(1, test_client.ping.stat.isWriteActive);

    rc = MqttClient_Disconnect(&test_client);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(MQTT_MSG_HEADER, test_client.ping.stat.write);
    ASSERT_EQ(1, test_client.ping.stat.isWriteActive);

    /* Release the paused ping as its owner would */
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_CancelMessage(&test_client,
        (MqttObject*)&test_client.ping));
}
#endif /* WOLFMQTT_THREAD_ID_T */

/* The cancel decision and the cancel are one step: a thread entering
 * MqttClient_Ping while a connect or disconnect cancels the ping object is
 * refused before it touches the object or the network. */
TEST(app_ping_refused_while_cancel_in_progress)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;

    test_client.ping_cancelling = 1;
    rc = MqttClient_Ping(&test_client);
    test_client.ping_cancelling = 0;
    ASSERT_EQ(MQTT_CODE_ERROR_STAT, rc);
    ASSERT_EQ(0, g_pingreq_writes);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.ping.stat.write);
    ASSERT_EQ(0, test_client.ping_calls);
}

/* A thread inside MqttClient_Ping that has not yet taken an I/O lock owns the
 * ping object as much as one holding a lock: a disconnect must not reset it
 * or unlink its pending response under it. */
TEST(disconnect_leaves_app_ping_inside_another_call)
{
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, test_init_client());
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
    test_client_connect_sent();
    (void)MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    g_pingreq_writes = 0;
    test_net.write = mock_net_write_count_ping;
    test_net.read = mock_net_read_wouldblock;

    /* Leave the ping waiting for its PINGRESP with no lock held */
    rc = MqttClient_Ping(&test_client);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(MQTT_MSG_WAIT, test_client.ping.stat.write);
    ASSERT_EQ(0, test_client.ping.stat.isWriteActive);
    ASSERT_TRUE(test_client.firstPendResp != NULL);

    /* As if another thread had just entered MqttClient_Ping */
    test_client.ping_calls = 1;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Disconnect(&test_client);
    }
    test_client.ping_calls = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_MSG_WAIT, test_client.ping.stat.write);
    ASSERT_TRUE(test_client.firstPendResp != NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_CancelMessage(&test_client,
        (MqttObject*)&test_client.ping));
}
#endif /* WOLFMQTT_MULTITHREAD */
#endif /* WOLFMQTT_NONBLOCK */

TEST(connect_arms_keepalive_and_disconnect_disarms)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v3.1.1: accepted. */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x00 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 45;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    /* Simulate a ping left mid-exchange by a prior connection on this same
     * client object (e.g. an abnormal teardown with no MqttClient_Disconnect).
     * A successful connect must reset it so the first wait does not resume a
     * phantom ping. */
    test_client.keep_alive_ping.stat.write = MQTT_MSG_WAIT;

    /* Seed a sentinel so the arm assertion can check the idle timer was
     * baselined without assuming the clock is ever non-zero (a monotonic
     * source can legitimately return 0 in the first second of uptime). */
    test_client.last_tx_time = 0x5A5A5A5AUL;

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Accepted connection arms the scheduler with the requested interval,
     * baselines the idle timer, and clears the stale ping state. */
    ASSERT_EQ(45, test_client.keep_alive_sec);
    ASSERT_TRUE(test_client.last_tx_time != 0x5A5A5A5AUL);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.keep_alive_ping.stat.write);

    /* Disconnect disarms the scheduler and resets the ping state machine. */
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Disconnect(&test_client);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(0, test_client.keep_alive_sec);
    ASSERT_EQ(MQTT_MSG_BEGIN, test_client.keep_alive_ping.stat.write);
}

TEST(connect_refused_leaves_keepalive_disarmed)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v3.1.1: refused (0x05 = not authorized). */
    static const byte connack[] = { 0x20, 0x02, 0x00, 0x05 };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 45;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_CONNECT_REFUSED, rc);

    /* A refused connection must not arm the scheduler. */
    ASSERT_EQ(0, test_client.keep_alive_sec);
}

#if defined(WOLFMQTT_V5)
TEST(connect_v5_server_keep_alive_overrides_requested)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 accepted, prop_len=3, [0x13 00 1E] = Server Keep Alive 30. */
    static const byte connack[] = {
        0x20, 0x06, 0x00, 0x00, 0x03,
        0x13, 0x00, 0x1E
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* The broker's Server Keep Alive (30) must replace the requested 60. */
    ASSERT_EQ(30, test_client.keep_alive_sec);
}

TEST(connect_v5_server_keep_alive_zero_disables)
{
    int rc;
    int i;
    MqttConnect connect;
    /* CONNACK v5 accepted, prop_len=3, [0x13 00 00] = Server Keep Alive 0. */
    static const byte connack[] = {
        0x20, 0x06, 0x00, 0x00, 0x03,
        0x13, 0x00, 0x00
    };

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    test_net.write = mock_net_write_accept;
    test_net.read = mock_net_read_canned;
    XMEMCPY(g_canned_buf, connack, sizeof(connack));
    g_canned_len = (int)sizeof(connack);
    g_canned_pos = 0;

    XMEMSET(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "test_client";

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = MqttClient_Connect(&test_client, &connect);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* A Server Keep Alive of 0 disables keep-alive per [MQTT-3.1.2.11.2]; the
     * client must not fall back to its requested 60. */
    ASSERT_EQ(0, test_client.keep_alive_sec);
}
#endif /* WOLFMQTT_V5 */
#endif /* !WOLFMQTT_NO_TIME */

/* ============================================================================
 * MqttClient_ReturnCodeToString Tests
 * ============================================================================ */

#ifndef WOLFMQTT_NO_ERROR_STRINGS
TEST(return_code_to_string_success)
{
    const char* str;

    str = MqttClient_ReturnCodeToString(MQTT_CODE_SUCCESS);
    ASSERT_NOT_NULL(str);
    /* Should contain "Success" or similar */
    ASSERT_TRUE(str[0] != '\0');
}

TEST(return_code_to_string_bad_arg)
{
    const char* str;

    str = MqttClient_ReturnCodeToString(MQTT_CODE_ERROR_BAD_ARG);
    ASSERT_NOT_NULL(str);
    ASSERT_TRUE(str[0] != '\0');
}

TEST(return_code_to_string_network)
{
    const char* str;

    str = MqttClient_ReturnCodeToString(MQTT_CODE_ERROR_NETWORK);
    ASSERT_NOT_NULL(str);
    ASSERT_TRUE(str[0] != '\0');
}
#endif /* WOLFMQTT_NO_ERROR_STRINGS */

/* ============================================================================
 * MqttClient_Flags Tests
 * ============================================================================ */

TEST(client_flags_set_clear)
{
    int rc;
    word32 flags;

    rc = test_init_client();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* Initially no flags should be set */
    flags = MqttClient_Flags(&test_client, 0, 0);
    ASSERT_EQ(0, (int)(flags & MQTT_CLIENT_FLAG_IS_CONNECTED));

    /* Set connected flag */
    flags = MqttClient_Flags(&test_client, 0, MQTT_CLIENT_FLAG_IS_CONNECTED);
    ASSERT_TRUE((flags & MQTT_CLIENT_FLAG_IS_CONNECTED) != 0);

    /* Clear connected flag */
    flags = MqttClient_Flags(&test_client, MQTT_CLIENT_FLAG_IS_CONNECTED, 0);
    ASSERT_EQ(0, (int)(flags & MQTT_CLIENT_FLAG_IS_CONNECTED));
}

#ifndef WOLFMQTT_NONBLOCK
/* Serves g_canned_buf, then returns 0 (orderly peer close) until a cap, after
 * which it returns a hard error so a client stuck retrying cannot hang the
 * test. */
static int g_zero_reads;
static int mock_net_read_canned_then_close(void *context, byte* buf,
    int buf_len, int timeout_ms)
{
    int n = g_canned_len - g_canned_pos;
    (void)context; (void)timeout_ms;
    if (n <= 0) {
        g_zero_reads++;
        return (g_zero_reads > 5) ? MQTT_CODE_ERROR_NETWORK : 0;
    }
    if (n > buf_len) {
        n = buf_len;
    }
    XMEMCPY(buf, g_canned_buf + g_canned_pos, n);
    g_canned_pos += n;
    return n;
}

static int mock_msg_cb_ok(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* A PUBLISH whose payload exceeds rx_buf is read in chunks. If the peer closes
 * the connection mid-payload the continuation read returns 0; that must end
 * the wait with a network error instead of retrying the same read forever.
 * MQTT 3.1.1 section 2.2.3: Remaining Length counts every remaining byte. */
TEST(publish_payload_zero_read_returns_network_error)
{
    int rc;
    /* Static so teardown's DeInit never sees a dangling rx_buf. */
    static byte small_rx[16];
    /* v3.1.1 QoS 0 PUBLISH, Remaining Length 43 (0x2B): topic length 0x0001,
     * topic "t", 40 declared payload bytes. Only 20 payload bytes follow. */
    static const byte frame[] = {
        0x30, 0x2B, 0x00, 0x01, 't',
        'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p',
        'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p'
    };

    rc = MqttClient_Init(&test_client, &test_net, mock_msg_cb_ok,
        test_tx_buf, TEST_TX_BUF_SIZE, small_rx, (int)sizeof(small_rx),
        TEST_CMD_TIMEOUT_MS);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    test_client_inited = 1;
#ifdef WOLFMQTT_V5
    test_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    test_net.read = mock_net_read_canned_then_close;
    XMEMCPY(g_canned_buf, frame, sizeof(frame));
    g_canned_len = (int)sizeof(frame);
    g_canned_pos = 0;
    g_zero_reads = 0;

    rc = MqttClient_WaitMessage(&test_client, TEST_CMD_TIMEOUT_MS);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_zero_reads);
}
#endif /* !WOLFMQTT_NONBLOCK */

/* ============================================================================
 * Test Suite Runner
 * ============================================================================ */

void run_mqtt_client_tests(void)
{
    TEST_SUITE_BEGIN("mqtt_client", setup, teardown);

    /* MqttClient_Init tests */
    RUN_TEST(init_null_client);
    RUN_TEST(init_null_tx_buf);
    RUN_TEST(init_zero_tx_buf_len);
    RUN_TEST(init_null_rx_buf);
    RUN_TEST(init_zero_rx_buf_len);
    RUN_TEST(init_positive_rx_buf_len_supported);
    RUN_TEST(init_success);
    RUN_TEST(init_negative_tx_buf_len);
    RUN_TEST(init_negative_rx_buf_len);

    /* MqttClient_DeInit tests */
    RUN_TEST(deinit_null_client);
    RUN_TEST(deinit_after_init);
    RUN_TEST(deinit_leaves_caller_buffers_untouched);
    RUN_TEST(net_disconnect_wait_null_client);
    RUN_TEST(net_disconnect_wait_closes_transport);

    /* MqttClient_Connect tests */
    RUN_TEST(connect_null_client);
    RUN_TEST(connect_null_connect);
    RUN_TEST(connect_both_null);
    RUN_TEST(connect_with_mock_network);
    RUN_TEST(publish_before_connect_rejected);
    RUN_TEST(subscribe_before_connect_rejected);
    RUN_TEST(unsubscribe_before_connect_rejected);
    RUN_TEST(ping_before_connect_rejected);
    RUN_TEST(disconnect_before_connect_rejected);
    RUN_TEST(publish_after_connect_allowed);
    RUN_TEST(second_connect_on_same_network_connection_rejected);
    RUN_TEST(connect_clears_tx_buf_credentials);
#ifdef WOLFMQTT_V5
    RUN_TEST(connect_rejects_nonzero_inbound_topic_alias_max);
#endif
    RUN_TEST(connect_accepted_connack_returns_success);
    RUN_TEST(connect_clean_session_present_mismatch_refused);
    RUN_TEST(connect_resume_session_present_accepted);
    RUN_TEST(connect_refused_connack_returns_connect_refused);
#ifdef WOLFMQTT_V5
    RUN_TEST(connect_v5_v311_protocol_level_refusal_returns_connect_refused);
#endif
#if defined(WOLFMQTT_V5)
    RUN_TEST(connect_accepted_connack_latches_v5_props);
    RUN_TEST(connect_v5_scrubs_connack_auth_data_from_rx_buf);
    RUN_TEST(auth_without_connect_method_rejected);
    RUN_TEST(auth_with_connect_method_allowed);
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(connect_auth_pending_blocks_other_packets);
    RUN_TEST(connect_auth_pending_allows_disconnect);
    RUN_TEST(connect_auth_pending_blocks_unsubscribe_and_keepalive);
    RUN_TEST(connect_auth_pending_allows_auth);
    RUN_TEST(connect_auth_pending_cleared_by_reconnect);
#endif
    RUN_TEST(connect_auth_pending_raised_before_connect_write);
    RUN_TEST(wait_message_v311_rejects_auth_packet_type);
    RUN_TEST(wait_message_v5_accepts_auth_packet_type);
    RUN_TEST(wait_message_v311_rejects_disconnect_packet_type);
    RUN_TEST(wait_message_oversize_publish_header_disconnects);
#if defined(WOLFMQTT_V5) && \
    ((WOLFMQTT_MAX_QOS >= 2) || !defined(WOLFMQTT_NO_SESSION_REPLAY))
    RUN_TEST(connect_v5_strict_session_present_without_state_refused);
    RUN_TEST(connect_v5_default_session_present_without_state_accepted);
#endif
#if WOLFMQTT_MAX_QOS < 2
    RUN_TEST(subscribe_qos_clamped_to_build_max);
    RUN_TEST(wait_message_publish_above_build_max_qos_rejected);
#endif
    RUN_TEST(publish_short_buffer_without_callback_rejected);
#ifdef WOLFMQTT_V5
    RUN_TEST(disconnect_v5_nonzero_session_expiry_after_zero_rejected);
    RUN_TEST(disconnect_v5_circular_props_after_zero_expiry_rejected);
    RUN_TEST(disconnect_v5_nonzero_session_expiry_after_nonzero_allowed);
#endif
#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_PROPERTY_CB) && \
    !defined(WOLFMQTT_DYN_PROP)
    RUN_TEST(wait_message_v5_publish_prop_cb_error_frees_props);
#endif
    RUN_TEST(wait_message_v5_accepts_disconnect_packet_type);
    RUN_TEST(auth_v311_session_rejected_before_write);
    RUN_TEST(auth_mismatched_method_rejected);
    RUN_TEST(connect_refused_connack_preserves_v5_defaults);
    RUN_TEST(connect_accepted_connack_rejects_illegal_max_qos);
    RUN_TEST(connect_accepted_connack_rejects_illegal_retain_available);
    RUN_TEST(connect_accepted_connack_latches_topic_alias_max);
    RUN_TEST(connect_accepted_connack_rejects_zero_receive_max);
    RUN_TEST(connect_accepted_connack_latches_receive_max);
#endif

    /* MqttClient_Disconnect tests */
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_reuse_packet_id_before_puback_rejected);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_retransmit_reuses_packet_id);
#endif
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(publish_qos2_reuse_packet_id_before_pubcomp_rejected);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_packet_id_reusable_after_puback);
#endif
    RUN_TEST(subscribe_reuse_packet_id_before_suback_rejected);
    RUN_TEST(unsubscribe_reuse_packet_id_before_unsuback_rejected);
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(connect_frees_in_flight_packet_ids);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(send_inflight_table_full_still_allows_new_packet_id);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(net_disconnect_frees_in_flight_packet_ids);
#endif
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_puback_survives_shared_ack_overwrite);
#endif
#if !defined(WOLFMQTT_NONBLOCK) && WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_zero_byte_puback_write_is_error);
#endif
    RUN_TEST(net_connect_clears_connect_sent_flag);
    RUN_TEST(publish_after_disconnect_rejected);
    RUN_TEST(connect_after_protocol_disconnect_rejected);
    RUN_TEST(reconnect_on_reused_connect_object_waits_for_connack);
#if !defined(WOLFMQTT_NO_SESSION_REPLAY) && WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(reconnect_replays_unacked_qos1_publish);
    RUN_TEST(publish_refused_when_replay_pool_full_on_persistent_session);
    RUN_TEST(unsolicited_pubrec_does_not_fill_replay_pool);
    RUN_TEST(pubrec_for_qos1_id_keeps_publish_replay);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(pubrec_for_unslotted_qos2_records_pubrel);
#endif
    RUN_TEST(publish_allowed_past_replay_pool_on_clean_session);
#ifdef WOLFMQTT_V5
    RUN_TEST(publish_allowed_past_replay_pool_when_connack_ends_session);
#endif
    RUN_TEST(reconnect_without_session_present_replays_nothing);
    RUN_TEST(fresh_session_reset_keeps_publish_from_this_connection);
    RUN_TEST(nonpersistent_publish_kept_until_next_connect);
    RUN_TEST(handshake_holds_retained_packet_id);
    RUN_TEST(resume_does_not_replay_publish_from_this_connection);
    RUN_TEST(resume_keeps_retained_packet_id_reserved);
    RUN_TEST(fresh_session_reset_keeps_hold_taken_by_resend);
    RUN_TEST(resume_drop_keeps_hold_taken_by_resend);
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_POSIX_SEMAPHORES) && \
    !defined(WOLFMQTT_NO_COND_SIGNAL) && !defined(WOLFMQTT_STATIC_MEMORY) && \
    defined(WOLFMQTT_TEST_BROKER_ALLOC_H)
    RUN_TEST(fresh_session_reset_frees_replay_under_client_lock);
#endif
    RUN_TEST(reconnect_does_not_replay_acked_publish);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(reconnect_replays_unacked_pubrel);
#endif
    RUN_TEST(reconnect_drops_replay_larger_than_tx_buf);
    RUN_TEST(reconnect_replays_at_most_pool_size);
    RUN_TEST(reconnect_replays_in_original_send_order);
#ifdef WOLFMQTT_V5
    RUN_TEST(reconnect_v5_replays_publish_with_properties);
    RUN_TEST(reconnect_v5_replay_drops_topic_alias);
#ifndef WOLFMQTT_DYN_PROP
    RUN_TEST(reconnect_v5_replay_waits_for_property_pool);
#endif
    RUN_TEST(reconnect_v5_replay_honors_receive_maximum);
    RUN_TEST(reconnect_v5_republish_replayed_id_keeps_receive_maximum);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(reconnect_v5_replayed_pubrel_holds_receive_maximum);
#endif
#endif
#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_NONBLOCK)
    RUN_TEST(replay_paused_write_released_by_net_disconnect);
#ifndef WOLFMQTT_NO_TIME
    RUN_TEST(replay_paused_write_resumes_before_keep_alive);
#endif
#endif
#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_MULTITHREAD) && \
    defined(WOLFMQTT_THREAD_ID_T) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
    RUN_TEST(replay_flush_does_not_join_another_threads_write);
#endif
#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_MULTITHREAD) && \
    defined(WOLFMQTT_NONBLOCK) && defined(WOLFMQTT_THREAD_ID_T) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
    RUN_TEST(replay_paused_write_kept_for_owner_on_foreign_disconnect);
#endif
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(reconnect_replays_pubrel_in_pubrec_order);
#endif
    RUN_TEST(reconnect_does_not_replay_streamed_publish);
    RUN_TEST(replay_uncopied_slot_still_tagged_to_this_connection);
    RUN_TEST(reconnect_dropped_replay_frees_packet_id);
    RUN_TEST(reconnect_with_new_client_id_does_not_replay);
    RUN_TEST(reconnect_with_hash_colliding_client_id_does_not_replay);
    RUN_TEST(reconnect_replays_unacked_zero_length_payload);
    RUN_TEST(reconnect_unreplayable_entry_frees_packet_id);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(qos2_publish_id_not_released_by_stray_puback);
#endif
    RUN_TEST(failed_replay_does_not_skip_next_connect);
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(replay_resume_arms_keep_alive);
#endif
#endif
    RUN_TEST(disconnect_null_client);

    /* MqttClient_GetProtocolVersion tests */
    RUN_TEST(get_protocol_version_default);
    RUN_TEST(get_protocol_version_string);

    /* MqttClient_Ping tests */
    RUN_TEST(ping_null_client);
    RUN_TEST(ping_response_timeout_disconnects_network);
#if defined(WOLFMQTT_MULTITHREAD) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
    RUN_TEST(ping_timeout_waits_for_concurrent_writer);
#endif

    /* MqttClient_Subscribe tests */
    RUN_TEST(subscribe_null_client);
    RUN_TEST(subscribe_null_subscribe);
    RUN_TEST(subscribe_broker_rejection_returns_subscribe_rejected);
#if defined(WOLFMQTT_V5) && !defined(WOLFMQTT_NO_SESSION_REPLAY) && \
    WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_v5_alias_only_qos1_persistent_session_rejected);
#endif
    RUN_TEST(subscribe_topic_count_above_max_rejected);
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK)
    RUN_TEST(ping_pending_response_survives_suback_read);
#endif
    RUN_TEST(subscribe_too_few_return_codes_clears_connected);
    RUN_TEST(subscribe_reused_object_reads_new_suback);
    RUN_TEST(unsubscribe_reused_object_reads_new_unsuback);
    RUN_TEST(publish_qos1_reused_object_reads_new_puback);
#ifdef WOLFMQTT_V5
    RUN_TEST(unsubscribe_broker_rejection_returns_unsubscribe_rejected);
    RUN_TEST(unsubscribe_too_few_reason_codes_is_malformed);
    RUN_TEST(unsubscribe_too_many_reason_codes_is_malformed);
#endif

    /* MqttClient_Unsubscribe tests */
    RUN_TEST(unsubscribe_null_client);
    RUN_TEST(unsubscribe_null_unsubscribe);

    /* MqttClient_Publish tests */
    RUN_TEST(publish_null_client);
    RUN_TEST(publish_null_publish);
    RUN_TEST(publish_null_payload_rejected_before_write);
#ifndef WOLFMQTT_NONBLOCK
    RUN_TEST(publish_blocking_buffer_position);
#endif
    RUN_TEST(publish_stream_cb_final_chunk_no_overrun);
    RUN_TEST(publish_stream_cb_multifill_full_payload);
    RUN_TEST(publish_stream_cb_overreturn_clamped_to_total);
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(publish_stream_cb_nonblock_resume_no_tail_drop);
#endif
#ifdef WOLFMQTT_V5
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_v5_broker_rejection_returns_publish_rejected);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_v5_success_returns_success);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_v5_no_matching_subscribers_returns_success);
#endif
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(publish_qos2_v5_broker_rejection_returns_publish_rejected);
    RUN_TEST(publish_qos2_v5_success_returns_success);
    RUN_TEST(publish_qos2_v5_pubrec_rejection_returns_publish_rejected);
    RUN_TEST(publish_qos2_v5_pubrec_reject_frees_packet_id);
#ifndef WOLFMQTT_NO_SESSION_REPLAY
    RUN_TEST(publish_qos2_v5_pubrec_reject_not_replayed_on_reconnect);
#endif
    RUN_TEST(publish_qos2_v5_pubrec_reject_restores_receive_max);
    RUN_TEST(connect_clean0_preserves_qos2_dedup);
    RUN_TEST(connect_clientid_change_clears_qos2_dedup);
    RUN_TEST(connect_clean1_clears_qos2_dedup);
    RUN_TEST(connect_resume_declined_clears_qos2_dedup);
    RUN_TEST(connect_v5_advertises_receive_max);
    RUN_TEST(connect_v5_app_receive_max_preserved);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_v311_ack_not_misread_as_rejected);
#endif
    RUN_TEST(publish_v5_topic_alias_zero_rejected);
    RUN_TEST(publish_v5_topic_alias_exceeds_max_rejected);
    RUN_TEST(publish_v5_subscription_id_rejected);
    RUN_TEST(publish_v5_oversized_packet_rejected_before_write);
    RUN_TEST(publish_v5_within_max_packet_size_allowed);
#ifdef WOLFMQTT_NONBLOCK
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_qos1_v5_receive_max_quota_decrements_once_and_replenishes);
#endif
#endif
    RUN_TEST(publish_qos1_v5_receive_max_quota_exhausted_rejects_before_send);
#if defined(WOLFMQTT_MULTITHREAD) || defined(WOLFMQTT_NONBLOCK)
    RUN_TEST(cancel_message_retains_recv_quota_on_wire);
    RUN_TEST(cancel_message_retain_is_idempotent);
    RUN_TEST(cancel_message_reuse_does_not_bypass_recv_quota);
#endif
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(cancel_message_active_read_scrubs_rx_buf);
    RUN_TEST(net_disconnect_scrubs_partial_connect_credentials);
#endif
    RUN_TEST(publish_qos1_v5_write_failure_restores_recv_quota);
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(publish_qos2_v5_pubrec_rejection_multithread_reader);
    RUN_TEST(publish_qos2_v5_pubrec_state_multithread_reader);
#endif
/* Every write-only publish test drives a QoS > 0 message. */
#if defined(WOLFMQTT_MULTITHREAD) && WOLFMQTT_MAX_QOS >= 1
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(publish_writeonly_v5_receive_max_quota_exhausted_rejects);
    RUN_TEST(publish_writeonly_v5_receive_max_released_on_puback);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(publish_writeonly_v5_receive_max_released_on_pubrec_reject);
#endif
    RUN_TEST(publish_writeonly_v5_cancel_holds_receive_max);
    RUN_TEST(disconnect_clears_recv_quota_ownership);
#else
    RUN_TEST(publish_writeonly_v5_no_dangling_pendresp_on_success);
#if defined(WOLFMQTT_PROPERTY_CB) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
    RUN_TEST(publish_writeonly_waits_for_reader_decoding_ack);
#ifdef WOLFMQTT_SEM_SIGNAL
    RUN_TEST(publish_writeonly_not_held_by_reader_next_read);
#endif
    RUN_TEST(publish_writeonly_waits_for_duplicate_ack_decode);
    RUN_TEST(publish_writeonly_after_reader_decode_error);
#ifdef WOLFMQTT_THREAD_ID_T
    RUN_TEST(cancel_from_own_ack_property_cb_refuses);
    RUN_TEST(net_disconnect_wait_from_property_cb_refuses);
    RUN_TEST(net_disconnect_wait_from_publish_payload_cb_refuses);
#endif
#endif
#endif
#endif
#endif
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_THREAD_ID_T)
    RUN_TEST(read_stop_repeat_keeps_new_reader_state);
#endif
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK)
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(publish_writeonly_rejects_duplicate_in_flight_packet_id);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(subscribe_in_flight_blocks_publish_with_same_packet_id);
#endif
#endif

    /* MqttClient_WaitMessage tests */
    RUN_TEST(wait_message_null_client);
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_qos1_null_msg_cb_errors_no_ack);
#endif
    RUN_TEST(wait_message_qos0_null_msg_cb_errors);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(wait_message_qos2_null_msg_cb_errors_no_ack);
#endif
    RUN_TEST(wait_message_cb_error_first_chunk_clears_connected);
    RUN_TEST(wait_message_cb_error_later_chunk_clears_connected);
    RUN_TEST(wait_message_after_lost_stream_refuses_io);
#if (WOLFMQTT_MAX_QOS >= 2) && (MQTT_MAX_RECV_QOS2 < 65535)
    RUN_TEST(wait_message_qos2_full_dedup_table_v311_errors_no_ack);
#ifdef WOLFMQTT_V5
    RUN_TEST(wait_message_qos2_full_dedup_table_v5_rejects_with_pubrec);
    RUN_TEST(wait_message_ex_qos2_quota_reason_not_retained);
#endif
#endif
#ifdef WOLFMQTT_V5
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_v5_props_null_msg_cb_frees_props);
#endif
    RUN_TEST(wait_message_v5_empty_topic_with_alias_rejected);
    RUN_TEST(wait_message_v5_topic_alias_with_topic_rejected);
#endif
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_qos1_with_msg_cb_delivers_and_acks);
#endif
    RUN_TEST(wait_message_network_error_after_partial_read_scrubs_rx_buf);
#ifdef WOLFMQTT_V5
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_ack_encode_failure_resets_wait_state);
#endif
#endif
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(wait_message_timeout_preserves_partial_vbi);
    RUN_TEST(subscribe_nonblock_timeout_mid_header_releases_reader);
    RUN_TEST(subscribe_nonblock_timeout_same_call_as_header_bytes_loses_stream);
    RUN_TEST(wait_message_timeout_same_call_as_header_bytes_resumes);
#else
    RUN_TEST(wait_message_blocking_timeout_mid_header_fails_connection);
    RUN_TEST(wait_message_blocking_zero_read_mid_body_loses_stream);
    RUN_TEST(wait_message_blocking_timeout_mid_body_fails_connection);
    RUN_TEST(wait_message_blocking_timeout_mid_payload_fails_connection);
    RUN_TEST(wait_message_blocking_idle_timeout_keeps_connection);
#endif
    RUN_TEST(wait_message_reads_each_packet_once);
    RUN_TEST(publish_header_fills_tx_buf_sends_payload);
#ifndef WOLFMQTT_NONBLOCK
    RUN_TEST(publish_blocking_buffer_len_above_total_len_sends_total_len);
#endif
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(publish_nonblock_buffer_len_above_total_len_completes);
#endif
    RUN_TEST(wait_message_qos0_publish_no_ack);
#if WOLFMQTT_MAX_QOS >= 1
    RUN_TEST(wait_message_qos1_publish_acks_puback);
#endif
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(wait_message_qos2_publish_acks_pubrec);
#endif
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(wait_message_qos2_duplicate_publish_delivered_once);
#ifdef WOLFMQTT_V5
    RUN_TEST(wait_message_qos2_rejected_publish_not_deduped);
#endif
    RUN_TEST(wait_message_qos2_pubrel_releases_dedup_entry);
#endif
    RUN_TEST(wait_message_pubrec_emits_pubrel);
#ifdef WOLFMQTT_V5
    RUN_TEST(wait_message_v5_unmatched_pubrec_reports_unknown_id);
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(wait_message_v5_owned_pubrec_without_waiter_reports_success);
#endif
#endif
    RUN_TEST(wait_message_pubrel_emits_pubcomp);
    RUN_TEST(wait_message_puback_emits_no_ack);
    RUN_TEST(wait_message_pubcomp_emits_no_ack);
    RUN_TEST(wait_message_malformed_fixed_header_disconnects);
    RUN_TEST(wait_message_fatal_packet_type_clears_is_connected);
    RUN_TEST(wait_message_nonfatal_decode_error_resets_read_state);
    RUN_TEST(wait_message_stale_payload_state_restarts_read);
#ifdef WOLFMQTT_V5
    RUN_TEST(wait_message_fatal_property_clears_is_connected);
    RUN_TEST(wait_message_fatal_property_out_of_table_clears_is_connected);
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(wait_message_fatal_property_pending_ack_scrubs_rx_buf);
#endif
#endif

#ifndef WOLFMQTT_NO_TIME
    /* Automatic keep-alive (PINGREQ) scheduling tests */
    RUN_TEST(wait_message_auto_pings_on_keepalive_deadline);
    RUN_TEST(wait_message_auto_pings_before_full_interval_with_margin);
    RUN_TEST(wait_message_no_autoping_when_keepalive_zero);
    RUN_TEST(wait_message_no_autoping_when_flag_disables);
    RUN_TEST(wait_message_no_autoping_when_link_recently_active);
    RUN_TEST(packet_write_refreshes_last_tx_time);
    RUN_TEST(packet_write_skips_last_tx_time_when_keepalive_zero);
    RUN_TEST(wait_message_no_autoping_during_partial_read);
    RUN_TEST(wait_message_no_autoping_during_partial_payload);
#ifdef WOLFMQTT_MULTITHREAD
    RUN_TEST(wait_message_no_autoping_when_read_active);
#endif
    RUN_TEST(wait_message_resumes_inflight_ping);
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(wait_message_nonblock_returns_continue_for_deferred_ping);
    RUN_TEST(wait_message_nonblock_expired_keepalive_ping_disconnects);
    RUN_TEST(wait_message_nonblock_keepalive_reads_pingresp_before_deadline_close);
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_THREAD_ID_T)
    RUN_TEST(wait_message_expired_keepalive_teardown_refused_marks_unusable);
#endif
    RUN_TEST(wait_message_nonblock_keepalive_ping_not_expired_at_boundary);
    RUN_TEST(wait_message_nonblock_keepalive_window_starts_after_deferred_write);
#ifdef WOLFMQTT_MULTITHREAD
    RUN_TEST(wait_message_keepalive_honors_pingresp_done_by_other_reader);
#endif
#endif
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(connect_cancels_pending_app_ping);
#ifdef WOLFMQTT_MULTITHREAD
#ifdef WOLFMQTT_THREAD_ID_T
    RUN_TEST(disconnect_leaves_app_ping_active_in_other_thread);
#else
    RUN_TEST(disconnect_leaves_paused_app_ping_without_thread_ids);
#endif
    RUN_TEST(app_ping_refused_while_cancel_in_progress);
    RUN_TEST(disconnect_leaves_app_ping_inside_another_call);
#endif
#endif
    RUN_TEST(connect_arms_keepalive_and_disconnect_disarms);
    RUN_TEST(connect_refused_leaves_keepalive_disarmed);
#if defined(WOLFMQTT_V5)
    RUN_TEST(connect_v5_server_keep_alive_overrides_requested);
    RUN_TEST(connect_v5_server_keep_alive_zero_disables);
#endif
#endif

#ifndef WOLFMQTT_NO_ERROR_STRINGS
    /* MqttClient_ReturnCodeToString tests */
    RUN_TEST(return_code_to_string_success);
    RUN_TEST(return_code_to_string_bad_arg);
    RUN_TEST(return_code_to_string_network);
#endif

    /* MqttClient_Flags tests */
    RUN_TEST(client_flags_set_clear);
#ifndef WOLFMQTT_NONBLOCK
    RUN_TEST(publish_payload_zero_read_returns_network_error);
#endif

    TEST_SUITE_END();
}
