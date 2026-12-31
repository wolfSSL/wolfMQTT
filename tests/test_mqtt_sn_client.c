/* test_mqtt_sn_client.c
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

/* Client-level (state machine) unit tests for the MQTT-SN client.
 *
 * These tests drive the public SN_Client_* entry points through a mock
 * MqttNet so the will-handshake state machine is exercised end to end. The
 * suite builds in any SN configuration: the happy-path test runs in blocking
 * builds too (guarding the refactored BEGIN/WAIT/HEADER flow against a dropped
 * FALL_THROUGH/transition). The retry tests cover both partial non-blocking
 * transport writes and multithreaded writer contention.
 *
 * Regression focus: the Last-Will (LWT) connect handshake. SN_WillTopic and
 * SN_WillMessage used to add their pending response to client->firstPendResp
 * on *every* invocation. Under WOLFMQTT_MULTITHREAD + WOLFMQTT_NONBLOCK the
 * first MQTT_CODE_CONTINUE left the entry linked, so the next SN_Client_Connect
 * call re-added the same MqttPendResp and MqttClient_RespList_Add rejected the
 * duplicate with MQTT_CODE_ERROR_BAD_ARG, permanently failing the connect.
 * The add now happens once (in the MQTT_MSG_BEGIN state) and the helpers resume
 * instead of restarting, so repeated calls converge on success.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_sn_packet.h"

#if defined(WOLFMQTT_MULTITHREAD) && !defined(WOLFMQTT_NONBLOCK) && \
    (defined(__MACH__) || defined(WOLFMQTT_POSIX_SEMAPHORES))
    #include <errno.h>
    #include <pthread.h>
    #include <signal.h>
    #include <sys/wait.h>
    #include <time.h>
    #include <unistd.h>
    #define WOLFMQTT_TEST_SN_MT_ONLY_THREADS
#endif

/* Provide storage for the unit-test framework's global counters. Must be
 * defined before unit_test.h is included. */
#define UNIT_TEST_IMPLEMENTATION
#include "tests/unit_test.h"

#ifdef WOLFMQTT_SN

/* A dangling pending response can only exist (and only be inspected) in
 * multi-thread builds, where SN_Will keeps a MqttPendResp. Elsewhere this
 * assertion is a no-op. */
#ifdef WOLFMQTT_MULTITHREAD
    #define ASSERT_NO_PENDRESP() ASSERT_NULL(g_client.firstPendResp)
#else
    #define ASSERT_NO_PENDRESP() do {} while (0)
#endif

/* ============================================================================
 * Mock MqttNet
 *
 * Models a datagram gateway driven through the SN datagram (IS_DTLS) read path:
 * SN_Packet_Read pulls the 2-byte header then the remaining body with
 * sequential reads, so the mock serves each scripted frame byte-region in
 * order via read(). `continues` MQTT_CODE_CONTINUE results are returned at each
 * frame boundary so the client's non-blocking wait is forced to re-enter, the
 * same way an application would call the API repeatedly under WOLFMQTT_NONBLOCK.
 * ============================================================================ */

#define MOCK_MAX_FRAMES 8
#define MOCK_OUT_LEN    1024

typedef struct MockNet {
    const byte* in_frame[MOCK_MAX_FRAMES];
    int         in_len[MOCK_MAX_FRAMES];
    int         in_count;
    int         in_idx;        /* current frame being delivered */
    int         in_off;        /* read offset within the current frame */
    int         continues;     /* CONTINUE results remaining before this frame */
    int         continues_cfg; /* CONTINUE results to arm before each frame */

    byte        out[MOCK_OUT_LEN];
    int         out_len;       /* bytes captured from write() */

    int         write_fail_rc; /* if nonzero, write() returns this instead of
                                * accepting the buffer (simulate short/failed
                                * write) */
    int         write_fail_type; /* fail only this MQTT-SN packet type, 0 =
                                  * every write */
    int         write_chunk;   /* maximum bytes accepted per write */
    int         write_zero_count; /* zero-progress writes before accepting */
    int         read_zero_count;  /* zero-progress reads before delivering */
    int         write_zero_type; /* zero only for this MQTT-SN packet type */
    int         write_continue_count; /* async continuations before accepting */

    int         read_calls;
    int         write_calls;
    int         peek_calls;
    int         peek_limit;    /* if nonzero, peek() fails once this many
                                * calls have been made, so a caller that
                                * spins on an unconsumed datagram is caught
                                * instead of hanging the suite */
} MockNet;

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
typedef struct SnMtOnlyRaceCtx {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    SN_Subscribe subscribe;
    MqttPublish publish;
    int reader_waiting;
    int writer_active;
    int release_writer;
    int incoming_delivered;
    int subscribe_done;
    int subscribe_done_while_writer_active;
    int publish_done; /* the writer thread's publish returned */
    int sync_error;
    int subscribe_rc;
    int publish_rc;
} SnMtOnlyRaceCtx;

typedef struct SnPingRaceCtx {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int first_write_blocked;
    int release_first_write;
    int second_done;
    int sync_error;
    int first_rc;
    int second_rc;
} SnPingRaceCtx;

static SnMtOnlyRaceCtx* g_mt_only_race;

/* Stands in for a reader thread that claimed an early CONNACK and is still
 * decoding into the SN_Connect when the Will exchange fails. */
typedef struct SnConnackClaimCtx {
    SN_Connect* connect;
    pthread_t thread;
    int started;
    int released;
    int sync_error;
} SnConnackClaimCtx;

static SnConnackClaimCtx* g_connack_claim;
static void sn_connack_claim_start(void);
static SnPingRaceCtx* g_ping_race;
static int g_mt_only_reentrant_send_rc;
static int g_mt_only_reentrant_wait_rc;
static int g_mt_only_async_callback_count;
#endif

#ifndef WOLFMQTT_MULTITHREAD
static int g_st_nested_ping_rc;
static int g_st_ping_callback_count;
#endif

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
    MockNet* net = (MockNet*)ctx;
    (void)timeout_ms;

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
    if (g_ping_race != NULL && buf_len >= 2 &&
            buf[1] == SN_MSG_TYPE_PING_REQ) {
        int sync_rc;

        sync_rc = pthread_mutex_lock(&g_ping_race->mutex);
        if (sync_rc != 0) {
            g_ping_race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
        if (!g_ping_race->first_write_blocked) {
            g_ping_race->first_write_blocked = 1;
            sync_rc = pthread_cond_broadcast(&g_ping_race->cond);
            while (sync_rc == 0 && !g_ping_race->release_first_write) {
                sync_rc = pthread_cond_wait(&g_ping_race->cond,
                    &g_ping_race->mutex);
            }
        }
        if (sync_rc != 0) {
            g_ping_race->sync_error = 1;
        }
        if (pthread_mutex_unlock(&g_ping_race->mutex) != 0) {
            g_ping_race->sync_error = 1;
        }
        if (g_ping_race->sync_error) {
            return MQTT_CODE_ERROR_SYSTEM;
        }
    }

    if (g_mt_only_race != NULL && buf_len > 0 &&
            (buf[0] >> 4) == MQTT_PACKET_TYPE_PUBLISH) {
        int sync_rc;

        sync_rc = pthread_mutex_lock(&g_mt_only_race->mutex);
        if (sync_rc != 0) {
            g_mt_only_race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
        g_mt_only_race->writer_active = 1;
        sync_rc = pthread_cond_broadcast(&g_mt_only_race->cond);
        while (sync_rc == 0 && !g_mt_only_race->release_writer) {
            sync_rc = pthread_cond_wait(&g_mt_only_race->cond,
                &g_mt_only_race->mutex);
        }
        if (sync_rc != 0) {
            g_mt_only_race->sync_error = 1;
        }
        g_mt_only_race->writer_active = 0;
        if (pthread_mutex_unlock(&g_mt_only_race->mutex) != 0) {
            g_mt_only_race->sync_error = 1;
        }
        if (g_mt_only_race->sync_error) {
            return MQTT_CODE_ERROR_SYSTEM;
        }
        return buf_len;
    }
#endif

    net->write_calls++;
    if (net->write_fail_rc != 0 && (net->write_fail_type == 0 ||
            (buf_len > 1 && buf[1] == net->write_fail_type))) {
#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
        if (g_connack_claim != NULL) {
            sn_connack_claim_start();
        }
#endif
        /* Simulate a short/failed write so the caller's rc != xfer error path is
         * exercised. The buffer is left as the caller encoded it (not captured),
         * matching a real transport that errored mid-send. */
        return net->write_fail_rc;
    }
    if (net->write_continue_count > 0) {
        net->write_continue_count--;
        return MQTT_CODE_CONTINUE;
    }
    if (net->write_zero_count > 0 && (net->write_zero_type == 0 ||
            (buf_len > 1 && buf[1] == net->write_zero_type))) {
        net->write_zero_count--;
        return 0;
    }
    if (net->write_chunk > 0 && buf_len > net->write_chunk) {
        buf_len = net->write_chunk;
    }
    if (buf_len > 0 && net->out_len + buf_len <= MOCK_OUT_LEN) {
        XMEMCPY(&net->out[net->out_len], buf, (size_t)buf_len);
        net->out_len += buf_len;
    }
    return buf_len; /* accept all bytes */
}

static int mock_read(void *ctx, byte* buf, int buf_len, int timeout_ms)
{
    MockNet* net = (MockNet*)ctx;
    int avail, n;
    (void)timeout_ms;
    net->read_calls++;

    if (net->in_idx >= net->in_count) {
        return MQTT_CODE_CONTINUE; /* nothing left to deliver */
    }

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
    if (g_mt_only_race != NULL && net->in_idx == 0 && net->in_off == 0) {
        int sync_rc;

        sync_rc = pthread_mutex_lock(&g_mt_only_race->mutex);
        if (sync_rc != 0) {
            g_mt_only_race->sync_error = 1;
            return MQTT_CODE_ERROR_SYSTEM;
        }
        g_mt_only_race->reader_waiting = 1;
        sync_rc = pthread_cond_broadcast(&g_mt_only_race->cond);
        /* A publish that returns without writing never sets writer_active;
         * stop waiting then so the test fails instead of hanging. */
        while (sync_rc == 0 && !g_mt_only_race->writer_active &&
                !g_mt_only_race->publish_done) {
            sync_rc = pthread_cond_wait(&g_mt_only_race->cond,
                &g_mt_only_race->mutex);
        }
        if (sync_rc != 0) {
            g_mt_only_race->sync_error = 1;
        }
        if (pthread_mutex_unlock(&g_mt_only_race->mutex) != 0) {
            g_mt_only_race->sync_error = 1;
        }
        if (g_mt_only_race->sync_error) {
            return MQTT_CODE_ERROR_SYSTEM;
        }
    }
#endif

    /* At a frame boundary, optionally simulate "would block" first. */
    if (net->in_off == 0 && net->continues > 0) {
        net->continues--;
        return MQTT_CODE_CONTINUE;
    }

    /* Simulate a read callback that makes no progress. The frame is left in
     * place, matching a transport that returned without delivering bytes. */
    if (net->read_zero_count > 0) {
        net->read_zero_count--;
        return 0;
    }

    avail = net->in_len[net->in_idx] - net->in_off;
    n = (buf_len < avail) ? buf_len : avail;
    XMEMCPY(buf, &net->in_frame[net->in_idx][net->in_off], (size_t)n);
    net->in_off += n;

    /* Advance to the next frame once this one is fully consumed. */
    if (net->in_off >= net->in_len[net->in_idx]) {
        net->in_idx++;
        net->in_off = 0;
        net->continues = net->continues_cfg;
    }
    return n;
}

/* peek is required by MqttSocket for the non-DTLS SN path. The datagram
 * (IS_DTLS) tests never call it, but the non-DTLS tests do, so this is a real
 * non-consuming implementation. peek_limit optionally trips it after a set
 * number of calls, turning a spin on an unconsumed datagram into a test
 * failure rather than a hung suite. */
static int mock_peek(void *ctx, byte* buf, int buf_len, int timeout_ms)
{
    MockNet* net = (MockNet*)ctx;
    int avail, n;
    (void)timeout_ms;

    net->peek_calls++;
    if (net->peek_limit > 0 && net->peek_calls > net->peek_limit) {
        return MQTT_CODE_ERROR_SYSTEM;
    }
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

static void mock_net_init(MockNet* net, MqttNet* mqttNet, int continues_cfg)
{
    XMEMSET(net, 0, sizeof(*net));
    net->continues_cfg = continues_cfg;
    net->continues = continues_cfg;

    XMEMSET(mqttNet, 0, sizeof(*mqttNet));
    mqttNet->context = net;
    mqttNet->connect = mock_connect;
    mqttNet->disconnect = mock_disconnect;
    mqttNet->read = mock_read;
    mqttNet->write = mock_write;
    mqttNet->peek = mock_peek;
}

static void mock_net_push(MockNet* net, const byte* frame, int len)
{
    if (net->in_count < MOCK_MAX_FRAMES) {
        net->in_frame[net->in_count] = frame;
        net->in_len[net->in_count] = len;
        net->in_count++;
    }
}

/* Scripted gateway frames for the LWT connect handshake. */
static const byte WILLTOPICREQ_FRAME[] = { 0x02, SN_MSG_TYPE_WILLTOPICREQ };
static const byte WILLMSGREQ_FRAME[]   = { 0x02, SN_MSG_TYPE_WILLMSGREQ };
static const byte CONNACK_FRAME[]      = { 0x03, SN_MSG_TYPE_CONNACK,
                                           SN_RC_ACCEPTED };

/* CONNACK where the gateway refuses the connection: total_len=3, type,
 * return_code=SN_RC_CONGESTION (any non-accepted code). */
static const byte CONNACK_REJECT_FRAME[] = { 0x03, SN_MSG_TYPE_CONNACK,
                                             SN_RC_CONGESTION };

/* Gateway response to a WILLMSGUPD: total_len=3, type, return_code. */
static const byte WILLMSGRESP_FRAME[]  = { 0x03, SN_MSG_TYPE_WILLMSGRESP,
                                           SN_RC_ACCEPTED };

/* Scripted SUBACK for packet_id 1: total_len=8, type, flags=0,
 * topicId=0x000A, packet_id=0x0001, return_code=SN_RC_ACCEPTED. */
#define SN_TEST_SUB_PACKET_ID 1
#define SN_TEST_SUB_TOPIC_ID  0x0A
static const byte SUBACK_FRAME[] = { 0x08, SN_MSG_TYPE_SUBACK, 0x00,
                                     0x00, SN_TEST_SUB_TOPIC_ID,
                                     0x00, SN_TEST_SUB_PACKET_ID,
                                     SN_RC_ACCEPTED };

/* Scripted SUBACK rejecting packet_id 1: same framing as SUBACK_FRAME but the
 * gateway returns SN_RC_INVTOPICNAME and topicId 0x0000 (no topic assigned),
 * as a gateway does when it declines the subscription. */
static const byte SUBACK_REJECT_FRAME[] = { 0x08, SN_MSG_TYPE_SUBACK, 0x00,
                                            0x00, 0x00,
                                            0x00, SN_TEST_SUB_PACKET_ID,
                                            SN_RC_INVTOPICNAME };

/* Gateway PINGRESP: total_len=2, type. */
static const byte PINGRESP_FRAME[] = { 0x02, SN_MSG_TYPE_PING_RESP };

/* GWINFO from a gateway: total_len=5, type, gwId, addr(2)
 * (MQTT-SN 1.2 section 5.4.4). */
#define SN_TEST_GWINFO_GWID 0x09
static const byte GWINFO_FRAME[] = { 0x05, SN_MSG_TYPE_GWINFO,
                                     SN_TEST_GWINFO_GWID, 0xAA, 0xBB };

/* Scripted publish-response frames for packet_id 1.
 * PUBACK:  total_len=7, type, topicId(2), packet_id(2), return_code.
 * PUBREC:  total_len=4, type, packet_id(2).
 * PUBCOMP: total_len=4, type, packet_id(2). */
#define SN_TEST_PUB_PACKET_ID 1
#define SN_TEST_PUB_TOPIC_ID  0x0A
static const byte PUBACK_FRAME[] = { 0x07, SN_MSG_TYPE_PUBACK,
                                     0x00, SN_TEST_PUB_TOPIC_ID,
                                     0x00, SN_TEST_PUB_PACKET_ID,
                                     SN_RC_ACCEPTED };
static const byte PUBREC_FRAME[]  = { 0x04, SN_MSG_TYPE_PUBREC,
                                      0x00, SN_TEST_PUB_PACKET_ID };
static const byte PUBCOMP_FRAME[] = { 0x04, SN_MSG_TYPE_PUBCOMP,
                                      0x00, SN_TEST_PUB_PACKET_ID };

/* Scripted UNSUBACK echoing packet_id 1: total_len=4, type, packet_id(2). */
#define SN_TEST_UNSUB_PACKET_ID 1
static const byte UNSUBACK_FRAME[] = { 0x04, SN_MSG_TYPE_UNSUBACK,
                                       0x00, SN_TEST_UNSUB_PACKET_ID };

/* Server-pushed QoS1 PUBLISH: total_len=9, type, flags=QoS1|NORMAL (0x20),
 * topicId=0x000A, packet_id=0x0007, payload(2). */
static const byte SN_PUBLISH_QOS1_FRAME[] = { 0x09, SN_MSG_TYPE_PUBLISH,
                                              0x20, 0x00, 0x0A,
                                              0x00, 0x07, 0x01, 0x02 };
#if !defined(WOLFMQTT_MULTITHREAD) || \
    defined(WOLFMQTT_TEST_SN_MT_ONLY_THREADS)
static const byte SN_PUBLISH_QOS0_FRAME[] = { 0x09, SN_MSG_TYPE_PUBLISH,
                                              0x00, 0x00, 0x0A,
                                              0x00, 0x00, 0x01, 0x02 };
#endif

/* Gateway-initiated messages and their required automatic replies. */
#if defined(WOLFMQTT_NONBLOCK) || defined(WOLFMQTT_MULTITHREAD)
static const byte SN_REGISTER_FRAME[] = {
    0x09, SN_MSG_TYPE_REGISTER, 0x00, 0x0A, 0x00, 0x07, 'a', 'b', 'c'
};
#ifdef WOLFMQTT_NONBLOCK
static const byte SN_REGACK_FRAME[] = {
    0x07, SN_MSG_TYPE_REGACK, 0x00, 0x0A, 0x00, 0x07, SN_RC_NOTSUPPORTED
};
#endif
static const byte SN_REGACK_ACCEPTED_FRAME[] = {
    0x07, SN_MSG_TYPE_REGACK, 0x00, 0x0A, 0x00, 0x07, SN_RC_ACCEPTED
};
#ifdef WOLFMQTT_NONBLOCK
static const byte SN_PUBREC_FRAME[] = {
    0x04, SN_MSG_TYPE_PUBREC, 0x00, 0x07
};
static const byte SN_PUBREL_FRAME[] = {
    0x04, SN_MSG_TYPE_PUBREL, 0x00, 0x07
};
static const byte SN_PINGREQ_FRAME[] = { 0x02, SN_MSG_TYPE_PING_REQ };
static const byte SN_PINGRESP_FRAME[] = { 0x02, SN_MSG_TYPE_PING_RESP };
#endif
static const byte SN_PUBACK_FRAME[] = {
    0x07, SN_MSG_TYPE_PUBACK, 0x00, 0x0A, 0x00, 0x07, SN_RC_ACCEPTED
};
#endif

/* ============================================================================
 * Test fixtures
 * ============================================================================ */

static MqttClient g_client;

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
static void* sn_connack_claim_thread(void* arg)
{
    SnConnackClaimCtx* claim = (SnConnackClaimCtx*)arg;
    struct timespec delay;

    /* Long enough that a reset not waiting for the claim returns first. */
    delay.tv_sec = 0;
    delay.tv_nsec = 100 * 1000 * 1000;
    (void)nanosleep(&delay, NULL);
    if (wm_SemLock(&g_client.lockClient) != 0) {
        claim->sync_error = 1;
        return NULL;
    }
    claim->released = 1;
    MqttClient_RespList_EndProcessing(&g_client, &claim->connect->pendResp);
    if (wm_SemUnlock(&g_client.lockClient) != 0) {
        claim->sync_error = 1;
    }
    return NULL;
}

/* Called once from the failing Will write, on the connecting thread. */
static void sn_connack_claim_start(void)
{
    SnConnackClaimCtx* claim = g_connack_claim;

    g_connack_claim = NULL;
    if (wm_SemLock(&g_client.lockClient) != 0) {
        claim->sync_error = 1;
        return;
    }
    claim->connect->pendResp.packetProcessing = 1;
    if (wm_SemUnlock(&g_client.lockClient) != 0) {
        claim->sync_error = 1;
    }
    if (pthread_create(&claim->thread, NULL, sn_connack_claim_thread,
            claim) != 0) {
        claim->sync_error = 1;
        return;
    }
    claim->started = 1;
}
#endif

static MqttNet    g_net;
static MockNet    g_mock;
static byte       g_tx[512];
static byte       g_rx[512];
#if defined(WOLFMQTT_NONBLOCK) || defined(WOLFMQTT_MULTITHREAD)
static int        g_incoming_publish_calls;
#endif

static void sn_will_setup_connect(SN_Connect* mc)
{
    XMEMSET(mc, 0, sizeof(*mc));
    mc->keep_alive_sec = 60;
    mc->clean_session = 1;
    mc->client_id = "wolfMQTT-sn-test";
    mc->protocol_level = SN_PROTOCOL_ID;
    mc->enable_lwt = 1;
    mc->will.qos = 0;
    mc->will.retain = 0;
    mc->will.willTopic = "wolf/lwt";
    mc->will.willMsg = (byte*)"offline";
    mc->will.willMsgLen = 7;
}

static int sn_client_init(int continues_cfg)
{
    int rc;
    mock_net_init(&g_mock, &g_net, continues_cfg);
    rc = MqttClient_Init(&g_client, &g_net, NULL,
            g_tx, (int)sizeof(g_tx), g_rx, (int)sizeof(g_rx),
            1000 /* cmd_timeout_ms */);
    /* MQTT-SN runs over datagrams; select the datagram framing in the SN
     * packet reader (no TLS is enabled, so this only affects read framing). */
    MqttClient_Flags(&g_client, 0, MQTT_CLIENT_FLAG_IS_DTLS);
    return rc;
}

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
/* These tests drive MqttClient_Publish on the SN client only to hold
 * lockSend. [MQTT-3.1.0-1] refuses any PUBLISH before CONNECT has been sent,
 * so mark it sent as a connected client would be. Returns nonzero on
 * success. */
static int mqtt_mt_only_mark_connect_sent(void)
{
    return (MqttClient_Flags(&g_client, 0, MQTT_CLIENT_FLAG_CONNECT_SENT) &
        MQTT_CLIENT_FLAG_CONNECT_SENT) != 0;
}
#endif

/* Drive SN_Client_Connect until it returns something other than CONTINUE, or
 * until we exceed a sane iteration cap. Returns the terminal code and the
 * number of iterations through *iters. */
static int sn_connect_pump(SN_Connect* mc, int* iters)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;
    const int max_iters = 50;
    for (i = 0; i < max_iters; i++) {
        rc = SN_Client_Connect(&g_client, mc);
        if (rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    if (iters) {
        /* On an early break i is the 0-based index of the terminating call, so
         * the count is i + 1; if the cap was hit (rc still CONTINUE) exactly
         * max_iters calls ran and i already equals that count. */
        *iters = (rc == MQTT_CODE_CONTINUE) ? i : (i + 1);
    }
    return rc;
}

static void sn_subscribe_setup(SN_Subscribe* s)
{
    XMEMSET(s, 0, sizeof(*s));
    s->duplicate = 0;
    s->qos = MQTT_QOS_0;
    s->topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    s->topicNameId = "wolf/topic";
    s->packet_id = SN_TEST_SUB_PACKET_ID;
}

/* Drive SN_Client_Subscribe until it returns something other than CONTINUE, or
 * until we exceed a sane iteration cap. Returns the terminal code and the
 * number of iterations through *iters. */
static int sn_subscribe_pump(SN_Subscribe* s, int* iters)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;
    const int max_iters = 50;
    for (i = 0; i < max_iters; i++) {
        rc = SN_Client_Subscribe(&g_client, s);
        if (rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    if (iters) {
        /* On an early break i is the 0-based index of the terminating call, so
         * the count is i + 1; if the cap was hit (rc still CONTINUE) exactly
         * max_iters calls ran and i already equals that count. */
        *iters = (rc == MQTT_CODE_CONTINUE) ? i : (i + 1);
    }
    return rc;
}

/* Drive SN_Client_Ping until it returns something other than CONTINUE, or until
 * we exceed a sane iteration cap. `ping` may be NULL to exercise the internal
 * fallback. Returns the terminal code and the iteration count through *iters. */
static int sn_ping_pump(SN_PingReq* ping, int* iters)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;
    const int max_iters = 50;
    for (i = 0; i < max_iters; i++) {
        rc = SN_Client_Ping(&g_client, ping);
        if (rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    if (iters) {
        /* On an early break i is the 0-based index of the terminating call, so
         * the count is i + 1; if the cap was hit (rc still CONTINUE) exactly
         * max_iters calls ran and i already equals that count. */
        *iters = (rc == MQTT_CODE_CONTINUE) ? i : (i + 1);
    }
    return rc;
}

/* Build a NORMAL-topic-ID publish. topicId must outlive every SN_Client_Publish
 * call: SN_Encode_Publish reads the 2-byte topic ID through publish->topic_name,
 * so the caller owns the storage. It holds the TopicId as on the wire, most
 * significant byte first (MQTT-SN 1.2 section 5.4.12). */
static void sn_publish_setup(SN_Publish* p, const byte* topicId, MqttQoS qos)
{
    XMEMSET(p, 0, sizeof(*p));
    p->retain = 0;
    p->qos = qos;
    p->duplicate = 0;
    p->topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    p->topic_name = (const char*)topicId;
    /* QoS 0 publishes carry no packet id (and expect no ACK). */
    p->packet_id = (qos == MQTT_QOS_0) ? 0 : SN_TEST_PUB_PACKET_ID;
    p->buffer = (byte*)"test";
    p->total_len = 4;
}

/* Drive SN_Client_Publish until it returns something other than CONTINUE, or
 * until we exceed a sane iteration cap. Returns the terminal code and the
 * number of iterations through *iters. */
static int sn_publish_pump(SN_Publish* p, int* iters)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;
    const int max_iters = 50;
    for (i = 0; i < max_iters; i++) {
        rc = SN_Client_Publish(&g_client, p);
        if (rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    if (iters) {
        /* On an early break i is the 0-based index of the terminating call, so
         * the count is i + 1; if the cap was hit (rc still CONTINUE) exactly
         * max_iters calls ran and i already equals that count. */
        *iters = (rc == MQTT_CODE_CONTINUE) ? i : (i + 1);
    }
    return rc;
}

static void sn_unsubscribe_setup(SN_Unsubscribe* u)
{
    XMEMSET(u, 0, sizeof(*u));
    u->duplicate = 0;
    u->qos = MQTT_QOS_0;
    u->topic_type = SN_TOPIC_ID_TYPE_NORMAL;
    u->topicNameId = "wolf/topic";
    u->packet_id = SN_TEST_UNSUB_PACKET_ID;
}

/* Drive SN_Client_Unsubscribe until it returns something other than CONTINUE,
 * or until we exceed a sane iteration cap. Returns the terminal code and the
 * number of iterations through *iters. */
static int sn_unsubscribe_pump(SN_Unsubscribe* u, int* iters)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;
    const int max_iters = 50;
    for (i = 0; i < max_iters; i++) {
        rc = SN_Client_Unsubscribe(&g_client, u);
        if (rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    if (iters) {
        /* On an early break i is the 0-based index of the terminating call, so
         * the count is i + 1; if the cap was hit (rc still CONTINUE) exactly
         * max_iters calls ran and i already equals that count. */
        *iters = (rc == MQTT_CODE_CONTINUE) ? i : (i + 1);
    }
    return rc;
}

static void setup(void)    { }
static void teardown(void)
{
    MqttClient_DeInit(&g_client);
}

TEST(sn_init_accepts_extended_header_minimum)
{
    int rc;

    mock_net_init(&g_mock, &g_net, 0);
    /* MQTT-SN 1.2 section 5.2 defines the extended-length header as the
     * indicator, two length bytes, and the message type: four bytes total. */
    rc = MqttClient_Init(&g_client, &g_net, NULL,
        g_tx, (int)sizeof(g_tx), g_rx,
        MQTT_PACKET_HEADER_MIN_SIZE + MQTT_DATA_LEN_SIZE, 1000);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

/* memcmp-style search: returns 1 if `needle` (nlen bytes) appears in `hay`. */
static int sn_buf_contains(const byte* hay, int hlen,
        const byte* needle, int nlen)
{
    int i;
    if (hay == NULL || nlen <= 0 || hlen < nlen) {
        return 0;
    }
    for (i = 0; i + nlen <= hlen; i++) {
        if (XMEMCMP(&hay[i], needle, (size_t)nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Shared body for the #3137 will-payload scrub tests. Runs the scripted LWT
 * connect (with `continues` MQTT_CODE_CONTINUE armed before each gateway frame)
 * and asserts the will payload is scrubbed from tx_buf once the WILLMSG has been
 * sent. The ASSERT_* macros bail out of this helper on failure and set the
 * shared failure flag that RUN_TEST inspects, so factoring this out is safe. */
static void sn_will_scrub_check(int continues)
{
    SN_Connect mc;
    int rc, i;
    const byte* willMsg;
    int willMsgLen, willPktLen;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(continues));

    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));

    sn_will_setup_connect(&mc);
    willMsg = mc.will.willMsg;
    willMsgLen = (int)mc.will.willMsgLen;
    /* Small WILLMSG packet: 1-byte length + 1-byte type + payload. */
    willPktLen = 2 + willMsgLen;

    rc = sn_connect_pump(&mc, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, mc.ack.return_code);

    /* Positive control: the will payload really was written to the wire, so the
     * scrub assertions below cannot pass trivially. */
    ASSERT_TRUE(sn_buf_contains(g_mock.out, g_mock.out_len,
                                willMsg, willMsgLen));

    /* Core #3137 assertion: the will payload must not linger anywhere in the
     * client tx buffer once the WILLMSG has been sent. */
    ASSERT_FALSE(sn_buf_contains(g_client.tx_buf, g_client.tx_buf_len,
                                 willMsg, willMsgLen));

    /* Stronger boundary check: every byte of the WILLMSG packet region must be
     * zero. Catches both deletion of the CLIENT_FORCE_ZERO call and an
     * xfer -> 0 mutation that turns the wipe into a no-op. */
    for (i = 0; i < willPktLen; i++) {
        if (g_client.tx_buf[i] != 0) {
            FAIL("tx_buf within WILLMSG range is non-zero after connect");
        }
    }

    ASSERT_NO_PENDRESP();
}

/* Drive SN_Client_WillMsgUpdate until it returns something other than CONTINUE,
 * or until we exceed a sane iteration cap. Returns the terminal code. */
static int sn_will_msg_update_pump(SN_Will* will)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;
    const int max_iters = 50;
    for (i = 0; i < max_iters; i++) {
        rc = SN_Client_WillMsgUpdate(&g_client, will);
        if (rc != MQTT_CODE_CONTINUE) {
            break;
        }
    }
    return rc;
}

/* Shared body for the #3138 WILLMSGUPD scrub tests. Drives a scripted
 * SN_Client_WillMsgUpdate exchange (with `continues` MQTT_CODE_CONTINUE armed
 * before the WILLMSGRESP) and asserts the updated will payload is scrubbed from
 * tx_buf once the WILLMSGUPD has been sent. Mirrors sn_will_scrub_check, but for
 * the standalone will-message update API rather than the connect handshake. */
static void sn_will_msg_update_scrub_check(int continues)
{
    SN_Will will;
    int rc, i;
    /* A distinctive "rotated secret" payload so the scrub assertions below
     * cannot pass by coincidence (e.g. against an already-zero buffer). */
    static const byte secret[] = "s3cret-rotated-will-payload";
    const int secretLen = (int)sizeof(secret) - 1; /* drop terminating NUL */
    /* Small WILLMSGUPD packet: 1-byte length + 1-byte type + payload. */
    const int willPktLen = 2 + secretLen;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(continues));

    mock_net_push(&g_mock, WILLMSGRESP_FRAME, (int)sizeof(WILLMSGRESP_FRAME));

    XMEMSET(&will, 0, sizeof(will));
    will.qos = 0;
    will.retain = 0;
    will.willTopic = "wolf/lwt";
    will.willMsg = (byte*)secret;
    will.willMsgLen = (word16)secretLen;

    rc = sn_will_msg_update_pump(&will);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, will.resp.msgResp.return_code);

    /* Positive control: the will payload really was written to the wire, so the
     * scrub assertions below cannot pass trivially. */
    ASSERT_TRUE(sn_buf_contains(g_mock.out, g_mock.out_len,
                                secret, secretLen));

    /* Core #3138 assertion: the updated will payload must not linger anywhere in
     * the client tx buffer once the WILLMSGUPD has been sent. */
    ASSERT_FALSE(sn_buf_contains(g_client.tx_buf, g_client.tx_buf_len,
                                 secret, secretLen));

    /* Stronger boundary check: every byte of the WILLMSGUPD packet region must
     * be zero. Catches both deletion of the CLIENT_FORCE_ZERO call and an
     * xfer -> 0 mutation that turns the wipe into a no-op. */
    for (i = 0; i < willPktLen; i++) {
        if (g_client.tx_buf[i] != 0) {
            FAIL("tx_buf within WILLMSGUPD range is non-zero after update");
        }
    }

    ASSERT_NO_PENDRESP();
}

/* ============================================================================
 * SN LWT connect regression tests
 * ============================================================================ */

/* Happy path: no induced CONTINUE, frames are immediately available. This runs
 * in every SN configuration (blocking and non-blocking) and is the guard for
 * the refactored BEGIN/WAIT/HEADER state machine: a dropped FALL_THROUGH or
 * transition would break the will handshake here even in blocking builds. */
TEST(sn_connect_lwt_no_continue)
{
    SN_Connect mc;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));

    sn_will_setup_connect(&mc);

    rc = sn_connect_pump(&mc, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, mc.ack.return_code);
    /* The client sent CONNECT, WILLTOPIC and WILLMSG. */
    ASSERT_TRUE(g_mock.write_calls >= 3);
    ASSERT_NO_PENDRESP();
}

/* #6800: after SN_Client_WaitType decodes a CONNACK, the only thing that turns
 * a gateway refusal into a caller-visible error is the return_code guard in
 * SN_Client_Connect. Feed a CONNACK carrying a non-accepted return code and
 * assert the refusal is reported as MQTT_CODE_ERROR_CONNECT_REFUSED, mirroring
 * sn_subscribe_rejected. Without the guard this connect would report
 * MQTT_CODE_SUCCESS over a link the gateway actually refused. Runs in every SN
 * build. */
/* SN_Client_Connect is resumable and keyed off mc_connect->stat.write. When
 * the Will exchange after CONNECT fails, the call must leave the object ready
 * to start over: write state back at BEGIN and, in multithread builds, the
 * CONNACK pending response unlinked. A retry with the same SN_Connect then
 * sends a new CONNECT; the gateway only issues WILLTOPICREQ in reply to one
 * (MQTT-SN 1.2 section 6.3). The first attempt fails because the WILLTOPIC
 * write fails at the transport. */
TEST(sn_connect_will_error_allows_retry)
{
    SN_Connect mc;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    g_mock.write_fail_rc = MQTT_CODE_ERROR_NETWORK;
    g_mock.write_fail_type = SN_MSG_TYPE_WILLTOPIC;

    sn_will_setup_connect(&mc);
    rc = sn_connect_pump(&mc, NULL);

    ASSERT_TRUE(rc < 0);
    ASSERT_TRUE(rc != MQTT_CODE_CONTINUE);
    ASSERT_EQ(MQTT_MSG_BEGIN, mc.stat.write);
    ASSERT_NO_PENDRESP();

    /* Retry with the same object: CONNECT goes out again first. */
    g_mock.write_fail_rc = 0;
    g_mock.write_fail_type = 0;
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));
    g_mock.out_len = 0;

    rc = sn_connect_pump(&mc, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, mc.ack.return_code);
    ASSERT_TRUE(g_mock.out_len >= 2);
    ASSERT_EQ(SN_MSG_TYPE_CONNECT, g_mock.out[1]);
    ASSERT_NO_PENDRESP();
}

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
/* A reader can claim an early CONNACK and be decoding into the SN_Connect
 * when the Will exchange fails. The reset must wait for that claim to end
 * before unlinking the entry and returning, since the caller may then free or
 * reuse the object. */
TEST(sn_connect_will_error_waits_for_connack_reader)
{
    SN_Connect mc;
    SnConnackClaimCtx claim;
    int released_at_return;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    g_mock.write_fail_rc = MQTT_CODE_ERROR_NETWORK;
    g_mock.write_fail_type = SN_MSG_TYPE_WILLTOPIC;
    XMEMSET(&claim, 0, sizeof(claim));
    claim.connect = &mc;
    g_connack_claim = &claim;

    sn_will_setup_connect(&mc);
    rc = sn_connect_pump(&mc, NULL);
    ASSERT_EQ(0, wm_SemLock(&g_client.lockClient));
    released_at_return = claim.released;
    ASSERT_EQ(0, wm_SemUnlock(&g_client.lockClient));
    g_connack_claim = NULL;
    if (claim.started) {
        ASSERT_EQ(0, pthread_join(claim.thread, NULL));
    }

    ASSERT_EQ(0, claim.sync_error);
    ASSERT_EQ(1, claim.started);
    ASSERT_EQ(1, released_at_return);
    ASSERT_TRUE(rc < 0);
    ASSERT_EQ(MQTT_MSG_BEGIN, mc.stat.write);
    ASSERT_NO_PENDRESP();
}
#endif

TEST(sn_connect_refused)
{
    SN_Connect mc;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, CONNACK_REJECT_FRAME,
            (int)sizeof(CONNACK_REJECT_FRAME));

    /* No LWT, so the gateway skips the WILLTOPICREQ/WILLMSGREQ exchange and the
     * connect waits directly on the CONNACK. */
    XMEMSET(&mc, 0, sizeof(mc));
    mc.keep_alive_sec = 60;
    mc.clean_session = 1;
    mc.client_id = "wolfMQTT-sn-test";
    mc.protocol_level = SN_PROTOCOL_ID;

    rc = sn_connect_pump(&mc, NULL);

    /* Pre-fix (guard deleted) this returned MQTT_CODE_SUCCESS. */
    ASSERT_EQ(MQTT_CODE_ERROR_CONNECT_REFUSED, rc);
    /* The raw gateway refusal code is still surfaced for diagnosis. */
    ASSERT_EQ(SN_RC_CONGESTION, mc.ack.return_code);
    /* The client still sent the CONNECT before the refusal came back. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* No pending response may be left dangling on the refusal path. */
    ASSERT_NO_PENDRESP();
}

/* ============================================================================
 * SN will-payload scrub test (#3137)
 *
 * SN_WillMessage encodes the last-will payload into client->tx_buf via
 * SN_Encode_WillMsg and used to leave it there after the WILLMSG had been sent,
 * so local memory inspection could recover the will plaintext until the next
 * encode overwrote it. SN_WillMessage now scrubs tx_buf (CLIENT_FORCE_ZERO)
 * before releasing lockSend once the send completes, mirroring the
 * MqttClient_Connect credential mitigation. This runs in every SN build because
 * the scrub happens on the send-complete path regardless of WOLFMQTT_NONBLOCK.
 * ============================================================================ */
TEST(sn_will_payload_scrubbed_after_send)
{
    sn_will_scrub_check(0 /* no CONTINUE */);
}

/* When the WILLMSG cannot be encoded (here the Will Message is larger than
 * tx_buf), SN_WillMessage releases the writer after wiping tx_buf, like the
 * other encode-failure paths. The wipe must cover the whole buffer: tx_buf is
 * pre-filled to stand in for earlier traffic, and none of it may remain. */
TEST(sn_willmsg_encode_failure_scrubs_tx_buf)
{
    SN_Connect mc;
    int rc, i;
    static byte big_msg[600]; /* larger than the 512-byte test tx_buf */

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    XMEMSET(g_client.tx_buf, 0x5A, (size_t)g_client.tx_buf_len);
    XMEMSET(big_msg, 'w', sizeof(big_msg));

    sn_will_setup_connect(&mc);
    mc.will.willMsg = big_msg;
    mc.will.willMsgLen = (word16)sizeof(big_msg);
    ASSERT_TRUE((int)sizeof(big_msg) > g_client.tx_buf_len);

    rc = sn_connect_pump(&mc, NULL);

    ASSERT_TRUE(rc < 0);
    ASSERT_TRUE(rc != MQTT_CODE_CONTINUE);
    for (i = 0; i < g_client.tx_buf_len; i++) {
        if (g_client.tx_buf[i] != 0) {
            FAIL("tx_buf not wiped after WILLMSG encode failure");
        }
    }
    ASSERT_NO_PENDRESP();

    /* The connect state is rewound, so a retry with the same SN_Connect and
     * a Will Message that fits sends a new CONNECT and completes. */
    ASSERT_EQ(MQTT_MSG_BEGIN, mc.stat.write);
    ASSERT_EQ(0, mc.will_done); /* SN_WILL_DONE_NONE, private to the client */
    mc.will.willMsg = (byte*)"offline";
    mc.will.willMsgLen = 7;
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));
    g_mock.out_len = 0;

    rc = sn_connect_pump(&mc, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_mock.out_len >= 2);
    ASSERT_EQ(SN_MSG_TYPE_CONNECT, g_mock.out[1]);
    ASSERT_NO_PENDRESP();
}

/* ============================================================================
 * SN will-message-update scrub test (#3138)
 *
 * SN_Client_WillMsgUpdate encodes the new last-will payload into client->tx_buf
 * via SN_Encode_WillMsgUpdate and used to leave it there after the WILLMSGUPD
 * had been sent, so a local attacker could recover the rotated will plaintext
 * (until the next encode overwrote it) via memory inspection or a core dump.
 * SN_Client_WillMsgUpdate now scrubs tx_buf (CLIENT_FORCE_ZERO) before releasing
 * lockSend on both the success and short-write paths, mirroring SN_WillMessage
 * and the MqttClient_Connect credential mitigation. This runs in every SN build
 * because the scrub happens on the send path regardless of WOLFMQTT_NONBLOCK.
 * ============================================================================ */
TEST(sn_willmsgupd_payload_scrubbed_after_send)
{
    sn_will_msg_update_scrub_check(0 /* no CONTINUE */);
}

/* MQTT-SN 1.2 section 5.4.19: an empty WILLTOPICUPD (no Flags, no WillTopic)
 * asks the gateway to delete the stored Will topic and Will message.
 * SN_Client_WillTopicUpdate must send that form when the SN_Will carries no
 * topic, then complete on the WILLTOPICRESP (section 5.4.20). */
TEST(sn_willtopicupd_null_topic_sends_delete)
{
    SN_Will will;
    int rc = MQTT_CODE_CONTINUE;
    int i;
    /* WILLTOPICUPD: Length=2, MsgType=0x1A, nothing else. */
    static const byte expect[] = { 0x02, SN_MSG_TYPE_WILLTOPICUPD };
    /* WILLTOPICRESP: Length=3, MsgType=0x1B, ReturnCode=accepted. */
    static const byte resp[] = { 0x03, SN_MSG_TYPE_WILLTOPICRESP,
                                 SN_RC_ACCEPTED };

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    mock_net_push(&g_mock, resp, (int)sizeof(resp));

    XMEMSET(&will, 0, sizeof(will));
    will.willTopic = NULL;

    for (i = 0; i < 50 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WillTopicUpdate(&g_client, &will);
    }

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, will.resp.topicResp.return_code);
    ASSERT_EQ((int)sizeof(expect), g_mock.out_len);
    ASSERT_EQ(0, XMEMCMP(expect, g_mock.out, sizeof(expect)));
    ASSERT_NO_PENDRESP();
}

/* #3138 error-path coverage. The success-path tests above never reach the
 * rc != xfer branch because mock_write() always accepts the whole buffer, so
 * the error-path CLIENT_FORCE_ZERO (and the pendResp removal beside it) would go
 * untested. Here the mock is armed to fail the WILLMSGUPD write, forcing that
 * branch: the will payload - already encoded into tx_buf before the write failed
 * - must still be scrubbed, and the pending response removed, before the error
 * is returned. Runs in every SN build (the write failure is independent of
 * WOLFMQTT_NONBLOCK). */
TEST(sn_willmsgupd_payload_scrubbed_on_write_error)
{
    SN_Will will;
    int rc, i;
    static const byte secret[] = "s3cret-rotated-will-payload";
    const int secretLen = (int)sizeof(secret) - 1; /* drop terminating NUL */
    const int willPktLen = 2 + secretLen;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    /* Arm the mock so the WILLMSGUPD write returns a network error, forcing the
     * rc != xfer branch in SN_Client_WillMsgUpdate. */
    g_mock.write_fail_rc = MQTT_CODE_ERROR_NETWORK;

    XMEMSET(&will, 0, sizeof(will));
    will.willTopic = "wolf/lwt";
    will.willMsg = (byte*)secret;
    will.willMsgLen = (word16)secretLen;

    rc = SN_Client_WillMsgUpdate(&g_client, &will);

    /* The failed send surfaces the network error to the caller. */
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);

    /* The will payload was encoded into tx_buf before the write failed; the
     * error-path scrub must have wiped it. Deleting the rc != xfer
     * CLIENT_FORCE_ZERO leaves the plaintext here and fails these assertions. */
    ASSERT_FALSE(sn_buf_contains(g_client.tx_buf, g_client.tx_buf_len,
                                 secret, secretLen));
    for (i = 0; i < willPktLen; i++) {
        if (g_client.tx_buf[i] != 0) {
            FAIL("tx_buf within WILLMSGUPD range is non-zero after write error");
        }
    }

    /* The pending response added before the send must be removed on the error
     * path so no dangling entry is left behind. */
    ASSERT_NO_PENDRESP();
}

#ifdef WOLFMQTT_MULTITHREAD
TEST(sn_willmsgupd_scrubbed_on_response_registration_error)
{
    SN_Will will;
    int rc;
    int i;
    static const byte secret[] = "pending-response-will-secret";
    const int secret_len = (int)sizeof(secret) - 1;
    const int packet_len = 2 + secret_len;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&will, 0, sizeof(will));
    will.willMsg = (byte*)secret;
    will.willMsgLen = (word16)secret_len;

    ASSERT_EQ(0, wm_SemLock(&g_client.lockClient));
    rc = MqttClient_RespList_Add(&g_client,
        (MqttPacketType)SN_MSG_TYPE_WILLMSGRESP, 0, &will.pendResp,
        &will.resp.msgResp);
    ASSERT_EQ(0, wm_SemUnlock(&g_client.lockClient));
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    rc = SN_Client_WillMsgUpdate(&g_client, &will);
    ASSERT_EQ(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_FALSE(sn_buf_contains(g_client.tx_buf, g_client.tx_buf_len,
        secret, secret_len));
    for (i = 0; i < packet_len; i++) {
        if (g_client.tx_buf[i] != 0) {
            FAIL("tx_buf within WILLMSGUPD range is non-zero after add error");
        }
    }

    ASSERT_EQ(0, wm_SemLock(&g_client.lockClient));
    MqttClient_RespList_Remove(&g_client, &will.pendResp);
    ASSERT_EQ(0, wm_SemUnlock(&g_client.lockClient));
    ASSERT_NO_PENDRESP();
}
#endif /* WOLFMQTT_MULTITHREAD */

#ifdef WOLFMQTT_MULTITHREAD
/* A malformed response reaches the shared-object reset after its header is
 * decoded, but fails before the response decoder assigns return_code. Both
 * response layouts therefore expose whether reset cleared that field. */
TEST(sn_will_response_reset_clears_return_code)
{
    static const byte frames[][2] = {
        { 0x02, SN_MSG_TYPE_WILLTOPICRESP },
        { 0x02, SN_MSG_TYPE_WILLMSGRESP }
    };
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));

    for (i = 0; i < (int)(sizeof(frames) / sizeof(frames[0])); i++) {
        int rc;

        XMEMSET(&g_client.msgSN, 0xA5, sizeof(g_client.msgSN));
        XMEMSET(&g_client.msgSN.willTopicResp.stat, 0,
            sizeof(g_client.msgSN.willTopicResp.stat));
        mock_net_push(&g_mock, frames[i], (int)sizeof(frames[i]));

        rc = SN_Client_WaitMessage(&g_client, 1000);
        ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
        if (frames[i][1] == SN_MSG_TYPE_WILLTOPICRESP) {
            ASSERT_EQ(0, g_client.msgSN.willTopicResp.return_code);
        }
        else {
            ASSERT_EQ(0, g_client.msgSN.willMsgResp.return_code);
        }
    }
}

/* A reader that completes another thread's SN response must release its claim
 * on the entry. MqttClient_CancelMessage waits while an entry is claimed, so a
 * claim left set after the response completed would read as a reader still
 * decoding into the caller's object. */
TEST(sn_reader_releases_completed_pendresp)
{
    SN_Subscribe sub;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&sub, 0, sizeof(sub));

    ASSERT_EQ(0, wm_SemLock(&g_client.lockClient));
    rc = MqttClient_RespList_Add(&g_client,
        (MqttPacketType)SN_MSG_TYPE_SUBACK, SN_TEST_SUB_PACKET_ID,
        &sub.pendResp, &sub.subAck);
    ASSERT_EQ(0, wm_SemUnlock(&g_client.lockClient));
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);

    /* A generic reader routes the SUBACK into the subscriber's object. */
    mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));
    (void)SN_Client_WaitMessage(&g_client, 1000);

    ASSERT_EQ(1, sub.pendResp.packetDone);
    ASSERT_EQ(0, sub.pendResp.packetProcessing);
    ASSERT_EQ(SN_TEST_SUB_TOPIC_ID, sub.subAck.topicId);

    rc = MqttClient_CancelMessage(&g_client, (MqttObject*)&sub);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NO_PENDRESP();
}
#endif /* WOLFMQTT_MULTITHREAD */

/* ============================================================================
 * SN subscribe pending-response lifecycle tests
 *
 * SN_Client_Subscribe registers &subscribe->pendResp in client->firstPendResp
 * (MULTITHREAD) and must remove it exactly once the SUBACK arrives. Under
 * WOLFMQTT_NONBLOCK the entry stays linked across MQTT_CODE_CONTINUE returns so
 * a reader thread can route the response - which is precisely why the caller
 * must keep retrying and must not free the subscribe object until the exchange
 * completes. These tests pin both halves of that contract: no entry is leaked
 * once subscribe finishes, and the entry IS still linked while a call is
 * in-flight (so a "remove before CONTINUE" change would be caught here).
 * ============================================================================ */

/* Happy path: SUBACK is immediately available. Runs in every SN build and
 * guards that the pending response is removed once the subscribe completes. */
TEST(sn_subscribe_no_continue)
{
    SN_Subscribe sub;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));

    sn_subscribe_setup(&sub);

    rc = sn_subscribe_pump(&sub, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, sub.subAck.return_code);
    ASSERT_EQ(SN_TEST_SUB_TOPIC_ID, sub.subAck.topicId);
    /* The client sent SUBSCRIBE. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* No pending response may be left dangling once subscribe completes. */
    ASSERT_NO_PENDRESP();
}

/* #2756: when the gateway rejects the subscription the SUBACK still decodes
 * cleanly, so SN_Client_WaitType normalizes the non-negative decode result to
 * MQTT_CODE_SUCCESS. Pre-fix SN_Client_Subscribe returned that SUCCESS verbatim
 * and a caller would wait forever for messages the gateway never delivers. The
 * function must now map a non-ACCEPTED subAck.return_code to
 * MQTT_CODE_ERROR_SUBSCRIBE_REJECTED while still leaving the raw gateway code
 * visible for diagnosis. Runs in every SN build. */
TEST(sn_subscribe_rejected)
{
    SN_Subscribe sub;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, SUBACK_REJECT_FRAME,
            (int)sizeof(SUBACK_REJECT_FRAME));

    sn_subscribe_setup(&sub);

    rc = sn_subscribe_pump(&sub, NULL);

    /* Pre-fix this returned MQTT_CODE_SUCCESS. */
    ASSERT_EQ(MQTT_CODE_ERROR_SUBSCRIBE_REJECTED, rc);
    /* The raw gateway reject code is still surfaced for the caller. */
    ASSERT_EQ(SN_RC_INVTOPICNAME, sub.subAck.return_code);
    /* The client still sent the SUBSCRIBE before the rejection came back. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* No pending response may be left dangling, even on the reject path. */
    ASSERT_NO_PENDRESP();
}

/* ============================================================================
 * SN publish pending-response lifecycle tests
 *
 * For QoS 1/2 SN_Client_Publish registers &publish->pendResp in
 * client->firstPendResp (MULTITHREAD) and must remove it exactly once the
 * PUBACK (QoS 1) / PUBCOMP (QoS 2) arrives. Under WOLFMQTT_NONBLOCK the entry
 * stays linked across MQTT_CODE_CONTINUE returns (the write path returns before
 * removal, and the wait path breaks before removal) so a reader thread can
 * route the response - which is exactly why the caller must keep retrying and
 * must not free the publish object until the exchange completes. The
 * sn-multithread publish_task stack-allocates SN_Publish and used to call
 * SN_Client_Publish exactly once: on a CONTINUE it returned, freeing the stack
 * frame while &publish->pendResp was still linked, and the concurrent
 * waitMessage_task / ping_task threads dereferenced the dangling entry
 * (use-after-free). These tests pin both halves of the contract: no entry is
 * leaked once publish finishes, and the entry IS still linked (pointing back
 * into the caller's object) while a call is in-flight.
 * ============================================================================ */

/* Happy path, QoS 1: PUBACK is immediately available. Runs in every SN build
 * and guards that the pending response is removed once the publish completes. */
TEST(sn_publish_qos1_no_continue)
{
    SN_Publish pub;
    byte topicId[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, PUBACK_FRAME, (int)sizeof(PUBACK_FRAME));

    sn_publish_setup(&pub, topicId, MQTT_QOS_1);

    rc = sn_publish_pump(&pub, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, pub.return_code);
    /* The client sent the PUBLISH. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* No pending response may be left dangling once publish completes. */
    ASSERT_NO_PENDRESP();
}

/* MQTT-SN 1.2 sections 5.4.11 and 5.4.13: a REGACK or PUBACK carrying a
 * ReturnCode other than Accepted (here 0x02, Rejected: invalid topic ID) is a
 * rejection, and the API must say so instead of returning success. Frames:
 * PUBACK / REGACK, Length 7, TopicId, MsgId, ReturnCode 0x02. */
TEST(sn_publish_qos1_rejected_returns_error)
{
    static const byte puback_reject[] = { 0x07, SN_MSG_TYPE_PUBACK,
                                          0x00, SN_TEST_PUB_TOPIC_ID,
                                          0x00, SN_TEST_PUB_PACKET_ID,
                                          SN_RC_INVTOPICNAME };
    SN_Publish pub;
    byte topicId[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    mock_net_push(&g_mock, puback_reject, (int)sizeof(puback_reject));
    sn_publish_setup(&pub, topicId, MQTT_QOS_1);
    rc = sn_publish_pump(&pub, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_SN_REJECTED, rc);
    ASSERT_EQ(SN_RC_INVTOPICNAME, pub.return_code);
    ASSERT_NO_PENDRESP();
}

TEST(sn_register_rejected_returns_error)
{
    static const byte regack_reject[] = { 0x07, SN_MSG_TYPE_REGACK,
                                          0x00, 0x00, 0x00, 0x07,
                                          SN_RC_NOTSUPPORTED };
    SN_Register regist;
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    mock_net_push(&g_mock, regack_reject, (int)sizeof(regack_reject));
    XMEMSET(&regist, 0, sizeof(regist));
    regist.topicName = "wolf/reg";
    regist.packet_id = 7;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_Register(&g_client, &regist);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_SN_REJECTED, rc);
    ASSERT_EQ(SN_RC_NOTSUPPORTED, regist.regack.return_code);
    ASSERT_NO_PENDRESP();
}

/* Happy path, QoS 2: the gateway answers PUBREC then PUBCOMP. The client must
 * send PUBREL in between (so >= 2 writes) and converge to SUCCESS with no
 * dangling pending response. Runs in every SN build. */
TEST(sn_publish_qos2_no_continue)
{
    SN_Publish pub;
    byte topicId[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, PUBREC_FRAME,  (int)sizeof(PUBREC_FRAME));
    mock_net_push(&g_mock, PUBCOMP_FRAME, (int)sizeof(PUBCOMP_FRAME));

    sn_publish_setup(&pub, topicId, MQTT_QOS_2);

    rc = sn_publish_pump(&pub, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* PUBLISH plus the PUBREL sent in response to PUBREC. */
    ASSERT_TRUE(g_mock.write_calls >= 2);
    /* Both gateway frames consumed. */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_NO_PENDRESP();
}

/* QoS 0 publish expects no ACK, so SN_Client_Publish must never register a
 * pending response: it completes after the write with nothing left on the
 * respList. Guards that the no-ACK path cannot leak an entry. Runs in every
 * SN build. */
TEST(sn_publish_qos0_no_pendresp)
{
    SN_Publish pub;
    byte topicId[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    sn_publish_setup(&pub, topicId, MQTT_QOS_0);

    rc = sn_publish_pump(&pub, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The client sent the PUBLISH. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* A QoS 0 publish never adds a pending response. */
    ASSERT_NO_PENDRESP();
}

/* ============================================================================
 * SN unsubscribe pending-response lifecycle tests (#6047)
 *
 * SN_Client_Unsubscribe registers &unsubscribe->pendResp in
 * client->firstPendResp (MULTITHREAD) so a reader thread can route the UNSUBACK
 * back to the unsubscribing thread. The entry must be keyed by the real Packet
 * Identifier: MqttClient_RespList_Find matches on (packet_type, packet_id), and
 * an UNSUBACK echoes the MsgId that SN_Decode_UnsubscribeAck recovers as the
 * non-zero packet_id. Pre-fix the entry was added with a hard-coded id of 0, so
 * a reader thread's RespList_Find(UNSUBACK, real_id) never matched and the
 * UNSUBACK was swallowed into the generic object, leaving the unsubscribing
 * thread blocked until cmd_timeout_ms. The same-thread case was masked because
 * SN_Client_WaitType also matches directly on wait_packet_id, so the
 * cross-thread test below is the one that pins the fix.
 * ============================================================================ */

/* Happy path: UNSUBACK is immediately available and read by the unsubscribing
 * call itself. Runs in every SN build and guards that the pending response is
 * removed once the unsubscribe completes. */
TEST(sn_unsubscribe_no_continue)
{
    SN_Unsubscribe unsub;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, UNSUBACK_FRAME, (int)sizeof(UNSUBACK_FRAME));

    sn_unsubscribe_setup(&unsub);

    rc = sn_unsubscribe_pump(&unsub, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_TEST_UNSUB_PACKET_ID, unsub.ack.packet_id);
    /* The client sent UNSUBSCRIBE. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* No pending response may be left dangling once unsubscribe completes. */
    ASSERT_NO_PENDRESP();
}

/* ============================================================================
 * SN incoming-PUBLISH with no message callback (#6217)
 *
 * The SN test harness initializes the client with a NULL msg_cb. An SN client
 * that receives a PUBLISH used to decode and discard it, return success, and
 * (for QoS>0) send a PUBACK/PUBREC falsely confirming delivery to the gateway.
 * SN_Client_HandlePacket now returns MQTT_CODE_ERROR_CALLBACK when no callback
 * is registered, so the message is reported as undeliverable and not ACKed.
 * Runs in every SN build (the fix is independent of NONBLOCK/MULTITHREAD).
 * ============================================================================ */
TEST(sn_publish_incoming_null_msg_cb_errors_no_ack)
{
    int rc, i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
            (int)sizeof(SN_PUBLISH_QOS1_FRAME));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }

    /* Pre-fix this returned MQTT_CODE_SUCCESS. */
    ASSERT_EQ(MQTT_CODE_ERROR_CALLBACK, rc);
    /* The gateway must NOT be told the QoS1 message was delivered: pre-fix a
     * PUBACK was written here, falsely confirming a dropped message. */
    ASSERT_EQ(0, g_mock.write_calls);
}

static int g_sn_wait_deliveries;
static byte g_sn_wait_last_byte;

static int sn_record_delivery(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg_new;
    (void)msg_done;
    g_sn_wait_deliveries++;
    if (msg->buffer != NULL && msg->buffer_len > 0) {
        g_sn_wait_last_byte = msg->buffer[0];
    }
    return MQTT_CODE_SUCCESS;
}

/* SN_Client_WaitMessage waits on the client's shared msgSN object. Once a
 * packet has been handled the next call must read a new one, not handle the
 * previous packet again from its leftover payload state. Two QoS 0 PUBLISH
 * frames (MQTT-SN 1.2 section 5.4.12: Length, MsgType, Flags, TopicId,
 * MsgId, Data) with different data, waited for back to back. */
TEST(sn_wait_message_reads_each_packet_once)
{
    static const byte pub1[] = { 0x08, SN_MSG_TYPE_PUBLISH, 0x00, 0x00, 0x0A,
                                 0x00, 0x00, 0x11 };
    static const byte pub2[] = { 0x08, SN_MSG_TYPE_PUBLISH, 0x00, 0x00, 0x0A,
                                 0x00, 0x00, 0x22 };
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    g_client.msg_cb = sn_record_delivery;
    g_sn_wait_deliveries = 0;
    g_sn_wait_last_byte = 0;
    mock_net_push(&g_mock, pub1, (int)sizeof(pub1));
    mock_net_push(&g_mock, pub2, (int)sizeof(pub2));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_sn_wait_deliveries);
    ASSERT_EQ(0x11, g_sn_wait_last_byte);

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_mock.in_idx);
    ASSERT_EQ(2, g_sn_wait_deliveries);
    ASSERT_EQ(0x22, g_sn_wait_last_byte);
}


/* MQTT-SN 1.2 section 6.8: QoS -1 is a client-to-gateway send-and-forget
 * flow, so a PUBLISH with QoS bits 0b11 from the gateway is malformed. It
 * must be neither delivered nor answered (the QoS 2 PUBREC branch would
 * otherwise catch it). Frame: Length 8, PUBLISH, Flags QoS 0b11 + predefined
 * Topic Id (0x61), TopicId 1, MsgId 0, Data 'x'. */
TEST(sn_inbound_qos_m1_publish_rejected)
{
    static const byte pub[] = { 0x08, SN_MSG_TYPE_PUBLISH, 0x61, 0x00, 0x01,
                                0x00, 0x00, 'x' };
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    g_client.msg_cb = sn_record_delivery;
    g_sn_wait_deliveries = 0;
    mock_net_push(&g_mock, pub, (int)sizeof(pub));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, g_sn_wait_deliveries);
    ASSERT_EQ(0, g_mock.out_len);
}

#if WOLFMQTT_MAX_QOS < 2
/* A build capped below QoS 2 has no QoS 2 duplicate suppression, so an
 * inbound QoS 2 PUBLISH is a protocol error: neither delivered nor answered.
 * Frame: Length 8, PUBLISH, Flags QoS 0b10 + predefined Topic Id (0x41),
 * TopicId 1, MsgId 5, Data 'x'. */
TEST(sn_inbound_publish_above_build_max_qos_rejected)
{
    static const byte pub[] = { 0x08, SN_MSG_TYPE_PUBLISH, 0x41, 0x00, 0x01,
                                0x00, 0x05, 'x' };
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    g_client.msg_cb = sn_record_delivery;
    g_sn_wait_deliveries = 0;
    mock_net_push(&g_mock, pub, (int)sizeof(pub));

    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_EQ(0, g_sn_wait_deliveries);
    ASSERT_EQ(0, g_mock.out_len);
}
#endif
#if WOLFMQTT_MAX_QOS >= 2
static int g_sn_qos2_deliveries;

static int sn_count_qos2_delivery(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_sn_qos2_deliveries++;
    return MQTT_CODE_SUCCESS;
}

/* Count short-form (1-byte length) MQTT-SN frames of a type in the capture. */
static int sn_out_count(const MockNet* net, byte packet_type)
{
    int count = 0;
    int pos = 0;

    while (pos + 1 < net->out_len && net->out[pos] >= 2) {
        if (net->out[pos + 1] == packet_type) {
            count++;
        }
        pos += net->out[pos];
    }
    return count;
}

/* MQTT-SN 1.2 section 6.7: a QoS 2 PUBLISH is answered with PUBREC and its
 * delivery completes with PUBREL/PUBCOMP. A retransmitted PUBLISH (DUP set)
 * for an id still awaiting PUBREL must be acknowledged again but not handed
 * to the application a second time. Once PUBREL has released the id, a new
 * PUBLISH may reuse it and is delivered. Frames: PUBLISH QoS 2 id 7 (flags
 * 0x40), its DUP retransmit (0xC0), PUBREL id 7, a new PUBLISH id 7. */
TEST(sn_qos2_retransmit_not_delivered_twice)
{
    static const byte pub[]  = { 0x09, SN_MSG_TYPE_PUBLISH, 0x40, 0x00, 0x0A,
                                 0x00, 0x07, 0x01, 0x02 };
    static const byte dup[]  = { 0x09, SN_MSG_TYPE_PUBLISH, 0xC0, 0x00, 0x0A,
                                 0x00, 0x07, 0x01, 0x02 };
    static const byte rel[]  = { 0x04, SN_MSG_TYPE_PUBREL, 0x00, 0x07 };
    static const byte pub2[] = { 0x09, SN_MSG_TYPE_PUBLISH, 0x40, 0x00, 0x0A,
                                 0x00, 0x07, 0x03, 0x04 };
    int rc = MQTT_CODE_SUCCESS;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    g_client.msg_cb = sn_count_qos2_delivery;
    g_sn_qos2_deliveries = 0;
    mock_net_push(&g_mock, pub, (int)sizeof(pub));
    mock_net_push(&g_mock, dup, (int)sizeof(dup));
    mock_net_push(&g_mock, rel, (int)sizeof(rel));
    mock_net_push(&g_mock, pub2, (int)sizeof(pub2));

    for (i = 0; i < 40 && g_mock.in_idx < g_mock.in_count; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
        if (rc != MQTT_CODE_SUCCESS && rc != MQTT_CODE_CONTINUE) {
            FAIL("SN_Client_WaitMessage failed");
        }
    }
    /* Let a pending response from the last frame finish. */
    for (i = 0; i < 4 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }

    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_EQ(2, g_sn_qos2_deliveries);
    ASSERT_EQ(3, sn_out_count(&g_mock, SN_MSG_TYPE_PUBREC));
    ASSERT_EQ(1, sn_out_count(&g_mock, SN_MSG_TYPE_PUBCOMP));
}

/* A new QoS 2 id that does not fit the de-duplication table cannot be
 * tracked, so it is refused with MQTT_CODE_ERROR_PACKET_ID rather than
 * delivered: delivered untracked, its retransmit would reach the application
 * again (MQTT-SN 1.2 section 6.7). No PUBREC is sent. */
TEST(sn_qos2_full_table_refuses_new_id)
{
    static const byte pub[] = { 0x09, SN_MSG_TYPE_PUBLISH, 0x40, 0x00, 0x0A,
                                0x01, 0x00, 0x01, 0x02 };   /* id 0x0100 */
    int rc = MQTT_CODE_CONTINUE;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));
    g_client.msg_cb = sn_count_qos2_delivery;
    g_sn_qos2_deliveries = 0;
    for (i = 0; i < MQTT_MAX_RECV_QOS2; i++) {
        g_client.recv_qos2_pending[i] = (word16)(i + 1);
    }
    mock_net_push(&g_mock, pub, (int)sizeof(pub));

    for (i = 0; i < 10 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }

    ASSERT_EQ(MQTT_CODE_ERROR_PACKET_ID, rc);
    ASSERT_EQ(0, g_sn_qos2_deliveries);
    ASSERT_EQ(0, sn_out_count(&g_mock, SN_MSG_TYPE_PUBREC));
}

/* A clean-session CONNECT starts with no inbound QoS 2 flows, so the
 * de-duplication table is cleared once the gateway accepts it; a
 * non-clean-session CONNECT resumes and keeps it, but only for the ClientId
 * whose Session established it. The first CONNECT always uses the default
 * ClientId; the reconnect uses client_id. */
static int sn_connect_keeps_qos2_id(int clean_session, const char* client_id)
{
    SN_Connect mc;
    int rc;

    if (sn_client_init(0) != MQTT_CODE_SUCCESS) {
        return -1;
    }
    mock_net_push(&g_mock, CONNACK_FRAME, (int)sizeof(CONNACK_FRAME));
    sn_will_setup_connect(&mc);
    mc.enable_lwt = 0;
    rc = sn_connect_pump(&mc, NULL);
    if (rc != MQTT_CODE_SUCCESS) {
        return -1;
    }
    g_client.recv_qos2_pending[0] = 0x0042;
    mock_net_push(&g_mock, CONNACK_FRAME, (int)sizeof(CONNACK_FRAME));
    sn_will_setup_connect(&mc);
    mc.enable_lwt = 0;
    mc.clean_session = (byte)clean_session;
    mc.client_id = client_id;
    rc = sn_connect_pump(&mc, NULL);
    if (rc != MQTT_CODE_SUCCESS) {
        return -1;
    }
    return g_client.recv_qos2_pending[0] == 0x0042;
}

TEST(sn_qos2_table_cleared_by_clean_session_connect)
{
    ASSERT_EQ(0, sn_connect_keeps_qos2_id(1, "wolfMQTT-sn-test"));
    ASSERT_EQ(1, sn_connect_keeps_qos2_id(0, "wolfMQTT-sn-test"));
}

/* A non-clean CONNECT under a different ClientId is a different Session, so
 * a pending id from the previous one must not suppress a new QoS 2 PUBLISH
 * that reuses it. */
TEST(sn_qos2_table_cleared_by_client_id_change)
{
    ASSERT_EQ(0, sn_connect_keeps_qos2_id(0, "wolfMQTT-sn-other"));
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
static int sn_mt_only_packet_count(const MockNet* net, byte packet_type)
{
    int count = 0;
    int pos = 0;

    while (pos < net->out_len) {
        int frame_len;
        int type_pos;

        if (net->out[pos] == 1) {
            if (pos + 3 >= net->out_len) {
                return -1;
            }
            frame_len = ((int)net->out[pos + 1] << 8) | net->out[pos + 2];
            type_pos = pos + 3;
        }
        else {
            frame_len = net->out[pos];
            type_pos = pos + 1;
        }
        if (frame_len <= type_pos - pos || pos + frame_len > net->out_len) {
            return -1;
        }
        if (net->out[type_pos] == packet_type) {
            count++;
        }
        pos += frame_len;
    }
    return count;
}

static int sn_mt_only_continue_publish(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_incoming_publish_calls++;
    return MQTT_CODE_CONTINUE;
}

/* A message callback result other than SUCCESS is terminal. In a blocking
 * build, CONTINUE must therefore release the receive lock and consume the
 * packet rather than treating the callback result as an internal retry. */
TEST(sn_mt_only_callback_continue_releases_reader)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_incoming_publish_calls = 0;
    g_client.msg_cb = sn_mt_only_continue_publish;
    mock_net_push(&g_mock, SN_PUBLISH_QOS0_FRAME,
        (int)sizeof(SN_PUBLISH_QOS0_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
    if (g_client.read.isActive ||
            g_client.msgSN.publish.stat.isReadActive) {
        MqttReadStop(&g_client, &g_client.msgSN.publish.stat);
        g_client.msgSN.publish.stat.read = MQTT_MSG_BEGIN;
        FAIL("terminal callback result retained the client reader");
    }
    ASSERT_EQ(MQTT_MSG_BEGIN, g_client.msgSN.publish.stat.read);

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
}

static void* sn_ping_race_first_thread(void* arg)
{
    SnPingRaceCtx* race = (SnPingRaceCtx*)arg;

    race->first_rc = SN_Client_Ping(&g_client, NULL);
    return NULL;
}

static void* sn_ping_race_second_thread(void* arg)
{
    SnPingRaceCtx* race = (SnPingRaceCtx*)arg;

    race->second_rc = SN_Client_Ping(&g_client, NULL);
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return NULL;
    }
    race->second_done = 1;
    if (pthread_cond_broadcast(&race->cond) != 0) {
        race->sync_error = 1;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
    }
    return NULL;
}

/* MQTT-SN 1.2 section 5.10 requires one PINGREQ/PINGRESP exchange. A second
 * NULL-ping caller must not reset the client-owned request while the first
 * caller has its pending response linked. */
TEST(sn_mt_only_concurrent_null_ping_preserves_pending_response)
{
    pid_t child;
    int status;

    child = fork();
    ASSERT_TRUE(child >= 0);
    if (child == 0) {
        SnPingRaceCtx race;
        pthread_t first_thread;
        pthread_t second_thread;
        struct timespec deadline;
        int wait_rc = 0;
        int second_finished_while_blocked;
        int pending_intact;
        int rc;
        int ok;

        (void)alarm(3);
        XMEMSET(&race, 0, sizeof(race));
        rc = sn_client_init(0);
        if (rc != MQTT_CODE_SUCCESS ||
                pthread_mutex_init(&race.mutex, NULL) != 0 ||
                pthread_cond_init(&race.cond, NULL) != 0) {
            _exit(1);
        }
        g_ping_race = &race;
        if (pthread_create(&first_thread, NULL,
                sn_ping_race_first_thread, &race) != 0) {
            _exit(1);
        }
        if (pthread_mutex_lock(&race.mutex) != 0) {
            _exit(1);
        }
        while (!race.first_write_blocked && !race.sync_error) {
            if (pthread_cond_wait(&race.cond, &race.mutex) != 0) {
                race.sync_error = 1;
            }
        }
        if (pthread_mutex_unlock(&race.mutex) != 0 ||
                pthread_create(&second_thread, NULL,
                    sn_ping_race_second_thread, &race) != 0 ||
                pthread_mutex_lock(&race.mutex) != 0 ||
                clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
            _exit(1);
        }
        deadline.tv_sec++;
        while (!race.second_done && !race.sync_error && wait_rc == 0) {
            wait_rc = pthread_cond_timedwait(&race.cond, &race.mutex,
                &deadline);
        }
        second_finished_while_blocked = race.second_done;
        pending_intact = g_client.firstPendResp ==
                &g_client.pingSN.pendResp &&
            g_client.pingSN.pendResp.packet_type ==
                (MqttPacketType)SN_MSG_TYPE_PING_RESP;
        mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));
        race.release_first_write = 1;
        if (pthread_cond_broadcast(&race.cond) != 0 ||
                pthread_mutex_unlock(&race.mutex) != 0 ||
                pthread_join(first_thread, NULL) != 0 ||
                pthread_join(second_thread, NULL) != 0) {
            _exit(1);
        }
        g_ping_race = NULL;
        ok = !race.sync_error && second_finished_while_blocked &&
            pending_intact && race.first_rc == MQTT_CODE_SUCCESS &&
            race.second_rc == MQTT_CODE_CONTINUE &&
            sn_mt_only_packet_count(&g_mock, SN_MSG_TYPE_PING_REQ) == 1 &&
            g_client.firstPendResp == NULL;
        MqttClient_DeInit(&g_client);
        (void)pthread_cond_destroy(&race.cond);
        (void)pthread_mutex_destroy(&race.mutex);
        _exit(ok ? 0 : 1);
    }

    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));
}

static int sn_mt_only_accept_publish(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    int sync_rc;

    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    sync_rc = pthread_mutex_lock(&g_mt_only_race->mutex);
    if (sync_rc != 0) {
        g_mt_only_race->sync_error = 1;
        return MQTT_CODE_ERROR_SYSTEM;
    }
    g_mt_only_race->incoming_delivered++;
    if (pthread_cond_broadcast(&g_mt_only_race->cond) != 0) {
        g_mt_only_race->sync_error = 1;
    }
    if (pthread_mutex_unlock(&g_mt_only_race->mutex) != 0) {
        g_mt_only_race->sync_error = 1;
    }
    return g_mt_only_race->sync_error ? MQTT_CODE_ERROR_SYSTEM :
        MQTT_CODE_SUCCESS;
}

static int sn_mt_only_arm_auto_reply_continue(MqttClient* client,
    MqttMessage* msg, byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_mt_only_async_callback_count++;
    g_mock.write_continue_count = 1;
    return MQTT_CODE_SUCCESS;
}

/* A blocking operation must finish an asynchronous automatic PUBACK write
 * internally before returning to its caller. The child alarm bounds a stale
 * read/write lock self-deadlock. */
TEST(sn_mt_only_subscribe_blocks_through_async_auto_reply)
{
    pid_t child;
    int status;

    child = fork();
    ASSERT_TRUE(child >= 0);
    if (child == 0) {
        SN_Subscribe subscribe;
        int rc;
        int ok;

        (void)alarm(2);
        rc = sn_client_init(0);
        if (rc != MQTT_CODE_SUCCESS) {
            _exit(1);
        }
        sn_subscribe_setup(&subscribe);
        g_mt_only_async_callback_count = 0;
        g_client.msg_cb = sn_mt_only_arm_auto_reply_continue;
        mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
            (int)sizeof(SN_PUBLISH_QOS1_FRAME));
        mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));

        rc = SN_Client_Subscribe(&g_client, &subscribe);
        ok = rc == MQTT_CODE_SUCCESS &&
            g_mt_only_async_callback_count == 1 &&
            sn_mt_only_packet_count(&g_mock, SN_MSG_TYPE_SUBSCRIBE) == 1 &&
            sn_mt_only_packet_count(&g_mock, SN_MSG_TYPE_PUBACK) == 1 &&
            g_client.firstPendResp == NULL;
        MqttClient_DeInit(&g_client);
        _exit(ok ? 0 : 1);
    }

    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));
}

static void* sn_mt_only_subscribe_thread(void* arg)
{
    SnMtOnlyRaceCtx* race = (SnMtOnlyRaceCtx*)arg;

    race->subscribe_rc = SN_Client_Subscribe(&g_client, &race->subscribe);
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return NULL;
    }
    race->subscribe_done = 1;
    if (race->writer_active) {
        race->subscribe_done_while_writer_active = 1;
    }
    if (pthread_cond_broadcast(&race->cond) != 0) {
        race->sync_error = 1;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
    }
    return NULL;
}

static void* sn_mt_only_publish_thread(void* arg)
{
    SnMtOnlyRaceCtx* race = (SnMtOnlyRaceCtx*)arg;

    race->publish_rc = MqttClient_Publish(&g_client, &race->publish);
    if (pthread_mutex_lock(&race->mutex) != 0) {
        race->sync_error = 1;
        return NULL;
    }
    race->publish_done = 1;
    if (pthread_cond_broadcast(&race->cond) != 0) {
        race->sync_error = 1;
    }
    if (pthread_mutex_unlock(&race->mutex) != 0) {
        race->sync_error = 1;
    }
    return NULL;
}

/* MQTT-SN 1.2 sections 5.3.4 and 5.4.4: an unrelated QoS 1 PUBLISH received
 * while waiting for SUBACK must be acknowledged without abandoning or
 * retransmitting the subscription. This target deliberately excludes
 * WOLFMQTT_NONBLOCK so writer contention must serialize instead of escaping as
 * an operation-level continuation. */
TEST(sn_subscribe_waits_for_mt_only_automatic_reply_writer)
{
    SnMtOnlyRaceCtx race;
    pthread_t subscribe_thread;
    pthread_t publish_thread;
    struct timespec deadline;
    byte payload = 0xA5;
    int wait_rc = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&race, 0, sizeof(race));
    ASSERT_EQ(0, pthread_mutex_init(&race.mutex, NULL));
    ASSERT_EQ(0, pthread_cond_init(&race.cond, NULL));
    sn_subscribe_setup(&race.subscribe);
    race.publish.topic_name = "writer/topic";
    race.publish.qos = MQTT_QOS_0;
    race.publish.buffer = &payload;
    race.publish.total_len = sizeof(payload);
    g_client.msg_cb = sn_mt_only_accept_publish;
    ASSERT_TRUE(mqtt_mt_only_mark_connect_sent());
    g_mt_only_race = &race;
    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
        (int)sizeof(SN_PUBLISH_QOS1_FRAME));
    mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));

    ASSERT_EQ(0, pthread_create(&subscribe_thread, NULL,
        sn_mt_only_subscribe_thread, &race));
    ASSERT_EQ(0, pthread_mutex_lock(&race.mutex));
    while (!race.reader_waiting) {
        ASSERT_EQ(0, pthread_cond_wait(&race.cond, &race.mutex));
    }
    ASSERT_EQ(0, pthread_mutex_unlock(&race.mutex));

    ASSERT_EQ(0, pthread_create(&publish_thread, NULL,
        sn_mt_only_publish_thread, &race));
    ASSERT_EQ(0, pthread_mutex_lock(&race.mutex));
    while (!race.incoming_delivered && !race.sync_error &&
            !race.publish_done) {
        ASSERT_EQ(0, pthread_cond_wait(&race.cond, &race.mutex));
    }
    ASSERT_EQ(0, clock_gettime(CLOCK_REALTIME, &deadline));
    deadline.tv_sec++;
    while (!race.subscribe_done && !race.sync_error && wait_rc == 0) {
        wait_rc = pthread_cond_timedwait(&race.cond, &race.mutex, &deadline);
    }
    ASSERT_TRUE(wait_rc == 0 || wait_rc == ETIMEDOUT);
    race.release_writer = 1;
    ASSERT_EQ(0, pthread_cond_broadcast(&race.cond));
    ASSERT_EQ(0, pthread_mutex_unlock(&race.mutex));

    ASSERT_EQ(0, pthread_join(publish_thread, NULL));
    ASSERT_EQ(0, pthread_join(subscribe_thread, NULL));
    g_mt_only_race = NULL;

    ASSERT_EQ(0, race.sync_error);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.publish_rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, race.subscribe_rc);
    ASSERT_EQ(1, race.incoming_delivered);
    ASSERT_EQ(0, race.subscribe_done_while_writer_active);
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_EQ(1, sn_mt_only_packet_count(&g_mock, SN_MSG_TYPE_SUBSCRIBE));
    ASSERT_EQ(1, sn_mt_only_packet_count(&g_mock, SN_MSG_TYPE_PUBACK));
    ASSERT_NO_PENDRESP();

    ASSERT_EQ(0, pthread_cond_destroy(&race.cond));
    ASSERT_EQ(0, pthread_mutex_destroy(&race.mutex));
}
#endif

#ifndef WOLFMQTT_MULTITHREAD
static int sn_st_nested_ping_callback(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_st_ping_callback_count++;
    if (g_st_ping_callback_count == 1) {
        g_st_nested_ping_rc = SN_Client_Ping(client, NULL);
    }
    return MQTT_CODE_SUCCESS;
}

/* The client-owned NULL-PING object must not be re-entered by an application
 * callback while its outer PINGREQ/PINGRESP exchange is active. */
TEST(sn_st_null_ping_rejects_callback_reentry)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_st_nested_ping_rc = MQTT_CODE_SUCCESS;
    g_st_ping_callback_count = 0;
    g_client.msg_cb = sn_st_nested_ping_callback;
    mock_net_push(&g_mock, SN_PUBLISH_QOS0_FRAME,
        (int)sizeof(SN_PUBLISH_QOS0_FRAME));
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    rc = SN_Client_Ping(&g_client, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_st_ping_callback_count);
    ASSERT_EQ(MQTT_CODE_CONTINUE, g_st_nested_ping_rc);
    ASSERT_EQ(0, g_client.pingSN_busy);
}
#endif

/* Automatic response retries can be needed after either a partial
 * non-blocking write or multithreaded writer contention. */
#if defined(WOLFMQTT_NONBLOCK) || defined(WOLFMQTT_MULTITHREAD)

static int g_incoming_register_calls;
static int sn_wait_message_pump(void);
#ifdef WOLFMQTT_MULTITHREAD
static int g_reentrant_send_rc;
#endif

#if defined(WOLFMQTT_NONBLOCK) || \
    defined(WOLFMQTT_TEST_SN_MT_ONLY_THREADS)
static int sn_accept_incoming_publish(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_incoming_publish_calls++;
    return MQTT_CODE_SUCCESS;
}
#endif

#if defined(WOLFMQTT_NONBLOCK) && \
    !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
static int sn_accept_incoming_register(word16 topic_id, const char* topic_name,
    void* ctx)
{
    (void)topic_id;
    (void)topic_name;
    (void)ctx;
    g_incoming_register_calls++;
    return MQTT_CODE_SUCCESS;
}
#endif

#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
static int mqtt_mt_only_reentrant_publish_cb(MqttPublish* publish)
{
    MqttPing ping;

    XMEMSET(&ping, 0, sizeof(ping));
    g_mt_only_reentrant_send_rc = MqttClient_Ping_ex(&g_client, &ping);
    XMEMSET(publish->buffer, 0x5A, publish->buffer_len);
    return (int)publish->buffer_len;
}

/* A streaming PUBLISH owns lockSend while asking the application for the next
 * payload chunk. A same-thread send from that callback must return CONTINUE,
 * not wait forever on the non-recursive lock it already owns. Run the call in
 * a child so the alarm turns any future deadlock into a bounded test failure. */
TEST(mqtt_mt_only_stream_callback_reentrant_send_does_not_deadlock)
{
    pid_t child;
    int status;

    child = fork();
    ASSERT_TRUE(child >= 0);
    if (child == 0) {
        MqttPublish publish;
        byte payload = 0;
        int rc;

        (void)alarm(2);
        rc = sn_client_init(0);
        if (rc == MQTT_CODE_SUCCESS && !mqtt_mt_only_mark_connect_sent()) {
            rc = MQTT_CODE_ERROR_SYSTEM;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMSET(&publish, 0, sizeof(publish));
            publish.topic_name = "reentrant/topic";
            publish.qos = MQTT_QOS_0;
            publish.buffer = &payload;
            publish.buffer_len = sizeof(payload);
            publish.total_len = sizeof(payload);
            g_mt_only_reentrant_send_rc = MQTT_CODE_ERROR_SYSTEM;
            rc = MqttClient_Publish_ex(&g_client, &publish,
                mqtt_mt_only_reentrant_publish_cb);
            MqttClient_DeInit(&g_client);
        }
        _exit((rc == MQTT_CODE_SUCCESS &&
            g_mt_only_reentrant_send_rc == MQTT_CODE_CONTINUE) ? 0 : 1);
    }

    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));
}

static int mqtt_mt_only_reentrant_sn_wait_cb(MqttPublish* publish)
{
    g_mt_only_reentrant_wait_rc = SN_Client_WaitMessage(&g_client, 1000);
    XMEMSET(publish->buffer, 0x5A, publish->buffer_len);
    return (int)publish->buffer_len;
}

/* A blocking streaming callback already owns the client writer. Processing an
 * incoming MQTT-SN PUBLISH from that callback must return without spinning
 * when its automatic PUBACK cannot re-enter the same writer. */
TEST(mqtt_mt_only_stream_callback_sn_wait_does_not_spin)
{
    pid_t child;
    int status;

    child = fork();
    ASSERT_TRUE(child >= 0);
    if (child == 0) {
        MqttPublish publish;
        byte payload = 0;
        int rc;
        int ok;

        (void)alarm(2);
        rc = sn_client_init(0);
        if (rc != MQTT_CODE_SUCCESS || !mqtt_mt_only_mark_connect_sent()) {
            _exit(1);
        }
        g_client.msg_cb = sn_accept_incoming_publish;
        g_incoming_publish_calls = 0;
        g_mt_only_reentrant_wait_rc = MQTT_CODE_ERROR_SYSTEM;
        mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
            (int)sizeof(SN_PUBLISH_QOS1_FRAME));
        XMEMSET(&publish, 0, sizeof(publish));
        publish.topic_name = "reentrant/topic";
        publish.qos = MQTT_QOS_0;
        publish.buffer = &payload;
        publish.buffer_len = sizeof(payload);
        publish.total_len = sizeof(payload);

        rc = MqttClient_Publish_ex(&g_client, &publish,
            mqtt_mt_only_reentrant_sn_wait_cb);
        ok = rc == MQTT_CODE_SUCCESS &&
            g_mt_only_reentrant_wait_rc == MQTT_CODE_CONTINUE &&
            g_incoming_publish_calls == 1 && !g_client.read.isActive &&
            !g_client.msgSN.publish.stat.isReadActive;
        MqttClient_DeInit(&g_client);
        _exit(ok ? 0 : 1);
    }

    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));
}

/* MQTT-SN 1.2 section 5.4.4 requires one application delivery and one PUBACK
 * even when a blocking multithreaded transport reports an asynchronous
 * continuation while writing the automatic response. */
TEST(sn_mt_only_publish_blocks_through_async_auto_reply)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_client.msg_cb = sn_accept_incoming_publish;
    g_incoming_publish_calls = 0;
    g_mock.write_continue_count = 1;
    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
        (int)sizeof(SN_PUBLISH_QOS1_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
    ASSERT_EQ((int)sizeof(SN_PUBACK_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PUBACK_FRAME, g_mock.out, sizeof(SN_PUBACK_FRAME));
}
#endif

#ifdef WOLFMQTT_MULTITHREAD
static int sn_send_from_incoming_publish(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    SN_Publish publish;
    byte topic_id[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };

    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_incoming_publish_calls++;
    sn_publish_setup(&publish, topic_id, MQTT_QOS_0);
    g_reentrant_send_rc = SN_Client_Publish(client, &publish);
    return g_reentrant_send_rc;
}

static int sn_send_from_incoming_register(word16 topic_id,
    const char* topic_name, void* ctx)
{
    MqttClient* client = (MqttClient*)ctx;
    SN_Publish publish;
    byte publish_topic_id[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };

    (void)topic_id;
    (void)topic_name;
    g_incoming_register_calls++;
    sn_publish_setup(&publish, publish_topic_id, MQTT_QOS_0);
    g_reentrant_send_rc = SN_Client_Publish(client, &publish);
    return g_reentrant_send_rc;
}
#endif

static int sn_wait_message_pump(void)
{
    int rc = MQTT_CODE_CONTINUE;
    int i;

    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_WaitMessage(&g_client, 1000);
    }
    return rc;
}

/* MQTT-SN 1.2 section 5.4.4 requires a QoS 1 PUBLISH to receive PUBACK.
 * A partial transport write must resume without delivering the PUBLISH twice. */
#ifdef WOLFMQTT_NONBLOCK
TEST(sn_publish_auto_reply_resumes_partial_write)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_client.msg_cb = sn_accept_incoming_publish;
    g_incoming_publish_calls = 0;
    g_mock.write_chunk = 1;
    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
        (int)sizeof(SN_PUBLISH_QOS1_FRAME));

    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
    ASSERT_EQ((int)sizeof(SN_PUBACK_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PUBACK_FRAME, g_mock.out, sizeof(SN_PUBACK_FRAME));
}
#endif

/* Reserve an unrelated writer before receiving a QoS 1 PUBLISH. Application
 * delivery happens outside the response writer, then the retry must avoid
 * replaying the callback while it waits to emit PUBACK. */
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
TEST(sn_publish_busy_writer_does_not_replay_callback)
{
    MqttMsgStat busy_stat;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&busy_stat, 0, sizeof(busy_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttWriteStart(&g_client, &busy_stat));
    g_client.msg_cb = sn_accept_incoming_publish;
    g_incoming_publish_calls = 0;
    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
        (int)sizeof(SN_PUBLISH_QOS1_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
    ASSERT_EQ(0, g_mock.out_len);

    MqttWriteStop(&g_client, &busy_stat);
    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
    ASSERT_EQ((int)sizeof(SN_PUBACK_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PUBACK_FRAME, g_mock.out, sizeof(SN_PUBACK_FRAME));
}
#endif

#ifdef WOLFMQTT_MULTITHREAD
/* An incoming PUBLISH callback may itself send a QoS 0 PUBLISH. The automatic
 * PUBACK writer must not hold lockSend across application code. */
TEST(sn_publish_callback_can_send)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_client.msg_cb = sn_send_from_incoming_publish;
    g_incoming_publish_calls = 0;
    g_reentrant_send_rc = MQTT_CODE_ERROR_SYSTEM;
    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
        (int)sizeof(SN_PUBLISH_QOS1_FRAME));

    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, g_reentrant_send_rc);
    ASSERT_EQ(1, g_incoming_publish_calls);
    ASSERT_TRUE(g_mock.out_len > (int)sizeof(SN_PUBACK_FRAME));
    ASSERT_EQ(SN_MSG_TYPE_PUBLISH, g_mock.out[1]);
    ASSERT_MEM_EQ(SN_PUBACK_FRAME,
        &g_mock.out[g_mock.out_len - (int)sizeof(SN_PUBACK_FRAME)],
        sizeof(SN_PUBACK_FRAME));
}
#endif

/* MQTT-SN 1.2 section 5.3.5 requires REGISTER to receive REGACK. */
#ifdef WOLFMQTT_NONBLOCK
TEST(sn_register_auto_reply_resumes_partial_write)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_mock.write_chunk = 1;
    mock_net_push(&g_mock, SN_REGISTER_FRAME, (int)sizeof(SN_REGISTER_FRAME));

    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(SN_REGACK_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_REGACK_FRAME, g_mock.out, sizeof(SN_REGACK_FRAME));
}
#endif

#ifdef WOLFMQTT_NONBLOCK
/* A plain SN_Client_Disconnect (NULL object) must keep its resume position
 * across MQTT_CODE_CONTINUE through the client-owned state: a transport that
 * accepts one byte per write still completes exactly one DISCONNECT frame,
 * never restarting at byte zero and duplicating the prefix. */
TEST(sn_disconnect_chunked_write_completes_exact_frame)
{
    static const byte disconnect_frame[] = { 0x02, SN_MSG_TYPE_DISCONNECT };
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_mock.write_chunk = 1;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_Disconnect(&g_client);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(disconnect_frame), g_mock.out_len);
    ASSERT_MEM_EQ(disconnect_frame, g_mock.out, sizeof(disconnect_frame));
}
#endif

#if defined(WOLFMQTT_NONBLOCK) && defined(WOLFMQTT_DISCONNECT_CB)
static int g_sn_disconnect_cb_calls;
static int sn_disconnect_cb_count(MqttClient* client, int error_code,
    void* ctx)
{
    (void)client; (void)error_code; (void)ctx;
    g_sn_disconnect_cb_calls++;
    return 0;
}

/* MQTT-SN 1.2 section 6.14: the gateway answers a DISCONNECT carrying a
 * Duration with a DISCONNECT that acknowledges the sleep request. That reply
 * is not a gateway-initiated disconnect, so the disconnect callback must not
 * fire for it. */
TEST(sn_sleep_disconnect_ack_does_not_fire_disconnect_cb)
{
    /* DISCONNECT with Duration 10: Length 4, MsgType, Duration (2 bytes) */
    static const byte sleep_frame[] = { 0x04, SN_MSG_TYPE_DISCONNECT,
        0x00, 0x0A };
    /* Gateway acknowledgment: Length 2, MsgType */
    static const byte ack_frame[] = { 0x02, SN_MSG_TYPE_DISCONNECT };
    SN_Disconnect disconnect;
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_sn_disconnect_cb_calls = 0;
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttClient_SetDisconnectCallback(&g_client,
        sn_disconnect_cb_count, NULL));
    mock_net_push(&g_mock, ack_frame, (int)sizeof(ack_frame));

    XMEMSET(&disconnect, 0, sizeof(disconnect));
    disconnect.sleepTmr = 10;
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_Disconnect_ex(&g_client, &disconnect);
    }
    ASSERT_TRUE(rc >= 0);
    ASSERT_MEM_EQ(sleep_frame, g_mock.out, sizeof(sleep_frame));
    ASSERT_EQ(0, g_sn_disconnect_cb_calls);
    ASSERT_NO_PENDRESP();
}
#endif

/* A publish object must be reusable after a terminal write error: the failed
 * send resets its state so the next attempt re-encodes instead of resuming a
 * cleared, zero-length write. */
TEST(sn_publish_reusable_after_write_error)
{
    SN_Publish publish;
    byte topic_id[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    sn_publish_setup(&publish, topic_id, MQTT_QOS_0);
    g_mock.write_fail_rc = MQTT_CODE_ERROR_NETWORK;
    rc = SN_Client_Publish(&g_client, &publish);
    ASSERT_TRUE(rc < 0);

    g_mock.write_fail_rc = 0;
    rc = SN_Client_Publish(&g_client, &publish);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_mock.out_len > 0);
}

#if defined(WOLFMQTT_NONBLOCK) && defined(WOLFMQTT_MULTITHREAD) && \
    !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
/* A request whose write returns MQTT_CODE_CONTINUE must keep write ownership
 * and its pending response: tx_buf and client->write still describe the
 * unfinished packet, so releasing the writer would let another sender overwrite
 * them and resume from a stale offset. The next call must resume that same
 * write and put exactly one packet on the wire. */
TEST(sn_register_partial_write_retains_send_state)
{
    SN_Register regist;
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&regist, 0, sizeof(regist));
    regist.topicName = "wolf/reg";
    regist.packet_id = 7;
    g_mock.write_continue_count = 1;

    rc = SN_Client_Register(&g_client, &regist);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    /* The write is unfinished, so the request still owns the send path:
     * pre-fix the state stayed at BEGIN and the pending response was
     * dropped. */
    ASSERT_EQ(MQTT_MSG_HEADER, (int)regist.stat.write);
    ASSERT_NOT_NULL(g_client.firstPendResp);

    /* Resume: the same packet completes, then the REGACK is consumed. */
    mock_net_push(&g_mock, SN_REGACK_ACCEPTED_FRAME,
        (int)sizeof(SN_REGACK_ACCEPTED_FRAME));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_Register(&g_client, &regist);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* Exactly one REGISTER reached the wire: an SN packet's first byte is its
     * length, so a re-encoded or duplicated send would exceed it. */
    ASSERT_TRUE(g_mock.out_len > 1);
    ASSERT_EQ((int)g_mock.out[0], g_mock.out_len);
    ASSERT_EQ(SN_MSG_TYPE_REGISTER, g_mock.out[1]);
    ASSERT_NULL(g_client.firstPendResp);
}

/* Retaining write ownership across MQTT_CODE_CONTINUE must not deadlock a
 * second send from the same thread: MqttWriteStart reports the in-progress
 * write as MQTT_CODE_CONTINUE instead of blocking on the non-recursive
 * lockSend, and the original request still resumes and completes. */
TEST(sn_register_partial_write_second_send_not_deadlocked)
{
    SN_Register regist;
    SN_PingReq ping;
    int rc;
    int i;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&regist, 0, sizeof(regist));
    regist.topicName = "wolf/reg";
    regist.packet_id = 7;
    g_mock.write_continue_count = 1;
    rc = SN_Client_Register(&g_client, &regist);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* A second send while the Register write is unfinished must be turned
     * away as busy, not block forever on the lock this thread holds. */
    XMEMSET(&ping, 0, sizeof(ping));
    rc = SN_Client_Ping(&g_client, &ping);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* The original request still resumes and completes. */
    mock_net_push(&g_mock, SN_REGACK_ACCEPTED_FRAME,
        (int)sizeof(SN_REGACK_ACCEPTED_FRAME));
    rc = MQTT_CODE_CONTINUE;
    for (i = 0; i < 20 && rc == MQTT_CODE_CONTINUE; i++) {
        rc = SN_Client_Register(&g_client, &regist);
    }
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NULL(g_client.firstPendResp);
}
#endif

/* REGISTER has the same callback-before-response ordering requirement: the
 * callback runs once, then REGACK waits for the busy writer to be released. */
#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
TEST(sn_register_busy_writer_does_not_replay_callback)
{
    MqttMsgStat busy_stat;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&busy_stat, 0, sizeof(busy_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttWriteStart(&g_client, &busy_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, SN_Client_SetRegisterCallback(&g_client,
        sn_accept_incoming_register, NULL));
    g_incoming_register_calls = 0;
    mock_net_push(&g_mock, SN_REGISTER_FRAME, (int)sizeof(SN_REGISTER_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(1, g_incoming_register_calls);
    ASSERT_EQ(0, g_mock.out_len);

    MqttWriteStop(&g_client, &busy_stat);
    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(1, g_incoming_register_calls);
    ASSERT_EQ((int)sizeof(SN_REGACK_ACCEPTED_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_REGACK_ACCEPTED_FRAME, g_mock.out,
        sizeof(SN_REGACK_ACCEPTED_FRAME));
}
#endif

#ifdef WOLFMQTT_MULTITHREAD
/* A REGISTER callback may also send through the same client; REGACK is encoded
 * only after that nested send releases lockSend. */
TEST(sn_register_callback_can_send)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    ASSERT_EQ(MQTT_CODE_SUCCESS, SN_Client_SetRegisterCallback(&g_client,
        sn_send_from_incoming_register, &g_client));
    g_incoming_register_calls = 0;
    g_reentrant_send_rc = MQTT_CODE_ERROR_SYSTEM;
    mock_net_push(&g_mock, SN_REGISTER_FRAME, (int)sizeof(SN_REGISTER_FRAME));

    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, g_reentrant_send_rc);
    ASSERT_EQ(1, g_incoming_register_calls);
    ASSERT_TRUE(g_mock.out_len > (int)sizeof(SN_REGACK_ACCEPTED_FRAME));
    ASSERT_EQ(SN_MSG_TYPE_PUBLISH, g_mock.out[1]);
    ASSERT_MEM_EQ(SN_REGACK_ACCEPTED_FRAME,
        &g_mock.out[g_mock.out_len -
            (int)sizeof(SN_REGACK_ACCEPTED_FRAME)],
        sizeof(SN_REGACK_ACCEPTED_FRAME));
}
#endif

/* MQTT-SN 1.2 section 5.4.11 requires PUBREC to receive PUBREL. */
#ifdef WOLFMQTT_NONBLOCK
TEST(sn_pubrec_auto_reply_resumes_partial_write)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_mock.write_chunk = 1;
    mock_net_push(&g_mock, SN_PUBREC_FRAME, (int)sizeof(SN_PUBREC_FRAME));

    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(SN_PUBREL_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PUBREL_FRAME, g_mock.out, sizeof(SN_PUBREL_FRAME));
}
#endif

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
/* A queued PUBREL must retain the decoded PUBREC while another operation owns
 * the client writer. */
TEST(sn_pubrec_auto_reply_resumes_after_busy_writer)
{
    MqttMsgStat busy_stat;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&busy_stat, 0, sizeof(busy_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttWriteStart(&g_client, &busy_stat));
    mock_net_push(&g_mock, SN_PUBREC_FRAME, (int)sizeof(SN_PUBREC_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(0, g_mock.out_len);

    MqttWriteStop(&g_client, &busy_stat);
    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(SN_PUBREL_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PUBREL_FRAME, g_mock.out, sizeof(SN_PUBREL_FRAME));
}
#endif

/* MQTT-SN 1.2 section 5.10 requires PINGREQ to receive PINGRESP. */
#ifdef WOLFMQTT_NONBLOCK
TEST(sn_pingreq_auto_reply_resumes_zero_progress_write)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_mock.write_zero_count = 1;
    mock_net_push(&g_mock, SN_PINGREQ_FRAME, (int)sizeof(SN_PINGREQ_FRAME));

    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(SN_PINGRESP_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PINGRESP_FRAME, g_mock.out, sizeof(SN_PINGRESP_FRAME));
}
#endif

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
/* A response write that transfers no bytes must release the shared writer so
 * another operation can use the client before the response is retried. */
TEST(sn_pingreq_zero_progress_releases_writer)
{
    MqttMsgStat other_stat;
    SN_Publish publish;
    byte topic_id[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));

    /* A completed direct send now releases the writer through MqttWriteStop,
     * which clears the cumulative write.total. Validate that invariant, then
     * plant a stale nonzero total explicitly so the following zero-progress
     * response must judge its own progress rather than inherit this value. */
    sn_publish_setup(&publish, topic_id, MQTT_QOS_0);
    ASSERT_EQ(MQTT_CODE_SUCCESS, SN_Client_Publish(&g_client, &publish));
    ASSERT_EQ(0, (int)g_client.write.total);
    ASSERT_TRUE(g_mock.out_len > 0);
    g_client.write.total = g_mock.out_len;
    g_mock.out_len = 0;

    g_mock.write_zero_count = 1;
    mock_net_push(&g_mock, SN_PINGREQ_FRAME, (int)sizeof(SN_PINGREQ_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    if (g_client.write.isActive ||
            g_client.msgSN.pingReq.stat.isWriteActive) {
        MqttWriteStop(&g_client, &g_client.msgSN.pingReq.stat);
        MqttReadStop(&g_client, &g_client.msgSN.pingReq.stat);
        FAIL("zero-progress automatic response retained the client writer");
    }

    XMEMSET(&other_stat, 0, sizeof(other_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttWriteStart(&g_client, &other_stat));
    MqttWriteStop(&g_client, &other_stat);

    rc = sn_wait_message_pump();
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(SN_PINGRESP_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PINGRESP_FRAME, g_mock.out,
        sizeof(SN_PINGRESP_FRAME));
}
#endif

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
/* PINGRESP generation must resume from the decoded PINGREQ once the current
 * writer releases the client. */
TEST(sn_pingreq_auto_reply_resumes_after_busy_writer)
{
    MqttMsgStat busy_stat;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&busy_stat, 0, sizeof(busy_stat));
    ASSERT_EQ(MQTT_CODE_SUCCESS, MqttWriteStart(&g_client, &busy_stat));
    mock_net_push(&g_mock, SN_PINGREQ_FRAME, (int)sizeof(SN_PINGREQ_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(0, g_mock.out_len);

    MqttWriteStop(&g_client, &busy_stat);
    rc = sn_wait_message_pump();

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ((int)sizeof(SN_PINGRESP_FRAME), g_mock.out_len);
    ASSERT_MEM_EQ(SN_PINGRESP_FRAME, g_mock.out, sizeof(SN_PINGRESP_FRAME));
}
#endif

/* The headline regression: with a CONTINUE armed before every gateway frame
 * the connect must still converge to SUCCESS and never surface BAD_ARG from a
 * duplicate pending-response add. */
#ifdef WOLFMQTT_NONBLOCK
TEST(sn_connect_lwt_nonblock_retry)
{
    SN_Connect mc;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));

    sn_will_setup_connect(&mc);

    rc = sn_connect_pump(&mc, &iters);

    /* Pre-fix this returned MQTT_CODE_ERROR_BAD_ARG on the second call. */
    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, mc.ack.return_code);

    /* All three gateway frames were consumed and we re-entered at least once
     * per frame (proving the non-blocking retry path was actually taken). */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_TRUE(iters >= 4);

    /* The client sent CONNECT, WILLTOPIC and WILLMSG. */
    ASSERT_TRUE(g_mock.write_calls >= 3);

    /* No pending response may be left dangling once connect completes. */
    ASSERT_NO_PENDRESP();
}

/* With multiple CONTINUE results armed before each frame the connect must
 * still converge: the wait states resume rather than re-adding their pending
 * response, regardless of how many times the application re-enters. */
TEST(sn_connect_lwt_many_continues)
{
    SN_Connect mc;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(3 /* three CONTINUE per frame */));

    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));

    sn_will_setup_connect(&mc);

    rc = sn_connect_pump(&mc, &iters);

    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NO_PENDRESP();
}

/* Reusing the same client/connect struct for a second connect must work: the
 * will write-state and will_done must have been reset so the second handshake
 * adds its pending responses cleanly. */
TEST(sn_connect_lwt_reconnect)
{
    SN_Connect mc;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1));

    /* First connect. */
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));
    sn_will_setup_connect(&mc);
    rc = sn_connect_pump(&mc, NULL);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NO_PENDRESP();

    /* Re-arm the gateway and connect again with the same struct. */
    g_mock.in_count = 0;
    g_mock.in_idx = 0;
    g_mock.in_off = 0;
    g_mock.continues = g_mock.continues_cfg;
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME,   (int)sizeof(WILLMSGREQ_FRAME));
    mock_net_push(&g_mock, CONNACK_FRAME,      (int)sizeof(CONNACK_FRAME));

    rc = sn_connect_pump(&mc, NULL);
    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NO_PENDRESP();
}

/* #3137 through the non-blocking retry path: with a CONTINUE armed before each
 * gateway frame the will payload must still be scrubbed from tx_buf once the
 * connect completes. */
TEST(sn_will_payload_scrubbed_nonblock)
{
    sn_will_scrub_check(1 /* one CONTINUE per frame */);
}

/* #3138 through the non-blocking retry path: with a CONTINUE armed before the
 * WILLMSGRESP the updated will payload must still be scrubbed from tx_buf once
 * the update completes. The scrub happens on the send-complete path (before the
 * wait re-enters), so re-entry after CONTINUE must not resurrect the plaintext. */
TEST(sn_willmsgupd_payload_scrubbed_nonblock)
{
    sn_will_msg_update_scrub_check(1 /* one CONTINUE per frame */);
}

/* The headline regression. With a CONTINUE armed before the SUBACK the
 * subscribe must converge to SUCCESS and remove its pending response exactly
 * once. Under MULTITHREAD it also pins the dangling-pointer contract directly:
 * after the first in-flight CONTINUE the entry IS linked and points back into
 * the caller's subscribe object - the exact pointer the sn-multithread
 * subscribe_task used to abandon (freeing the stack frame) by returning on
 * CONTINUE instead of retrying. */
TEST(sn_subscribe_nonblock_pendresp_lifecycle)
{
    SN_Subscribe sub;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));

    sn_subscribe_setup(&sub);

    /* First call sends SUBSCRIBE and the armed CONTINUE forces an in-flight
     * return before the SUBACK is delivered. */
    rc = SN_Client_Subscribe(&g_client, &sub);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
#ifdef WOLFMQTT_MULTITHREAD
    /* The pending response must stay registered while the exchange is in
     * flight (so a reader thread could route the SUBACK) and must point back
     * into the caller-owned object. This is the entry that becomes a dangling
     * pointer if the caller returns/frees the object instead of retrying. */
    ASSERT_NOT_NULL(g_client.firstPendResp);
    ASSERT_EQ((void*)&sub.pendResp, (void*)g_client.firstPendResp);
#endif

    /* Keep retrying, as a correct non-blocking caller must, until it resolves.*/
    rc = sn_subscribe_pump(&sub, &iters);

    /* Pre-fix subscribe_task would have returned on the CONTINUE above. */
    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, sub.subAck.return_code);
    ASSERT_EQ(SN_TEST_SUB_TOPIC_ID, sub.subAck.topicId);

    /* All scripted frames consumed and the non-blocking retry path was taken. */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);

    /* The pending response is gone once subscribe completes - no dangling
     * entry remains for another thread to dereference. */
    ASSERT_NO_PENDRESP();
}

/* With multiple CONTINUE results armed before the SUBACK the subscribe must
 * still converge: repeated re-entry resumes the wait rather than re-adding the
 * pending response (which would surface MQTT_CODE_ERROR_BAD_ARG as a duplicate).
 */
TEST(sn_subscribe_many_continues)
{
    SN_Subscribe sub;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(3 /* three CONTINUE per frame */));

    mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));

    sn_subscribe_setup(&sub);

    rc = sn_subscribe_pump(&sub, &iters);

    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, sub.subAck.return_code);
    ASSERT_TRUE(iters >= 2);
    ASSERT_NO_PENDRESP();
}

/* #2756 through the non-blocking retry path: a rejected SUBACK arriving after a
 * CONTINUE must still resolve to MQTT_CODE_ERROR_SUBSCRIBE_REJECTED. The
 * rejection mapping must run only once the wait converges - the in-flight
 * CONTINUE is returned verbatim and must never be turned into a rejection. */
TEST(sn_subscribe_rejected_nonblock)
{
    SN_Subscribe sub;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, SUBACK_REJECT_FRAME,
            (int)sizeof(SUBACK_REJECT_FRAME));

    sn_subscribe_setup(&sub);

    /* The armed CONTINUE forces an in-flight return before the SUBACK arrives;
     * it must be surfaced as CONTINUE, not prematurely mapped to a rejection. */
    rc = SN_Client_Subscribe(&g_client, &sub);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* Keep retrying until the rejected SUBACK is delivered and resolved. */
    rc = sn_subscribe_pump(&sub, &iters);

    ASSERT_EQ(MQTT_CODE_ERROR_SUBSCRIBE_REJECTED, rc);
    ASSERT_EQ(SN_RC_INVTOPICNAME, sub.subAck.return_code);
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_NO_PENDRESP();
}

/* The headline regression. With a CONTINUE armed before the PUBACK the
 * QoS 1 publish must converge to SUCCESS and remove its pending response exactly
 * once. Under MULTITHREAD it also pins the dangling-pointer contract directly:
 * after the first in-flight CONTINUE the entry IS linked and points back into
 * the caller's publish object - the exact pointer the sn-multithread
 * publish_task used to abandon (freeing the stack frame) by returning on
 * CONTINUE instead of retrying. */
TEST(sn_publish_qos1_nonblock_pendresp_lifecycle)
{
    SN_Publish pub;
    byte topicId[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, PUBACK_FRAME, (int)sizeof(PUBACK_FRAME));

    sn_publish_setup(&pub, topicId, MQTT_QOS_1);

    /* First call sends PUBLISH and the armed CONTINUE forces an in-flight
     * return before the PUBACK is delivered. */
    rc = SN_Client_Publish(&g_client, &pub);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
#ifdef WOLFMQTT_MULTITHREAD
    /* The pending response must stay registered while the exchange is in
     * flight (so a reader thread could route the PUBACK) and must point back
     * into the caller-owned object. This is the entry that becomes a dangling
     * pointer if the caller returns/frees the object instead of retrying. */
    ASSERT_NOT_NULL(g_client.firstPendResp);
    ASSERT_EQ((void*)&pub.pendResp, (void*)g_client.firstPendResp);
#endif

    /* Keep retrying, as a correct non-blocking caller must, until it resolves.*/
    rc = sn_publish_pump(&pub, &iters);

    /* Pre-fix publish_task would have returned on the CONTINUE above. */
    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, pub.return_code);

    /* All scripted frames consumed and the non-blocking retry path was taken. */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);

    /* The pending response is gone once publish completes - no dangling entry
     * remains for another thread to dereference. */
    ASSERT_NO_PENDRESP();
}

/* With multiple CONTINUE results armed before the PUBACK the publish must still
 * converge: repeated re-entry resumes the wait rather than re-adding the pending
 * response (which would surface MQTT_CODE_ERROR_BAD_ARG as a duplicate). */
TEST(sn_publish_qos1_many_continues)
{
    SN_Publish pub;
    byte topicId[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(3 /* three CONTINUE per frame */));

    mock_net_push(&g_mock, PUBACK_FRAME, (int)sizeof(PUBACK_FRAME));

    sn_publish_setup(&pub, topicId, MQTT_QOS_1);

    rc = sn_publish_pump(&pub, &iters);

    ASSERT_NE(MQTT_CODE_ERROR_BAD_ARG, rc);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, pub.return_code);
    ASSERT_TRUE(iters >= 2);
    ASSERT_NO_PENDRESP();
}

/* #6047 headline regression: cross-thread UNSUBACK routing. The unsubscribing
 * thread arms a pending response and returns in-flight (CONTINUE) before the
 * UNSUBACK arrives, then a separate reader thread (modeled by
 * SN_Client_WaitMessage) consumes it. The fix registers the pending response
 * under the real packet_id, so the reader's RespList_Find(UNSUBACK, real_id)
 * matches and routes the UNSUBACK back to the unsubscribing thread; pre-fix the
 * entry was keyed by id 0, so the match failed and the unsubscribe never
 * resolved. Needs MULTITHREAD (the respList routing and firstPendResp only exist
 * there) on top of NONBLOCK (to interleave the reader between the unsubscribing
 * thread's send and wait within a single test thread). */
#ifdef WOLFMQTT_MULTITHREAD
TEST(sn_unsubscribe_crossthread_unsuback_routing)
{
    SN_Unsubscribe unsub;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, UNSUBACK_FRAME, (int)sizeof(UNSUBACK_FRAME));

    sn_unsubscribe_setup(&unsub);

    /* First call sends UNSUBSCRIBE and registers the pending UNSUBACK response.
     * The armed CONTINUE forces an in-flight return before the UNSUBACK is read,
     * so the unsubscribing thread leaves without consuming it. */
    rc = SN_Client_Unsubscribe(&g_client, &unsub);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* The pending response must be keyed by the real packet_id so a reader
     * thread can route the UNSUBACK to it. Pre-fix it was added under id 0. */
    ASSERT_NOT_NULL(g_client.firstPendResp);
    ASSERT_EQ(SN_TEST_UNSUB_PACKET_ID, g_client.firstPendResp->packet_id);

    /* Model a separate reader thread (waitMessage_task) consuming the UNSUBACK
     * via the generic wait path. With the fix the UNSUBACK is matched by type+id
     * to the registered pending response, handled into the unsubscribing
     * thread's ack object, and the entry is marked done; the read therefore
     * belongs to another thread and returns CONTINUE here. Pre-fix the id-0
     * entry never matched the real id, so the UNSUBACK was swallowed into the
     * reader's generic object and the entry was left pending. */
    rc = SN_Client_WaitMessage(&g_client, 1000);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);

    /* The unsubscribing thread resumes. With the fix CheckPendResp finds the
     * entry already marked done and returns SUCCESS without another read.
     * Pre-fix the entry is still pending (the UNSUBACK was swallowed), so this
     * would spin on CONTINUE and never resolve. */
    rc = sn_unsubscribe_pump(&unsub, &iters);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_TEST_UNSUB_PACKET_ID, unsub.ack.packet_id);

    /* The reader consumed the only UNSUBACK frame and no pending response is
     * left dangling once the unsubscribe completes. */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_NO_PENDRESP();
}
#endif /* WOLFMQTT_MULTITHREAD */

#endif /* WOLFMQTT_NONBLOCK */

#endif /* WOLFMQTT_NONBLOCK || WOLFMQTT_MULTITHREAD */

#ifndef WOLFMQTT_NONBLOCK
TEST(sn_connect_willmsg_zero_write_returns_network_error)
{
    SN_Connect mc;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    mock_net_push(&g_mock, WILLTOPICREQ_FRAME, (int)sizeof(WILLTOPICREQ_FRAME));
    mock_net_push(&g_mock, WILLMSGREQ_FRAME, (int)sizeof(WILLMSGREQ_FRAME));
    sn_will_setup_connect(&mc);
    g_mock.write_zero_count = 1;
    g_mock.write_zero_type = SN_MSG_TYPE_WILLMSG;

    rc = sn_connect_pump(&mc, NULL);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_NO_PENDRESP();
}

TEST(sn_willmsgupd_zero_write_returns_network_error)
{
    SN_Will will;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    XMEMSET(&will, 0, sizeof(will));
    will.willMsg = (byte*)"offline";
    will.willMsgLen = 7;
    g_mock.write_zero_count = 1;

    rc = SN_Client_WillMsgUpdate(&g_client, &will);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_NO_PENDRESP();
}

TEST(sn_publish_qos1_zero_write_returns_network_error)
{
    SN_Publish publish;
    byte topic_id[2] = { 0x00, SN_TEST_PUB_TOPIC_ID };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    sn_publish_setup(&publish, topic_id, MQTT_QOS_1);
    g_mock.write_zero_count = 1;

    rc = SN_Client_Publish(&g_client, &publish);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_NO_PENDRESP();
}

static int g_zero_puback_publish_calls;

static int sn_count_incoming_publish(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    g_zero_puback_publish_calls++;
    return MQTT_CODE_SUCCESS;
}

/* MQTT-SN 1.2 section 5.4.4: a QoS 1 PUBLISH is acknowledged with PUBACK. A
 * blocking PUBACK write that sends zero bytes did not acknowledge it, so it
 * must be reported as a network error instead of success. */
TEST(sn_publish_auto_reply_zero_write_returns_network_error)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_client.msg_cb = sn_count_incoming_publish;
    g_zero_puback_publish_calls = 0;
    g_mock.write_zero_count = 1;
    g_mock.write_zero_type = SN_MSG_TYPE_PUBACK;
    mock_net_push(&g_mock, SN_PUBLISH_QOS1_FRAME,
        (int)sizeof(SN_PUBLISH_QOS1_FRAME));

    rc = SN_Client_WaitMessage(&g_client, 1000);

    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(1, g_zero_puback_publish_calls);
    ASSERT_EQ(0, g_mock.write_zero_count); /* the PUBACK write was tried */
    ASSERT_EQ(0, g_mock.out_len);
}
#endif /* !WOLFMQTT_NONBLOCK */

/* ============================================================================
 * SN ping pending-response lifecycle tests (use-after-scope regression, #3132)
 *
 * SN_Client_Ping accepts a NULL 'ping' and uses client-owned state. This keeps
 * the pending-response entry valid across MQTT_CODE_CONTINUE and lets either a
 * caller-owned or internal request resume safely. These tests pin both paths.
 * ============================================================================ */

/* Happy path with a caller-owned ping: PINGRESP is immediately available. Runs
 * in every SN build and guards that the pending response is removed once the
 * ping completes. */
TEST(sn_ping_no_continue)
{
    SN_PingReq ping;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    XMEMSET(&ping, 0, sizeof(ping));

    rc = sn_ping_pump(&ping, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* The client sent PINGREQ. */
    ASSERT_TRUE(g_mock.write_calls >= 1);
    /* No pending response may be left dangling once the ping completes. */
    ASSERT_NO_PENDRESP();
}

/* Happy path with ping==NULL: exercises the internal loc_ping fallback. Runs in
 * every SN build and guards that the fallback's pending response is removed once
 * the ping completes (no entry leaked for a blocking single-call ping). */
TEST(sn_ping_null_no_continue)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    rc = sn_ping_pump(NULL, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_mock.write_calls >= 1);
    ASSERT_NO_PENDRESP();
}

/* MQTT-SN 1.2 section 5.10 permits repeated PINGREQ/PINGRESP exchanges. The
 * client-owned NULL-ping object must start each completed exchange cleanly. */
TEST(sn_ping_null_consecutive_success)
{
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    rc = sn_ping_pump(NULL, NULL);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    rc = sn_ping_pump(NULL, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_mock.write_calls);
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_NO_PENDRESP();
}

/* A terminal malformed response also ends the current exchange. A later
 * NULL-ping retry must reacquire lockRecv and consume a fresh PINGRESP. */
TEST(sn_ping_null_recovers_after_malformed_response)
{
    int rc;
    static const byte malformed_pingresp[] = {
        0x03, SN_MSG_TYPE_PING_RESP, 0x00
    };

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    mock_net_push(&g_mock, malformed_pingresp,
        (int)sizeof(malformed_pingresp));
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    rc = sn_ping_pump(NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    rc = sn_ping_pump(NULL, NULL);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(2, g_mock.write_calls);
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_NO_PENDRESP();
}

/* The non-blocking dangling-pointer regression only manifests under
 * WOLFMQTT_NONBLOCK (otherwise SN_Client_WaitType blocks and never returns
 * MQTT_CODE_CONTINUE, so the early-return path that leaked the entry is never
 * taken). */
#ifdef WOLFMQTT_NONBLOCK

/* With a CONTINUE armed before the PINGRESP, a NULL ping keeps its pending
 * response in client-owned storage until the retry completes. */
TEST(sn_ping_null_nonblock_no_dangling_pendresp)
{
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    /* First call sends PINGREQ and returns before PINGRESP is delivered. */
    rc = SN_Client_Ping(&g_client, NULL);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(0, g_client.pingSN_busy);
#ifdef WOLFMQTT_MULTITHREAD
    ASSERT_NOT_NULL(g_client.firstPendResp);
    ASSERT_EQ((void*)&g_client.pingSN.pendResp,
        (void*)g_client.firstPendResp);
#endif

    /* A correct non-blocking caller keeps retrying until the ping resolves. */
    rc = sn_ping_pump(NULL, &iters);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    /* All scripted frames consumed and no dangling entry remains. */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    ASSERT_NO_PENDRESP();
}

/* The complementary half of the contract: for a caller-owned ping the pending
 * response MUST stay linked across an in-flight CONTINUE (so a reader thread can
 * route the PINGRESP and the wait can resume), and must point back into the
 * caller's object. A "remove before every CONTINUE" change would be caught here.
 */
TEST(sn_ping_nonblock_pendresp_lifecycle)
{
    SN_PingReq ping;
    int rc, iters = 0;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(1 /* one CONTINUE per frame */));

    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    XMEMSET(&ping, 0, sizeof(ping));

    /* First call sends PINGREQ; the armed CONTINUE forces an in-flight return
     * before the PINGRESP is delivered. */
    rc = SN_Client_Ping(&g_client, &ping);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
#ifdef WOLFMQTT_MULTITHREAD
    /* The entry stays registered while the exchange is in flight and points back
     * into the caller-owned object - the fix must NOT remove it here (only the
     * stack-local NULL fallback is cleaned up on CONTINUE). */
    ASSERT_NOT_NULL(g_client.firstPendResp);
    ASSERT_EQ((void*)&ping.pendResp, (void*)g_client.firstPendResp);
#endif

    /* Resume until the PINGRESP is delivered and the ping resolves. */
    rc = sn_ping_pump(&ping, &iters);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
    /* The pending response is gone once the ping completes - no dangling entry
     * remains for another thread to dereference. */
    ASSERT_NO_PENDRESP();
}

/* Positive path: an unsolicited GWINFO arrives while waiting on
 * a PINGRESP, so SN_Client_WaitType routes it to the shared client->msgSN
 * object (not a caller-supplied packet_obj). Confirms SN_Client_HandlePacket's
 * `p_info->gwAddr = &p_info->gwAddrBuf;` wiring means the gateway address is
 * actually captured, not just safely dropped by the NULL-check backstop.
 *
 * Only the GWINFO frame is armed here: with no further frame queued, the mock
 * read returns CONTINUE once the mismatched GWINFO has been fully decoded, so
 * this first call returns in-flight *before* a later packet's
 * MqttSNClient_PacketReset() call zeroes the shared msgSN union again. The
 * decoded fields are checked at that checkpoint. */
TEST(sn_ping_unsolicited_gwinfo_captured)
{
    SN_PingReq ping;
    int rc;
    const byte expect_addr[2] = { 0xAA, 0xBB };

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0 /* no CONTINUE */));

    mock_net_push(&g_mock, GWINFO_FRAME, (int)sizeof(GWINFO_FRAME));

    XMEMSET(&ping, 0, sizeof(ping));

    rc = SN_Client_Ping(&g_client, &ping);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(SN_TEST_GWINFO_GWID, g_client.msgSN.gwInfo.gwId);
    ASSERT_NOT_NULL(g_client.msgSN.gwInfo.gwAddr);
    ASSERT_MEM_EQ(expect_addr, &g_client.msgSN.gwInfo.gwAddrBuf,
        sizeof(expect_addr));

    /* Let the still-pending PINGREQ resolve so it does not leak a pendResp
     * entry into later tests. */
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));
    rc = sn_ping_pump(&ping, NULL);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_NO_PENDRESP();
}

#endif /* WOLFMQTT_NONBLOCK */

/* A caller-owned SN_Object reused with SN_Client_WaitMessage_ex can carry
 * leftover union bytes from an earlier packet where gwInfo.gwAddr lives. A
 * GWINFO decoded into it must use the object's own gwAddrBuf and never write
 * through that stale pointer. */
TEST(sn_wait_message_ex_reused_obj_gwinfo_ignores_stale_addr)
{
    SN_Object obj;
    SN_GwAddr stale;
    SN_GwAddr stale_expect;
    int rc;
    const byte expect_addr[2] = { 0xAA, 0xBB };

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));

    XMEMSET(&stale, 0x5A, sizeof(stale));
    XMEMCPY(&stale_expect, &stale, sizeof(stale));
    XMEMSET(&obj, 0, sizeof(obj));
    obj.gwInfo.gwAddr = &stale;

    mock_net_push(&g_mock, GWINFO_FRAME, (int)sizeof(GWINFO_FRAME));
    rc = SN_Client_WaitMessage_ex(&g_client, &obj, 1000);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_MEM_EQ(&stale_expect, &stale, sizeof(stale));
    ASSERT_EQ(SN_TEST_GWINFO_GWID, obj.gwInfo.gwId);
    ASSERT_TRUE(obj.gwInfo.gwAddr == &obj.gwInfo.gwAddrBuf);
    ASSERT_MEM_EQ(expect_addr, &obj.gwInfo.gwAddrBuf, sizeof(expect_addr));
}

/* The context a caller stores in its own SN_Object's publish.ctx is the
 * user-supplied callback context; reusing the object for an incoming PUBLISH
 * must deliver that context to msg_cb, not a reset NULL. */
static void* g_sn_seen_ctx;
static int sn_record_ctx_cb(MqttClient* client, MqttMessage* msg,
    byte msg_new, byte msg_done)
{
    (void)client; (void)msg_new; (void)msg_done;
    g_sn_seen_ctx = ((SN_Publish*)msg)->ctx;
    return MQTT_CODE_SUCCESS;
}

TEST(sn_wait_message_ex_publish_keeps_caller_ctx)
{
    SN_Object obj;
    int marker = 0;
    int rc;
    /* MQTT-SN 1.2 section 5.4.21 PUBLISH, QoS 0: Length 9, MsgType, Flags
     * 0x00, TopicId 0x000A, MsgId 0x0000, Data 0x01 0x02. */
    static const byte publish_qos0[] = {
        0x09, SN_MSG_TYPE_PUBLISH, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x02
    };

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_client.msg_cb = sn_record_ctx_cb;
    g_sn_seen_ctx = NULL;

    XMEMSET(&obj, 0, sizeof(obj));
    obj.publish.ctx = &marker;

    mock_net_push(&g_mock, publish_qos0, (int)sizeof(publish_qos0));
    rc = SN_Client_WaitMessage_ex(&g_client, &obj, 1000);

    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_TRUE(g_sn_seen_ctx == (void*)&marker);
}

TEST(sn_packet_read_bounds_fixed_header)
{
    static const byte short_frame[] = { 0x02, SN_MSG_TYPE_PING_RESP };
    static const byte extended_frame[] = {
        SN_PACKET_LEN_IND, 0x00, 0x04, SN_MSG_TYPE_PING_RESP
    };
    const byte* frames[] = { short_frame, extended_frame };
    const int frame_lens[] = {
        (int)sizeof(short_frame), (int)sizeof(extended_frame)
    };
    byte guarded[6];
    int datagram;
    int frame_idx;
    int rx_len;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));

    for (datagram = 0; datagram <= 1; datagram++) {
        for (frame_idx = 0; frame_idx < 2; frame_idx++) {
            for (rx_len = 1; rx_len <= 4; rx_len++) {
                XMEMSET(&g_client.packet, 0, sizeof(g_client.packet));
                mock_net_init(&g_mock, &g_net, 0);
                mock_net_push(&g_mock, frames[frame_idx],
                    frame_lens[frame_idx]);
                (void)MqttClient_Flags(&g_client,
                    MQTT_CLIENT_FLAG_IS_DTLS,
                    datagram ? MQTT_CLIENT_FLAG_IS_DTLS : 0);
                XMEMSET(guarded, 0xA5, sizeof(guarded));

                rc = SN_Packet_Read(&g_client, &guarded[1], rx_len, 0);
                ASSERT_EQ(0xA5, guarded[0]);
                ASSERT_EQ(0xA5, guarded[rx_len + 1]);
                if (rx_len < 4) {
                    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
                }
                else {
                    ASSERT_EQ(frame_lens[frame_idx], rc);
                    ASSERT_TRUE(rc <= rx_len);
                }
            }
        }
    }
}

TEST(sn_packet_read_rejects_header_past_buffer)
{
    byte guarded[6];
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    g_client.packet.stat = MQTT_PK_READ_HEAD;
    g_client.packet.header_len = 5;
    XMEMSET(guarded, 0xA5, sizeof(guarded));

    rc = SN_Packet_Read(&g_client, &guarded[1], 4, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_OUT_OF_BUFFER, rc);
    ASSERT_EQ(0xA5, guarded[0]);
    ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);
}

/* Regression: on the non-DTLS transport SN_Packet_Read peeks the 2-byte header
 * without consuming it, so it must re-read the whole datagram from offset 0. It
 * previously subtracted the peeked header and short-read every frame longer
 * than two bytes: a 3-byte CONNACK came back as one byte and failed to decode.
 * Drive the peek path with a 3-byte CONNACK and an 8-byte SUBACK and assert the
 * full frame length is returned. Runs in blocking and non-blocking builds. */
static void test_sn_nondtls_reads_full_frames(void)
{
    SN_Connect mc;
    SN_Subscribe sub;
    int rc, iters;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    /* Clear the datagram flag so the reader takes the non-DTLS peek path. */
    (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS, 0);

    /* Connect and read a 3-byte CONNACK. Before the fix the peek path
     * short-read it to a single byte and SN_Decode_Header rejected it, so the
     * connect failed instead of succeeding. */
    XMEMSET(&mc, 0, sizeof(mc));
    mc.client_id = "wolfMQTT-sn-test";
    mc.protocol_level = SN_PROTOCOL_ID;
    mc.enable_lwt = 0;
    mock_net_push(&g_mock, CONNACK_FRAME, (int)sizeof(CONNACK_FRAME));
    rc = sn_connect_pump(&mc, &iters);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
    ASSERT_EQ(SN_RC_ACCEPTED, mc.ack.return_code);

    /* Subscribe and read an 8-byte SUBACK through the same non-DTLS path. */
    sn_subscribe_setup(&sub);
    mock_net_push(&g_mock, SUBACK_FRAME, (int)sizeof(SUBACK_FRAME));
    rc = sn_subscribe_pump(&sub, &iters);
    ASSERT_EQ(MQTT_CODE_SUCCESS, rc);
}

/* MqttSocket_Peek always peeks from offset 0 and starts a new packet, so a
 * read position left over from an earlier read must not make it fail; it is
 * reset instead. */
TEST(sn_socket_peek_ignores_stale_read_pos)
{
    byte hdr[2];
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    mock_net_push(&g_mock, CONNACK_FRAME, (int)sizeof(CONNACK_FRAME));
    g_client.read.pos = 5;

    rc = MqttSocket_Peek(&g_client, hdr, (int)sizeof(hdr), 0);
    ASSERT_EQ((int)sizeof(hdr), rc);
    ASSERT_EQ(CONNACK_FRAME[0], hdr[0]);
    ASSERT_EQ(CONNACK_FRAME[1], hdr[1]);
    ASSERT_EQ(0, g_client.read.pos);
}

/* The MQTT-SN Length field counts itself, so the shortest legal frame is the
 * two byte Length plus MsgType. A frame that claims fewer bytes than the
 * header just parsed is malformed and must be rejected. On the non-DTLS
 * transport the header is only peeked, so a zero Length used to return zero
 * having consumed nothing at all. */
TEST(sn_packet_read_rejects_undersized_length)
{
    static const byte zero_len_frame[] = { 0x00, 0x00 };
    static const byte zero_len_ext_frame[] = {
        SN_PACKET_LEN_IND, 0x00, 0x00, SN_MSG_TYPE_PING_RESP
    };
    const byte* frames[] = { zero_len_frame, zero_len_ext_frame };
    const int frame_lens[] = {
        (int)sizeof(zero_len_frame), (int)sizeof(zero_len_ext_frame)
    };
    byte guarded[8];
    int datagram;
    int frame_idx;
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));

    for (datagram = 0; datagram <= 1; datagram++) {
        for (frame_idx = 0; frame_idx < 2; frame_idx++) {
            XMEMSET(&g_client.packet, 0, sizeof(g_client.packet));
            mock_net_init(&g_mock, &g_net, 0);
            mock_net_push(&g_mock, frames[frame_idx], frame_lens[frame_idx]);
            (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS,
                datagram ? MQTT_CLIENT_FLAG_IS_DTLS : 0);
            XMEMSET(guarded, 0xA5, sizeof(guarded));

            rc = SN_Packet_Read(&g_client, &guarded[1],
                (int)sizeof(guarded) - 2, 0);
            ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
            ASSERT_EQ(0xA5, guarded[0]);
            ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);
            /* The malformed datagram must be consumed on every transport,
             * otherwise a later wait re-reads it and the session is wedged. */
            ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
        }
    }
}

/* A two byte datagram with a zero Length field used to leave SN_Client_WaitType
 * spinning: the peek reported no payload to consume, SN_Packet_Read returned
 * zero, and the wait loop treated that as "no match yet" and peeked the very
 * same datagram again. The mock trips peek() after a small number of calls so
 * a regression fails the suite instead of hanging it. */
TEST(sn_nondtls_zero_length_frame_does_not_spin)
{
    static const byte zero_len_frame[] = { 0x00, 0x00 };
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    /* Clear the datagram flag so the reader takes the non-DTLS peek path. */
    (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS, 0);
    g_mock.peek_limit = 16;
    mock_net_push(&g_mock, zero_len_frame, (int)sizeof(zero_len_frame));

    rc = sn_ping_pump(NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_MALFORMED_DATA, rc);
    ASSERT_TRUE(g_mock.peek_calls <= g_mock.peek_limit);
    /* The bad datagram must be drained, otherwise every later wait returns the
     * same error and the connection is wedged by one spoofed packet. */
    ASSERT_EQ(g_mock.in_count, g_mock.in_idx);
}

/* A resume at MQTT_PK_READ_HEAD does not carry the frame length across calls,
 * so the non-DTLS branch has no body to read and produces no packet data. That
 * must surface as a transport failure: returning zero would leave the caller
 * with nothing to decode and send it around the wait loop on the same state. */
TEST(sn_packet_read_zero_length_resume_errors)
{
    byte guarded[6];
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    /* Clear the datagram flag so the resume takes the non-DTLS branch. */
    (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS, 0);
    g_client.packet.stat = MQTT_PK_READ_HEAD;
    g_client.packet.header_len = 2;
    XMEMSET(guarded, 0xA5, sizeof(guarded));

    rc = SN_Packet_Read(&g_client, &guarded[1], 4, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0xA5, guarded[0]);
    ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);
}

#ifdef WOLFMQTT_NONBLOCK
/* On DTLS non-blocking transports, an extended header (SN_PACKET_LEN_IND)
 * requires two 2-byte MqttSocket_Read() calls. If the second call returns
 * MQTT_CODE_CONTINUE, SN_Packet_Read() must resume in MQTT_PK_READ_HEAD and
 * read bytes [2..3] into rx_buf + 2 instead of re-entering MQTT_PK_BEGIN and
 * overwriting rx_buf[0..1]. */
TEST(sn_packet_read_dtls_nonblock_extended_header_resume)
{
    static byte frame[260];
    byte rx_buf[300];
    int rc;

    XMEMSET(frame, 'A', sizeof(frame));
    frame[0] = SN_PACKET_LEN_IND;
    frame[1] = 0x01; /* total_len = 0x0104 = 260 */
    frame[2] = 0x04;
    frame[3] = SN_MSG_TYPE_PUBLISH;
    frame[4] = SN_TOPIC_ID_TYPE_SHORT;
    frame[5] = 't';
    frame[6] = 'p';
    frame[7] = 0x00;
    frame[8] = 0x01;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    /* First 2-byte read returns frame[0..1]; next read returns CONTINUE
     * because frame 1 starts with continues == 1. */
    mock_net_push(&g_mock, frame, 2);
    mock_net_push(&g_mock, &frame[2], (int)sizeof(frame) - 2);
    g_mock.continues_cfg = 1;
    g_mock.continues = 0;

    XMEMSET(rx_buf, 0, sizeof(rx_buf));

    rc = SN_Packet_Read(&g_client, rx_buf, (int)sizeof(rx_buf), 100);
    ASSERT_EQ(MQTT_CODE_CONTINUE, rc);
    ASSERT_EQ(MQTT_PK_READ_HEAD, g_client.packet.stat);

    rc = SN_Packet_Read(&g_client, rx_buf, (int)sizeof(rx_buf), 100);
    ASSERT_EQ((int)sizeof(frame), rc);
    ASSERT_EQ(MQTT_PK_BEGIN, g_client.packet.stat);
    ASSERT_MEM_EQ(frame, rx_buf, sizeof(frame));
}
#endif /* WOLFMQTT_NONBLOCK */

#ifndef WOLFMQTT_NONBLOCK
/* A read callback that returns zero makes no progress. The blocking
 * MqttSocket_Read passes that zero straight back, so SN_Packet_Read must
 * report a transport failure instead of a zero length that SN_Client_WaitType
 * would treat as "no match yet" and wait on again. Mirrors the zero-progress
 * write tests above. */
TEST(sn_zero_read_returns_network_error)
{
    byte guarded[6];
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    /* Clear the datagram flag so the header is peeked and the armed zero
     * lands on the body read rather than on the header. */
    (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS, 0);
    g_mock.peek_limit = 16;
    g_mock.read_zero_count = 1;
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));
    XMEMSET(guarded, 0xA5, sizeof(guarded));

    /* The packet layer converts the zero itself, so the failure reaches
     * MqttPacket_HandleNetError and any registered disconnect callback with
     * it. Called directly, because the guard in SN_Client_WaitType would
     * otherwise mask a packet layer that still returned the zero. */
    rc = SN_Packet_Read(&g_client, &guarded[1], 4, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_EQ(0xA5, guarded[0]);
    ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);

    /* And the wait loop surfaces it to the caller instead of looping. */
    XMEMSET(&g_client.packet, 0, sizeof(g_client.packet));
    mock_net_init(&g_mock, &g_net, 0);
    (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS, 0);
    g_mock.peek_limit = 16;
    g_mock.read_zero_count = 1;
    mock_net_push(&g_mock, PINGRESP_FRAME, (int)sizeof(PINGRESP_FRAME));

    rc = sn_ping_pump(NULL, NULL);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    ASSERT_TRUE(g_mock.peek_calls <= g_mock.peek_limit);
}
#endif /* !WOLFMQTT_NONBLOCK */

#ifndef WOLFMQTT_NONBLOCK
/* The drain of a malformed datagram can itself make no progress. A blocking
 * read callback returns that as zero, which is not negative, so it must not be
 * mistaken for a consumed datagram: the frame is still queued and a later wait
 * would read it again. Report the transport failure rather than a malformed
 * frame. Non-blocking builds return a short drain as MQTT_CODE_CONTINUE, which
 * the caller retries until the drain completes, so this is blocking only. */
TEST(sn_undersized_length_failed_drain_returns_network_error)
{
    static const byte zero_len_frame[] = { 0x00, 0x00 };
    byte guarded[6];
    int rc;

    ASSERT_EQ(MQTT_CODE_SUCCESS, sn_client_init(0));
    /* Clear the datagram flag so the header is peeked and needs draining. */
    (void)MqttClient_Flags(&g_client, MQTT_CLIENT_FLAG_IS_DTLS, 0);
    g_mock.read_zero_count = 1;
    mock_net_push(&g_mock, zero_len_frame, (int)sizeof(zero_len_frame));
    XMEMSET(guarded, 0xA5, sizeof(guarded));

    rc = SN_Packet_Read(&g_client, &guarded[1], 4, 0);
    ASSERT_EQ(MQTT_CODE_ERROR_NETWORK, rc);
    /* The datagram really is still queued, which is what makes reporting a
     * malformed frame here wrong. */
    ASSERT_EQ(0, g_mock.in_idx);
    ASSERT_EQ(0xA5, guarded[0]);
    ASSERT_EQ(0xA5, guarded[sizeof(guarded) - 1]);
}
#endif /* !WOLFMQTT_NONBLOCK */

#endif /* WOLFMQTT_SN */

/* ============================================================================
 * Suite runner
 * ============================================================================ */

int main(int argc, char** argv)
{
    (void)argc;
    (void)argv;

    TEST_RUNNER_BEGIN();

#ifdef WOLFMQTT_SN
    TEST_SUITE_BEGIN("mqtt_sn_client", setup, teardown);

    RUN_TEST(sn_init_accepts_extended_header_minimum);
    /* Happy path runs in every SN build (blocking and non-blocking). */
    RUN_TEST(sn_connect_lwt_no_continue);
    RUN_TEST(sn_connect_refused);
    RUN_TEST(sn_connect_will_error_allows_retry);
#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
    RUN_TEST(sn_connect_will_error_waits_for_connack_reader);
#endif
    RUN_TEST(sn_will_payload_scrubbed_after_send);
    RUN_TEST(sn_willmsg_encode_failure_scrubs_tx_buf);
    RUN_TEST(sn_willmsgupd_payload_scrubbed_after_send);
    RUN_TEST(sn_willtopicupd_null_topic_sends_delete);
    RUN_TEST(sn_willmsgupd_payload_scrubbed_on_write_error);
#ifdef WOLFMQTT_MULTITHREAD
    RUN_TEST(sn_willmsgupd_scrubbed_on_response_registration_error);
    RUN_TEST(sn_will_response_reset_clears_return_code);
    RUN_TEST(sn_reader_releases_completed_pendresp);
#endif
    RUN_TEST(sn_subscribe_no_continue);
    RUN_TEST(sn_subscribe_rejected);
    RUN_TEST(sn_publish_qos1_no_continue);
    RUN_TEST(sn_publish_qos1_rejected_returns_error);
    RUN_TEST(sn_register_rejected_returns_error);
    RUN_TEST(sn_publish_qos2_no_continue);
    RUN_TEST(sn_publish_qos0_no_pendresp);
#if defined(WOLFMQTT_NONBLOCK) || defined(WOLFMQTT_MULTITHREAD)
    RUN_TEST(sn_publish_reusable_after_write_error);
#endif
#ifndef WOLFMQTT_NONBLOCK
    RUN_TEST(sn_connect_willmsg_zero_write_returns_network_error);
    RUN_TEST(sn_willmsgupd_zero_write_returns_network_error);
    RUN_TEST(sn_publish_qos1_zero_write_returns_network_error);
    RUN_TEST(sn_publish_auto_reply_zero_write_returns_network_error);
#endif
    RUN_TEST(sn_unsubscribe_no_continue);
    RUN_TEST(sn_publish_incoming_null_msg_cb_errors_no_ack);
    RUN_TEST(sn_wait_message_reads_each_packet_once);
    RUN_TEST(sn_inbound_qos_m1_publish_rejected);
#if WOLFMQTT_MAX_QOS < 2
    RUN_TEST(sn_inbound_publish_above_build_max_qos_rejected);
#endif
#if WOLFMQTT_MAX_QOS >= 2
    RUN_TEST(sn_qos2_retransmit_not_delivered_twice);
    RUN_TEST(sn_qos2_full_table_refuses_new_id);
    RUN_TEST(sn_qos2_table_cleared_by_clean_session_connect);
    RUN_TEST(sn_qos2_table_cleared_by_client_id_change);
#endif
    RUN_TEST(sn_ping_no_continue);
    RUN_TEST(sn_ping_null_no_continue);
    RUN_TEST(sn_ping_null_consecutive_success);
    RUN_TEST(sn_ping_null_recovers_after_malformed_response);
    RUN_TEST(sn_wait_message_ex_reused_obj_gwinfo_ignores_stale_addr);
    RUN_TEST(sn_wait_message_ex_publish_keeps_caller_ctx);
    RUN_TEST(sn_packet_read_bounds_fixed_header);
    RUN_TEST(sn_packet_read_rejects_header_past_buffer);
    RUN_TEST(sn_nondtls_reads_full_frames);
    RUN_TEST(sn_packet_read_rejects_undersized_length);
    RUN_TEST(sn_socket_peek_ignores_stale_read_pos);
    RUN_TEST(sn_nondtls_zero_length_frame_does_not_spin);
    RUN_TEST(sn_packet_read_zero_length_resume_errors);
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(sn_packet_read_dtls_nonblock_extended_header_resume);
#endif
#ifndef WOLFMQTT_NONBLOCK
    RUN_TEST(sn_zero_read_returns_network_error);
    RUN_TEST(sn_undersized_length_failed_drain_returns_network_error);
#endif
#ifdef WOLFMQTT_TEST_SN_MT_ONLY_THREADS
    RUN_TEST(sn_mt_only_callback_continue_releases_reader);
    RUN_TEST(sn_mt_only_concurrent_null_ping_preserves_pending_response);
    RUN_TEST(sn_subscribe_waits_for_mt_only_automatic_reply_writer);
    RUN_TEST(sn_mt_only_publish_blocks_through_async_auto_reply);
    RUN_TEST(sn_mt_only_subscribe_blocks_through_async_auto_reply);
    RUN_TEST(mqtt_mt_only_stream_callback_reentrant_send_does_not_deadlock);
    RUN_TEST(mqtt_mt_only_stream_callback_sn_wait_does_not_spin);
#endif
#ifndef WOLFMQTT_MULTITHREAD
    RUN_TEST(sn_st_null_ping_rejects_callback_reentry);
#endif

    /* Partial transport writes are specific to non-blocking builds. */
#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(sn_publish_auto_reply_resumes_partial_write);
    RUN_TEST(sn_register_auto_reply_resumes_partial_write);
    RUN_TEST(sn_disconnect_chunked_write_completes_exact_frame);
#ifdef WOLFMQTT_DISCONNECT_CB
    RUN_TEST(sn_sleep_disconnect_ack_does_not_fire_disconnect_cb);
#endif
#if defined(WOLFMQTT_MULTITHREAD) && !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
    RUN_TEST(sn_register_partial_write_retains_send_state);
    RUN_TEST(sn_register_partial_write_second_send_not_deadlocked);
#endif
    RUN_TEST(sn_pubrec_auto_reply_resumes_partial_write);
    RUN_TEST(sn_pingreq_auto_reply_resumes_zero_progress_write);
#endif

#if defined(WOLFMQTT_MULTITHREAD) && defined(WOLFMQTT_NONBLOCK) && \
    defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
    RUN_TEST(sn_pingreq_zero_progress_releases_writer);
#endif

    /* Writer-contention retries exist in multithreaded builds even when the
     * transport itself is blocking. */
#ifdef WOLFMQTT_MULTITHREAD
    #if defined(WOLFMQTT_NONBLOCK) && \
        !defined(WOLFMQTT_ALLOW_NODATA_UNLOCK)
    RUN_TEST(sn_publish_busy_writer_does_not_replay_callback);
    RUN_TEST(sn_register_busy_writer_does_not_replay_callback);
    RUN_TEST(sn_pubrec_auto_reply_resumes_after_busy_writer);
    RUN_TEST(sn_pingreq_auto_reply_resumes_after_busy_writer);
    #endif
    RUN_TEST(sn_publish_callback_can_send);
    RUN_TEST(sn_register_callback_can_send);
#endif

#ifdef WOLFMQTT_NONBLOCK
    RUN_TEST(sn_connect_lwt_nonblock_retry);
    RUN_TEST(sn_connect_lwt_many_continues);
    RUN_TEST(sn_connect_lwt_reconnect);
    RUN_TEST(sn_will_payload_scrubbed_nonblock);
    RUN_TEST(sn_willmsgupd_payload_scrubbed_nonblock);
    RUN_TEST(sn_subscribe_nonblock_pendresp_lifecycle);
    RUN_TEST(sn_subscribe_many_continues);
    RUN_TEST(sn_subscribe_rejected_nonblock);
    RUN_TEST(sn_publish_qos1_nonblock_pendresp_lifecycle);
    RUN_TEST(sn_publish_qos1_many_continues);
#ifdef WOLFMQTT_MULTITHREAD
    RUN_TEST(sn_unsubscribe_crossthread_unsuback_routing);
#endif
    RUN_TEST(sn_ping_null_nonblock_no_dangling_pendresp);
    RUN_TEST(sn_ping_nonblock_pendresp_lifecycle);
    RUN_TEST(sn_ping_unsolicited_gwinfo_captured);
#endif

    TEST_SUITE_END();
#else
    PRINTF("test_mqtt_sn_client: skipped (requires WOLFMQTT_SN)");
#endif

    TEST_RUNNER_END();
}
