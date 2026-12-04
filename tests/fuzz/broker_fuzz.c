/* broker_fuzz.c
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
 * along with wolfMQTT.  If not, see <http://www.gnu.org/licenses/>.
 */

/* libFuzzer harness for the wolfMQTT broker.
 *
 * Threat model: a hostile MQTT client (or several of them) connects to the
 * broker and drives it with attacker-crafted packets. Everything the broker
 * parses afterwards is untrusted: fixed headers and remaining-length
 * varints, topic names and filters (incl. wildcards and '$' topics), v5
 * properties, will messages, session state and the persistence records the
 * broker derives from client-supplied client_ids and topics. Expected bug
 * classes: length-field arithmetic overflows, OOB reads/writes on topic and
 * payload buffers, use-after-free in client/session cleanup, leaks in
 * retained/outbound queues and property handling, and logic errors in
 * wildcard matching, session takeover and persist/restore.
 *
 * Mocks the MqttBrokerNet callbacks (WOLFMQTT_BROKER_CUSTOM_NET) to feed raw
 * MQTT packets from the fuzzer into the broker's accept -> read -> process
 * path via MqttBroker_Step(). Mocks persistence with an in-RAM KV store
 * (MqttBroker_SetPersistHooks + BrokerPersist_Restore) whose contents
 * survive across iterations, so the restore path runs on every iteration
 * after the first and records written by earlier inputs replay into later
 * ones.
 *
 * Fuzzer input grammar (little-endian, repeated until the input ends):
 *
 *   client record: [u8 slot 0..3][u16 len][len bytes of raw MQTT stream]
 *       -> appended to that fake client's outbound (to-broker) stream
 *   control record: [u8 0xF0][u16 2][u8 op][u8 arg]
 *       op 0: next broker write() returns min(arg, len) bytes once
 *       op 1: next broker write() fails once (MQTT_CODE_ERROR_NETWORK)
 *       op 2: next broker read() fails once (MQTT_CODE_ERROR_NETWORK)
 *
 * MqttBroker_Step() accepts one waiting client and processes one packet per
 * call; up to FUZZ_MAX_STEPS calls per input cover CONNECT-first sequences
 * plus several packets from up to 4 concurrent clients (session takeover,
 * shared subscriptions, retained delivery). Seed corpus (gen_corpus.py)
 * contains multi-packet and multi-client sequences so the fuzzer learns the
 * CONNECT-first requirement via coverage feedback.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include <wolfmqtt/mqtt_types.h>

#ifdef WOLFMQTT_BROKER

#include <wolfmqtt/mqtt_broker.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* libFuzzer entry point prototypes */
int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Fake socket constants */
#define FUZZ_FAKE_LISTEN_SOCK       100
#define FUZZ_FAKE_CLIENT_SOCK_BASE  200

/* Concurrent fake clients; MqttBroker_Step() accepts one per call, so this
 * bounds the accept work per input as well. */
#define FUZZ_MAX_CLIENTS            4

/* Maximum Step() calls per input - enough for 4 CONNECTs plus several
 * packets each, plus the outbound/retained delivery steps. */
#define FUZZ_MAX_STEPS              32

/* Input size limits */
#define FUZZ_MIN_INPUT_SIZE    3       /* one record header */
#define FUZZ_MAX_INPUT_SIZE    BROKER_RX_BUF_SZ

/* Control-record selector and ops */
#define FUZZ_CTRL_SEL          0xF0
#define FUZZ_CTRL_OP_WRITE_PARTIAL  0
#define FUZZ_CTRL_OP_WRITE_ERR      1
#define FUZZ_CTRL_OP_READ_ERR       2

/* In-RAM persistence store (survives across iterations on purpose) */
#define FUZZ_PERSIST_MAX_ENTRIES 64
#define FUZZ_PERSIST_MAX_KEY     64
#define FUZZ_PERSIST_MAX_BLOB    512

typedef struct FuzzPersistRec {
    byte   used;
    byte   ns;
    word16 key_len;
    byte   key[FUZZ_PERSIST_MAX_KEY];
    word32 blob_len;
    byte   blob[FUZZ_PERSIST_MAX_BLOB];
} FuzzPersistRec;

/* Global state */
static MqttBroker g_broker;
static MqttBrokerNet g_net;
static MqttBrokerPersistHooks g_persist_hooks;
static int g_initialized = 0;

static FuzzPersistRec g_store[FUZZ_PERSIST_MAX_ENTRIES];

/* Per-client input queues (the stream each fake client sends to the broker).
 * Records are scattered over the fuzzer input, so they are copied into
 * per-client contiguous buffers at the start of every iteration. */
static byte g_client_buf[FUZZ_MAX_CLIENTS][BROKER_RX_BUF_SZ];
static size_t g_client_len[FUZZ_MAX_CLIENTS];
static size_t g_client_pos[FUZZ_MAX_CLIENTS];
static int g_client_closed[FUZZ_MAX_CLIENTS];
static int g_client_granted = 0;

/* One-shot transport fault injection (control records) */
static int g_write_partial = -1;  /* next write returns this many bytes once */
static int g_write_err = 0;       /* next write fails once */
static int g_read_err = 0;        /* next read fails once */

/* -------------------------------------------------------------------------- */
/* Mock network callbacks                                                      */
/* -------------------------------------------------------------------------- */

static int fuzz_listen(void* ctx, BROKER_SOCKET_T* sock,
    word16 port, int backlog)
{
    (void)ctx;
    (void)port;
    (void)backlog;

    *sock = FUZZ_FAKE_LISTEN_SOCK;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_accept(void* ctx, BROKER_SOCKET_T listen_sock,
    BROKER_SOCKET_T* client_sock)
{
    (void)ctx;
    (void)listen_sock;

    if (g_client_granted < FUZZ_MAX_CLIENTS) {
        *client_sock = (BROKER_SOCKET_T)(FUZZ_FAKE_CLIENT_SOCK_BASE +
            g_client_granted);
        g_client_granted++;
        return MQTT_CODE_SUCCESS;
    }
    return MQTT_CODE_ERROR_TIMEOUT;
}

static int fuzz_read(void* ctx, BROKER_SOCKET_T sock,
    byte* buf, int buf_len, int timeout_ms)
{
    size_t avail, n;
    int idx;

    (void)ctx;
    (void)timeout_ms;

    if (g_read_err) {
        g_read_err = 0;
        return MQTT_CODE_ERROR_NETWORK;
    }

    idx = (int)sock - FUZZ_FAKE_CLIENT_SOCK_BASE;
    if (idx < 0 || idx >= FUZZ_MAX_CLIENTS || g_client_closed[idx]) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }

    avail = g_client_len[idx] - g_client_pos[idx];
    if (avail == 0) {
        return MQTT_CODE_ERROR_TIMEOUT; /* data exhausted */
    }

    n = avail;
    if ((size_t)buf_len < n) {
        n = (size_t)buf_len;
    }
    XMEMCPY(buf, g_client_buf[idx] + g_client_pos[idx], n);
    g_client_pos[idx] += n;
    return (int)n;
}

static int fuzz_write(void* ctx, BROKER_SOCKET_T sock,
    const byte* buf, int buf_len, int timeout_ms)
{
    int n;

    (void)ctx;
    (void)sock;
    (void)buf;
    (void)timeout_ms;

    if (g_write_err) {
        g_write_err = 0;
        return MQTT_CODE_ERROR_NETWORK;
    }

    if (g_write_partial >= 0 && g_write_partial < buf_len) {
        n = g_write_partial;
        g_write_partial = -1;
        return (n > 0) ? n : MQTT_CODE_ERROR_TIMEOUT;
    }

    return buf_len; /* discard output */
}

static int fuzz_close(void* ctx, BROKER_SOCKET_T sock)
{
    int idx;

    (void)ctx;

    idx = (int)sock - FUZZ_FAKE_CLIENT_SOCK_BASE;
    if (idx >= 0 && idx < FUZZ_MAX_CLIENTS) {
        g_client_closed[idx] = 1;
    }
    return MQTT_CODE_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* In-RAM persistence hooks                                                    */
/* -------------------------------------------------------------------------- */

static FuzzPersistRec* fuzz_store_find(byte ns, const byte* key,
    word16 key_len)
{
    FuzzPersistRec* rec;
    size_t i;

    for (i = 0; i < FUZZ_PERSIST_MAX_ENTRIES; i++) {
        rec = &g_store[i];
        if (rec->used && rec->ns == ns && rec->key_len == key_len &&
                XMEMCMP(rec->key, key, key_len) == 0) {
            return rec;
        }
    }
    return NULL;
}

static int fuzz_kv_put(void* ctx, byte ns, const byte* key, word16 key_len,
    const byte* blob, word32 blob_len)
{
    FuzzPersistRec* rec;
    size_t i;

    (void)ctx;

    /* Per the persist-hook contract: reject over-long keys with an error
     * rather than truncating them. */
    if (key_len > FUZZ_PERSIST_MAX_KEY || blob_len > FUZZ_PERSIST_MAX_BLOB) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }

    rec = fuzz_store_find(ns, key, key_len);
    if (rec == NULL) {
        for (i = 0; i < FUZZ_PERSIST_MAX_ENTRIES; i++) {
            if (!g_store[i].used) {
                rec = &g_store[i];
                break;
            }
        }
        if (rec == NULL) {
            return MQTT_CODE_ERROR_OUT_OF_BUFFER; /* store full */
        }
    }

    rec->used = 1;
    rec->ns = ns;
    rec->key_len = key_len;
    XMEMCPY(rec->key, key, key_len);
    rec->blob_len = blob_len;
    XMEMCPY(rec->blob, blob, blob_len);
    return MQTT_CODE_SUCCESS;
}

static int fuzz_kv_get(void* ctx, byte ns, const byte* key, word16 key_len,
    byte* out, word32* inout_len)
{
    FuzzPersistRec* rec;

    (void)ctx;

    rec = fuzz_store_find(ns, key, key_len);
    if (rec == NULL) {
        return MQTT_CODE_ERROR_NOT_FOUND;
    }
    if (*inout_len < rec->blob_len) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    XMEMCPY(out, rec->blob, rec->blob_len);
    *inout_len = rec->blob_len;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_kv_del(void* ctx, byte ns, const byte* key, word16 key_len)
{
    FuzzPersistRec* rec;

    (void)ctx;

    rec = fuzz_store_find(ns, key, key_len);
    if (rec != NULL) {
        rec->used = 0;
    }
    return MQTT_CODE_SUCCESS;
}

static int fuzz_kv_iter(void* ctx, byte ns, MqttBrokerPersist_IterCb cb,
    void* cb_ctx)
{
    FuzzPersistRec* rec;
    int rc;
    size_t i;

    (void)ctx;

    for (i = 0; i < FUZZ_PERSIST_MAX_ENTRIES; i++) {
        rec = &g_store[i];
        /* Re-check used: the broker may delete records from under the
         * iteration (it deletes what it finds and repeats). */
        if (!rec->used || rec->ns != ns) {
            continue;
        }
        rc = cb(rec->key, rec->key_len, rec->blob, rec->blob_len, cb_ctx);
        if (rc != 0) {
            return rc;
        }
    }
    return MQTT_CODE_SUCCESS;
}

static int fuzz_persist_sync(void* ctx)
{
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Broker init/cleanup helpers                                                 */
/* -------------------------------------------------------------------------- */

static int fuzz_broker_init(void)
{
    int rc;

    XMEMSET(&g_broker, 0, sizeof(g_broker));
    rc = MqttBroker_Init(&g_broker, &g_net);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }

#ifdef WOLFMQTT_BROKER_PERSIST
    rc = MqttBroker_SetPersistHooks(&g_broker, &g_persist_hooks);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    /* Replay records written by earlier iterations. A failed restore is
     * rolled back, mirroring what a real backend failure recovery does. */
    rc = BrokerPersist_Restore(&g_broker);
    if (rc != MQTT_CODE_SUCCESS) {
        BrokerPersist_RestoreRollback(&g_broker);
    }
#endif

    return MqttBroker_Start(&g_broker);
}

static void fuzz_broker_cleanup(void)
{
    MqttBroker_Stop(&g_broker);
    MqttBroker_Free(&g_broker);
    g_client_granted = 0;
}

/* -------------------------------------------------------------------------- */
/* Per-iteration input decoding                                                */
/* -------------------------------------------------------------------------- */

static void fuzz_decode_input(const uint8_t *data, size_t size)
{
    size_t pos = 0;
    unsigned nrecords = 0;
    byte sel;
    unsigned int len;

    /* Reset per-iteration transport state. The persistence store is
     * deliberately NOT reset: it is the cross-iteration memory. */
    XMEMSET(g_client_len, 0, sizeof(g_client_len));
    XMEMSET(g_client_pos, 0, sizeof(g_client_pos));
    XMEMSET(g_client_closed, 0, sizeof(g_client_closed));
    g_write_partial = -1;
    g_write_err = 0;
    g_read_err = 0;

    while (pos + 3 <= size && nrecords < 32) {
        sel = data[pos];
        len = (unsigned int)data[pos + 1] | ((unsigned int)data[pos + 2] << 8);
        pos += 3;

        if (pos + len > size) {
            break; /* truncated tail record */
        }

        if (sel < FUZZ_MAX_CLIENTS) {
            size_t space = BROKER_RX_BUF_SZ - g_client_len[sel];
            size_t n = len;

            if (n > space) {
                n = space;
            }
            if (n > 0) {
                XMEMCPY(g_client_buf[sel] + g_client_len[sel], data + pos, n);
                g_client_len[sel] += n;
            }
        }
        else if (sel == FUZZ_CTRL_SEL && len == 2) {
            byte op = data[pos];
            byte arg = data[pos + 1];

            switch (op) {
                case FUZZ_CTRL_OP_WRITE_PARTIAL:
                    g_write_partial = (int)arg;
                    break;
                case FUZZ_CTRL_OP_WRITE_ERR:
                    g_write_err = 1;
                    break;
                case FUZZ_CTRL_OP_READ_ERR:
                    g_read_err = 1;
                    break;
                default:
                    /* unknown ops are ignored, parsing continues */
                    break;
            }
        }
        /* Other selectors: skip the record, keep parsing. */

        pos += len;
        nrecords++;
    }
}

/* -------------------------------------------------------------------------- */
/* libFuzzer entry points                                                      */
/* -------------------------------------------------------------------------- */

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    XMEMSET(&g_net, 0, sizeof(g_net));
    g_net.listen = fuzz_listen;
    g_net.accept = fuzz_accept;
    g_net.read   = fuzz_read;
    g_net.write  = fuzz_write;
    g_net.close  = fuzz_close;

#ifdef WOLFMQTT_BROKER_PERSIST
    XMEMSET(&g_persist_hooks, 0, sizeof(g_persist_hooks));
    g_persist_hooks.kv_put = fuzz_kv_put;
    g_persist_hooks.kv_get = fuzz_kv_get;
    g_persist_hooks.kv_del = fuzz_kv_del;
    g_persist_hooks.kv_iter = fuzz_kv_iter;
    g_persist_hooks.sync = fuzz_persist_sync;
    g_persist_hooks.ctx = NULL;
#endif

    XMEMSET(&g_store, 0, sizeof(g_store));

    if (fuzz_broker_init() == MQTT_CODE_SUCCESS) {
        g_initialized = 1;
    }
    else {
        /* Fail loudly: a silently empty harness would look clean while
         * fuzzing nothing. */
        return 1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int i;

    if (!g_initialized) {
        return 0;
    }

    if (size < FUZZ_MIN_INPUT_SIZE || size > FUZZ_MAX_INPUT_SIZE) {
        return 0;
    }

    fuzz_decode_input(data, size);

    /* Step 1: accept + process first packet (should be CONNECT).
     * Steps 2-N: accept further clients and process subsequent packets,
     * plus retained/outbound delivery steps. */
    for (i = 0; i < FUZZ_MAX_STEPS; i++) {
        (void)MqttBroker_Step(&g_broker);
    }

    /* Tear the instance down and bring it back up with the persistence
     * store intact: everything the previous iterations persisted is
     * restored into the fresh instance on the next input. */
    fuzz_broker_cleanup();
    if (fuzz_broker_init() != MQTT_CODE_SUCCESS) {
        g_initialized = 0;
    }

    return 0;
}

#else /* !WOLFMQTT_BROKER */

#include <stdint.h>
#include <stddef.h>

/* Stub when broker is not enabled */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)data;
    (void)size;
    return 0;
}

#endif /* WOLFMQTT_BROKER */
