/* mqtt_broker.c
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

#include "wolfmqtt/mqtt_broker.h"
#include "wolfmqtt/mqtt_types.h"
#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_packet.h"
#include "wolfmqtt/mqtt_socket.h"

#include <stdlib.h>
#include <string.h>

#ifdef ENABLE_MQTT_TLS
    #include <wolfssl/wolfcrypt/random.h>
#endif

#ifdef WOLFMQTT_BROKER

/* Secure memory zeroing - uses volatile pointer to prevent the compiler
 * from optimizing away the stores (dead-store elimination). */
static void MqttBroker_ForceZero(void* mem, word32 len)
{
    volatile byte* p = (volatile byte*)mem;
    word32 i;
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
}

#define BROKER_FORCE_ZERO(mem, len) \
    MqttBroker_ForceZero(mem, (word32)(len))

/* -------------------------------------------------------------------------- */
/* Platform includes                                                           */
/* -------------------------------------------------------------------------- */
#if defined(WOLFMQTT_WOLFIP)
    #include "wolfip.h"
#elif !defined(WOLFMQTT_BROKER_CUSTOM_NET)
    #include <errno.h>
    #include <arpa/inet.h>
    #include <fcntl.h>
    #include <netinet/in.h>
    #include <signal.h>
    #include <sys/select.h>
    #include <sys/socket.h>
    #include <time.h>
    #include <unistd.h>
#endif

/* -------------------------------------------------------------------------- */
/* Default time abstraction                                                    */
/* -------------------------------------------------------------------------- */
#ifndef WOLFMQTT_BROKER_GET_TIME_S
    #if defined(WOLFMQTT_WOLFIP)
        /* wolfIP has no default time source. Define
         * WOLFMQTT_BROKER_GET_TIME_S in user_settings.h to provide one.
         * Example: #define WOLFMQTT_BROKER_GET_TIME_S() myGetTimeSec() */
        #error "WOLFMQTT_WOLFIP requires WOLFMQTT_BROKER_GET_TIME_S to be defined"
    #else
        #define WOLFMQTT_BROKER_GET_TIME_S() \
            ((WOLFMQTT_BROKER_TIME_T)time(NULL))
    #endif
#endif

/* The sweep math relies on unsigned wraparound and a ~0 saturation ceiling,
 * so an override to a signed type would break Will Delay and orphan expiry. */
typedef char wolfmqtt_broker_time_t_must_be_unsigned[
    ((WOLFMQTT_BROKER_TIME_T)-1 > 0) ? 1 : -1];

/* -------------------------------------------------------------------------- */
/* Default sleep abstraction                                                   */
/* -------------------------------------------------------------------------- */
#ifndef BROKER_SLEEP_MS
    #if defined(WOLFMQTT_WOLFIP)
        /* No-op: wolfIP uses cooperative scheduling via MqttBroker_Step().
         * Do not use MqttBroker_Run() on wolfIP - it will busy-spin.
         * Override BROKER_SLEEP_MS in user_settings.h if a yield/delay
         * primitive is available on your platform. */
        #define BROKER_SLEEP_MS(ms) do {} while(0)
    #elif defined(USE_WINDOWS_API)
        #define BROKER_SLEEP_MS(ms) Sleep(ms)
    #else
        #define BROKER_SLEEP_MS(ms) usleep((unsigned)(ms) * 1000)
    #endif
#endif

/* Logging macros with level filtering.
 * Define WOLFMQTT_BROKER_NO_LOG to strip all broker log calls at compile time. */
#ifdef WOLFMQTT_BROKER_NO_LOG
    #define WBLOG_ERR(b, ...)   do { (void)(b); } while(0)
    #define WBLOG_INFO(b, ...)  do { (void)(b); } while(0)
    #define WBLOG_DBG(b, ...)   do { (void)(b); } while(0)
#else
    #define WBLOG(b, level, ...) \
        do { if ((b)->log_level >= (level)) PRINTF(__VA_ARGS__); } while(0)
    #define WBLOG_ERR(b, ...)   WBLOG(b, BROKER_LOG_ERROR, __VA_ARGS__)
    #define WBLOG_INFO(b, ...)  WBLOG(b, BROKER_LOG_INFO, __VA_ARGS__)
    #define WBLOG_DBG(b, ...)   WBLOG(b, BROKER_LOG_DEBUG, __VA_ARGS__)
#endif

#ifndef WOLFMQTT_BROKER_NO_LOG
#define BROKER_LOG_SAN_SZ   128 /* per-string scratch size */
#define BROKER_LOG_SAN_POOL 4   /* distinct buffers per log statement */

/* Sanitize a peer-controlled string (topic, filter, client_id, cert CN, ...)
 * before it reaches a PRINTF log sink. Control bytes (< 0x20 and
 * DEL 0x7f) become printable escapes so a remote peer cannot inject forged log
 * lines (CR/LF) or hijack the operator terminal (ANSI ESC). The result is
 * returned from a small rotating pool of static buffers so several sanitized
 * arguments can appear in one log statement; the broker log path is single
 * threaded (as is PRINTF itself). Output is NUL-terminated and truncated to
 * fit. NULL src yields "(null)". */
static char broker_log_san_pool[BROKER_LOG_SAN_POOL][BROKER_LOG_SAN_SZ];

#ifdef WOLFMQTT_BROKER_AUTH
/* Wipe every sanitizer slot, for a log line whose argument (e.g. a failed
 * login's User Name) should not stay in static memory until the slot is
 * reused. */
static void BrokerLog_SanitizeClear(void)
{
    BROKER_FORCE_ZERO(broker_log_san_pool, sizeof(broker_log_san_pool));
}
#endif

WOLFMQTT_LOCAL const char* BrokerLog_Sanitize(const char* src)
{
    static const char hex_digits[] = "0123456789abcdef";
    static int pool_idx = 0;
    char* dst = broker_log_san_pool[pool_idx];
    word32 di = 0;

    /* Clear the slot before reuse so no residue from a previous longer
     * sanitized string survives past this call's NUL terminator. */
    BROKER_FORCE_ZERO(dst, BROKER_LOG_SAN_SZ);

    pool_idx = (pool_idx + 1) % BROKER_LOG_SAN_POOL;

    if (src == NULL) {
        src = "(null)";
    }

    while (*src != '\0') {
        byte c = (byte)*src++;
        char rep[4];
        word32 repLen = 0;
        word32 j;

        switch (c) {
            case '\r': rep[0] = '\\'; rep[1] = 'r'; repLen = 2; break;
            case '\n': rep[0] = '\\'; rep[1] = 'n'; repLen = 2; break;
            case '\t': rep[0] = '\\'; rep[1] = 't'; repLen = 2; break;
            case '\v': rep[0] = '\\'; rep[1] = 'v'; repLen = 2; break;
            case 0x1b: rep[0] = '\\'; rep[1] = 'e'; repLen = 2; break;
            default:
                if (c < 0x20 || c == 0x7f) {
                    rep[0] = '\\';
                    rep[1] = 'x';
                    rep[2] = hex_digits[(c >> 4) & 0x0f];
                    rep[3] = hex_digits[c & 0x0f];
                    repLen = 4;
                }
                else {
                    rep[0] = (char)c;
                    repLen = 1;
                }
                break;
        }

        if (di + repLen + 1 > BROKER_LOG_SAN_SZ) {
            break;
        }
        for (j = 0; j < repLen; j++) {
            dst[di++] = rep[j];
        }
    }

    dst[di] = '\0';
    return dst;
}
#endif /* !WOLFMQTT_BROKER_NO_LOG */

static void BrokerSubs_RemoveByClientId(MqttBroker* broker,
    const char* client_id);
static void BrokerSubs_RemoveClient(MqttBroker* broker, BrokerClient* bc);
static void BrokerSubs_EndClientSession(MqttBroker* broker,
    BrokerClient* bc);

/* Buffer size accessors - unify static/dynamic code paths */
#ifdef WOLFMQTT_STATIC_MEMORY
    #define BROKER_CLIENT_TX_SZ(bc) BROKER_TX_BUF_SZ
    #define BROKER_CLIENT_RX_SZ(bc) BROKER_RX_BUF_SZ
#else
    #define BROKER_CLIENT_TX_SZ(bc) ((bc)->tx_buf_len)
    #define BROKER_CLIENT_RX_SZ(bc) ((bc)->rx_buf_len)
#endif

/* String validity check - static arrays vs dynamic pointers */
#ifdef WOLFMQTT_STATIC_MEMORY
    #define BROKER_STR_VALID(s) ((s)[0] != '\0')
#else
    #define BROKER_STR_VALID(s) ((s) != NULL)
#endif

/* No-op stubs when features are compiled out */
#ifndef WOLFMQTT_BROKER_RETAINED
    #ifdef WOLFMQTT_V5
    #define BrokerRetained_Store(b, t, p, l, q, e, pr)  (0)
    #else
    #define BrokerRetained_Store(b, t, p, l, q, e)      (0)
    #endif
    #define BrokerRetained_Delete(b, t)                 do {} while(0)
    #define BrokerRetained_FreeAll(b)                   do {} while(0)
    #define BrokerRetained_DeliverToClient(b, c, f, q)  MQTT_CODE_SUCCESS
#endif
#ifndef WOLFMQTT_BROKER_WILL
    #define BrokerClient_ClearWill(bc)                  do {} while(0)
    #define BrokerClient_PublishWill(b, bc)             do {} while(0)
    #define BrokerPendingWill_Cancel(b, id)             do {} while(0)
    #define BrokerPendingWill_PublishNow(b, id)         do {} while(0)
    #define BrokerPendingWill_Process(b)                (0)
    #define BrokerPendingWill_FreeAll(b)                do {} while(0)
#endif

#ifdef WOLFMQTT_BROKER_AUTH
/* Constant-time buffer comparison for authentication.
 * Iterates exactly cmp_len times so loop duration is independent of
 * either input's length; cmp_len is a caller-supplied fixed bound
 * (the credential buffer size). Length mismatch is folded in via the
 * final XOR. Inputs with length >= cmp_len force a mismatch to prevent
 * bypass when both inputs match in the first cmp_len bytes but differ
 * beyond. Caller supplies explicit lengths so binary inputs containing
 * embedded NULs (e.g. [MQTT-3.1.3.5] Password) are compared correctly.
 * Returns 0 if equal, non-zero if different. */
static int BrokerBufCompare(const byte* a, int len_a,
    const byte* b, int len_b, int cmp_len)
{
    int result = 0;
    int i;
    for (i = 0; i < cmp_len; i++) {
        /* Branchless index clamp: when i >= len, reads position 0.
         * Length mismatch is caught by the final XOR below. */
        unsigned int maskA = 0u - (unsigned int)(i < len_a);
        unsigned int maskB = 0u - (unsigned int)(i < len_b);
        int ia = (int)((unsigned int)i & maskA);
        int ib = (int)((unsigned int)i & maskB);
        result |= ((int)a[ia] ^ (int)b[ib]);
    }
    result |= (len_a ^ len_b);
    /* Force mismatch if either input meets or exceeds cmp_len, since the
     * loop cannot observe bytes beyond that bound. */
    result |= (len_a >= cmp_len);
    result |= (len_b >= cmp_len);
    return result;
}

/* Length of a NUL-terminated string bounded to max_len, computed with a
 * fixed number of iterations so an attacker cannot infer a server secret's
 * length from timing. Never reads past the terminating NUL (the read index
 * is clamped once NUL is seen), so it is safe on strings shorter than
 * max_len. Returns max_len for strings that reach max_len without a NUL. */
static int BrokerStrLenBounded(const char* s, int max_len)
{
    int len = 0;
    int idx = 0;
    int done = 0;
    int i;
    for (i = 0; i < max_len; i++) {
        int atNul = ((byte)s[idx] == 0);
        done |= atNul;
        len += (done == 0);
        idx += (done == 0);
    }
    return len;
}

/* Constant-time C-string comparison wrapper. Both inputs are assumed to
 * be NUL-terminated UTF-8 (e.g. configured username, decoded username
 * field which is rejected if it contains U+0000). Lengths are computed with
 * BrokerStrLenBounded so the server secret's length is not leaked by a
 * variable-time XSTRLEN. */
static int BrokerStrCompare(const char* a, const char* b, int cmp_len)
{
    return BrokerBufCompare((const byte*)a, BrokerStrLenBounded(a, cmp_len),
                            (const byte*)b, BrokerStrLenBounded(b, cmp_len),
                            cmp_len);
}
#endif /* WOLFMQTT_BROKER_AUTH */

/* Store a string of known length into a BrokerClient field.
 * Static mode: copies into fixed-size buffer with truncation.
 * Dynamic mode: frees old value, allocates new buffer, copies.
 *
 * The "sensitive" flavor in dynamic mode wipes the previous value via
 * XSTRLEN-derived length. That is correct for NUL-terminated UTF-8
 * fields (e.g., username, where [MQTT-1.5.3-2] forbids embedded U+0000)
 * but unsafe for binary data. Use BrokerStore_BinarySensitive for fields
 * that may contain embedded 0x00 (e.g., [MQTT-3.1.3.5] Password). */
#ifdef WOLFMQTT_STATIC_MEMORY
static void BrokerStore_String(char* dst, int max_len,
    const char* src, word16 src_len)
{
    if (src_len >= (word16)max_len) {
        src_len = (word16)(max_len - 1);
    }
    XMEMCPY(dst, src, src_len);
    dst[src_len] = '\0';
}
#ifdef WOLFMQTT_BROKER_AUTH
static void BrokerStore_StringSensitive(char* dst, int max_len,
    const char* src, word16 src_len)
{
    /* Wipe old value before overwriting */
    BROKER_FORCE_ZERO(dst, max_len);
    if (src_len >= (word16)max_len) {
        src_len = (word16)(max_len - 1);
    }
    XMEMCPY(dst, src, src_len);
    dst[src_len] = '\0';
}
/* Binary-data sensitive store. Wipes the destination (full buffer) and
 * records the actual stored length so callers don't need XSTRLEN-based
 * length recovery. */
static void BrokerStore_BinarySensitive(char* dst, int max_len,
    word16* dst_len_out, const char* src, word16 src_len)
{
    BROKER_FORCE_ZERO(dst, max_len);
    if (src_len >= (word16)max_len) {
        src_len = (word16)(max_len - 1);
    }
    XMEMCPY(dst, src, src_len);
    dst[src_len] = '\0';
    *dst_len_out = src_len;
}
#endif /* WOLFMQTT_BROKER_AUTH */
#else
static void BrokerStore_String(char** dst_ptr,
    const char* src, word16 src_len, int sensitive)
{
    if (*dst_ptr != NULL) {
        if (sensitive) {
            BROKER_FORCE_ZERO(*dst_ptr, XSTRLEN(*dst_ptr) + 1);
        }
        WOLFMQTT_FREE(*dst_ptr);
        *dst_ptr = NULL;
    }
    *dst_ptr = (char*)WOLFMQTT_MALLOC(src_len + 1);
    if (*dst_ptr != NULL) {
        XMEMCPY(*dst_ptr, src, src_len);
        (*dst_ptr)[src_len] = '\0';
    }
}
#ifdef WOLFMQTT_BROKER_AUTH
/* Binary-data sensitive store. Wipes the previous value using its
 * tracked length (binary-safe - [MQTT-3.1.3.5] Password may contain
 * 0x00) before free, then records the new stored length. */
static void BrokerStore_BinarySensitive(char** dst_ptr,
    word16* dst_len_out, const char* src, word16 src_len)
{
    if (*dst_ptr != NULL) {
        BROKER_FORCE_ZERO(*dst_ptr, (size_t)(*dst_len_out) + 1);
        WOLFMQTT_FREE(*dst_ptr);
        *dst_ptr = NULL;
    }
    *dst_len_out = 0;
    *dst_ptr = (char*)WOLFMQTT_MALLOC(src_len + 1);
    if (*dst_ptr != NULL) {
        XMEMCPY(*dst_ptr, src, src_len);
        (*dst_ptr)[src_len] = '\0';
        *dst_len_out = src_len;
    }
}
#endif /* WOLFMQTT_BROKER_AUTH */
#endif

/* Wrapper macros to unify static/dynamic calling convention */
#ifdef WOLFMQTT_STATIC_MEMORY
    #define BROKER_STORE_STR(dst, src, len, maxlen) \
        BrokerStore_String(dst, maxlen, src, len)
#ifdef WOLFMQTT_BROKER_AUTH
    #define BROKER_STORE_STR_SENSITIVE(dst, src, len, maxlen) \
        BrokerStore_StringSensitive(dst, maxlen, src, len)
    #define BROKER_STORE_BIN_SENSITIVE(dst, dst_len, src, len, maxlen) \
        BrokerStore_BinarySensitive(dst, maxlen, &(dst_len), src, len)
#endif
#else
    #define BROKER_STORE_STR(dst, src, len, maxlen) \
        BrokerStore_String(&(dst), src, len, 0)
#ifdef WOLFMQTT_BROKER_AUTH
    #define BROKER_STORE_STR_SENSITIVE(dst, src, len, maxlen) \
        BrokerStore_String(&(dst), src, len, 1)
    #define BROKER_STORE_BIN_SENSITIVE(dst, dst_len, src, len, maxlen) \
        BrokerStore_BinarySensitive(&(dst), &(dst_len), src, len)
#endif
#endif

#if defined(ENABLE_MQTT_TLS) && !defined(WOLFMQTT_BROKER_CUSTOM_NET)
static int BrokerTls_Init(MqttBroker* broker)
{
    WOLFSSL_CTX* ctx = NULL;
    int wolf_rc; /* wolfSSL return codes (compared against WOLFSSL_SUCCESS) */
    int mqtt_rc = MQTT_CODE_SUCCESS; /* normalized MQTT return code */

    wolf_rc = wolfSSL_Init();
    if (wolf_rc != WOLFSSL_SUCCESS) {
        WBLOG_ERR(broker, "broker: wolfSSL_Init failed %d", wolf_rc);
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    /* Select TLS method based on version preference */
    if (broker->tls_version == 12) {
        ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method());
    }
    else if (broker->tls_version == 13) {
        ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    }
    else {
        ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
        if (ctx != NULL) {
            wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_2);
        }
    }
    if (ctx == NULL) {
        WBLOG_ERR(broker, "broker: wolfSSL_CTX_new failed");
        mqtt_rc = MQTT_CODE_ERROR_MEMORY;
    }

    /* Load server certificate */
    if (mqtt_rc == MQTT_CODE_SUCCESS) {
        if (broker->tls_cert == NULL) {
            WBLOG_ERR(broker, "broker: TLS cert not set (-c)");
            mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
        }
    }
    if (mqtt_rc == MQTT_CODE_SUCCESS) {
#ifndef NO_FILESYSTEM
        wolf_rc = wolfSSL_CTX_use_certificate_file(ctx, broker->tls_cert,
            WOLFSSL_FILETYPE_PEM);
        if (wolf_rc != WOLFSSL_SUCCESS) {
            WBLOG_ERR(broker, "broker: load cert failed %d (%s)",
                wolf_rc, broker->tls_cert);
            mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
        }
#else
        /* File operations not available in NO_FILESYSTEM builds */
        mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
#endif
    }

    /* Load server private key */
    if (mqtt_rc == MQTT_CODE_SUCCESS) {
        if (broker->tls_key == NULL) {
            WBLOG_ERR(broker, "broker: TLS key not set (-K)");
            mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
        }
    }
    if (mqtt_rc == MQTT_CODE_SUCCESS) {
#ifndef NO_FILESYSTEM
        wolf_rc = wolfSSL_CTX_use_PrivateKey_file(ctx, broker->tls_key,
            WOLFSSL_FILETYPE_PEM);
        if (wolf_rc != WOLFSSL_SUCCESS) {
            WBLOG_ERR(broker, "broker: load key failed %d (%s)",
                wolf_rc, broker->tls_key);
            mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
        }
#else
        mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
#endif
    }

    /* Set wolfSSL IO callbacks */
    if (mqtt_rc == MQTT_CODE_SUCCESS) {
        wolfSSL_CTX_SetIORecv(ctx, MqttSocket_TlsSocketReceive);
        wolfSSL_CTX_SetIOSend(ctx, MqttSocket_TlsSocketSend);
    }

    /* Mutual TLS: load CA and require client certificate */
    if (mqtt_rc == MQTT_CODE_SUCCESS && broker->tls_ca != NULL) {
#ifndef NO_FILESYSTEM
        wolf_rc = wolfSSL_CTX_load_verify_locations(ctx, broker->tls_ca,
            NULL);
        if (wolf_rc != WOLFSSL_SUCCESS) {
            WBLOG_ERR(broker, "broker: load CA failed %d (%s)",
                wolf_rc, broker->tls_ca);
            mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
        }
#else
        mqtt_rc = MQTT_CODE_ERROR_BAD_ARG;
#endif
        if (mqtt_rc == MQTT_CODE_SUCCESS) {
            wolfSSL_CTX_set_verify(ctx,
                WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                NULL);
            WBLOG_INFO(broker, "broker: mutual TLS enabled (CA=%s)",
                broker->tls_ca);
        }
    }

    if (mqtt_rc == MQTT_CODE_SUCCESS) {
        broker->tls_ctx = ctx;
        broker->tls_ctx_owned = 1;
    }
    else {
        if (ctx != NULL) {
            wolfSSL_CTX_free(ctx);
        }
        wolfSSL_Cleanup();
    }
    return mqtt_rc;
}

static void BrokerTls_Free(MqttBroker* broker)
{
    if (broker->tls_ctx != NULL) {
        wolfSSL_CTX_free(broker->tls_ctx);
        broker->tls_ctx = NULL;
    }
    wolfSSL_Cleanup();
}
#endif /* ENABLE_MQTT_TLS && !WOLFMQTT_BROKER_CUSTOM_NET */

#if defined(WOLFMQTT_WOLFIP) || !defined(WOLFMQTT_BROKER_CUSTOM_NET)
/* Record err (0 for an accepted or no pending connection) as the latest
 * accept result for broker's listener listen_sock. Returns 1 when err is a
 * failure not yet logged for that listener, so a persistent failure is
 * reported once and an idle listener cannot clear another's entry. */
static int BrokerAcceptLog_Update(MqttBroker* broker,
    BROKER_SOCKET_T listen_sock, int err)
{
    int* last;

    if (broker == NULL) {
        return 0;
    }
    if (listen_sock == broker->listen_sock) {
        last = &broker->accept_log_err;
    }
#ifdef ENABLE_MQTT_TLS
    else if (listen_sock == broker->listen_sock_tls) {
        last = &broker->accept_log_err_tls;
    }
#endif
    else {
        /* Not one of this broker's listeners: report every failure. */
        return (err != 0) ? 1 : 0;
    }
    if (*last == err) {
        return 0;
    }
    *last = err;
    return (err != 0) ? 1 : 0;
}
#endif /* WOLFMQTT_WOLFIP || !WOLFMQTT_BROKER_CUSTOM_NET */

/* -------------------------------------------------------------------------- */
/* wolfIP network backend                                                      */
/* -------------------------------------------------------------------------- */
#if defined(WOLFMQTT_WOLFIP)

/* Context passed through MqttBrokerNet.ctx */
#ifndef WOLFMQTT_WOLFIP_CTX_DEFINED
#define WOLFMQTT_WOLFIP_CTX_DEFINED
typedef struct BrokerWolfIP_Ctx {
    struct wolfIP *stack;
} BrokerWolfIP_Ctx;
#endif

/* Single-instance context: wolfIP targets are typically embedded systems
 * with one broker instance. For multiple instances, use
 * WOLFMQTT_BROKER_CUSTOM_NET and provide per-instance context. */
static BrokerWolfIP_Ctx broker_wolfip_ctx;
/* Broker that logs for the wolfIP adapter, set by MqttBroker_Init when it is
 * given this adapter's context. */
static MqttBroker* broker_wolfip_log;

static int BrokerWolfIP_Listen(void* ctx, BROKER_SOCKET_T* sock,
    word16 port, int backlog)
{
    BrokerWolfIP_Ctx* wctx = (BrokerWolfIP_Ctx*)ctx;
    struct wolfIP_sockaddr_in addr;
    BROKER_SOCKET_T fd;

    if (wctx == NULL || wctx->stack == NULL || sock == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    fd = wolfIP_sock_socket(wctx->stack, AF_INET, IPSTACK_SOCK_STREAM, 0);
    if (fd < 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    XMEMSET(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(port);
    addr.sin_addr.s_addr = 0; /* INADDR_ANY */

    if (wolfIP_sock_bind(wctx->stack, fd,
            (struct wolfIP_sockaddr*)&addr, sizeof(addr)) < 0) {
        wolfIP_sock_close(wctx->stack, fd);
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (wolfIP_sock_listen(wctx->stack, fd, backlog) < 0) {
        wolfIP_sock_close(wctx->stack, fd);
        return MQTT_CODE_ERROR_NETWORK;
    }

    *sock = fd;
    return MQTT_CODE_SUCCESS;
}

static int BrokerWolfIP_Accept(void* ctx, BROKER_SOCKET_T listen_sock,
    BROKER_SOCKET_T* client_sock)
{
    BrokerWolfIP_Ctx* wctx = (BrokerWolfIP_Ctx*)ctx;
    BROKER_SOCKET_T fd;

    if (wctx == NULL || wctx->stack == NULL || client_sock == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    fd = wolfIP_sock_accept(wctx->stack, listen_sock, NULL, NULL);
    if (fd == -WOLFIP_EAGAIN) {
        /* No pending connection. */
        (void)BrokerAcceptLog_Update(broker_wolfip_log, listen_sock, 0);
        return MQTT_CODE_CONTINUE;
    }
    if (fd == -WOLFIP_EINVAL) {
        /* The listening socket itself is invalid. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (fd < 0) {
        /* wolfIP returns -1 for an exhausted socket pool, a connection its
         * filter rejected, and a listener no longer in the listening state,
         * without telling them apart. Retry on the next step rather than stop
         * the broker, which a peer could otherwise force by opening
         * connections, but report the condition. */
        if (BrokerAcceptLog_Update(broker_wolfip_log, listen_sock, fd)) {
            WBLOG_ERR(broker_wolfip_log,
                "broker: accept failed sock=%d rc=%d, retrying",
                (int)listen_sock, fd);
        }
        return MQTT_CODE_CONTINUE;
    }

    (void)BrokerAcceptLog_Update(broker_wolfip_log, listen_sock, 0);
    *client_sock = fd;
    return MQTT_CODE_SUCCESS;
}

static int BrokerWolfIP_Read(void* ctx, BROKER_SOCKET_T sock,
    byte* buf, int buf_len, int timeout_ms)
{
    BrokerWolfIP_Ctx* wctx = (BrokerWolfIP_Ctx*)ctx;
    int rc;
    (void)timeout_ms;

    if (wctx == NULL || wctx->stack == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    rc = wolfIP_sock_recv(wctx->stack, sock, buf, (size_t)buf_len, 0);
    /* -WOLFIP_EAGAIN: no data yet; -1: socket not yet in ESTABLISHED state */
    if (rc == -WOLFIP_EAGAIN || rc == -1) {
        return MQTT_CODE_CONTINUE;
    }
    if (rc <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    return rc;
}

static int BrokerWolfIP_Write(void* ctx, BROKER_SOCKET_T sock,
    const byte* buf, int buf_len, int timeout_ms)
{
    BrokerWolfIP_Ctx* wctx = (BrokerWolfIP_Ctx*)ctx;
    int rc;
    (void)timeout_ms;

    if (wctx == NULL || wctx->stack == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    rc = wolfIP_sock_send(wctx->stack, sock, buf, (size_t)buf_len, 0);
    /* -WOLFIP_EAGAIN: send buffer full; -1: socket not yet in ESTABLISHED state */
    if (rc == -WOLFIP_EAGAIN || rc == -1) {
        return MQTT_CODE_CONTINUE;
    }
    if (rc <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    return rc;
}

static int BrokerWolfIP_Close(void* ctx, BROKER_SOCKET_T sock)
{
    BrokerWolfIP_Ctx* wctx = (BrokerWolfIP_Ctx*)ctx;

    if (wctx != NULL && wctx->stack != NULL &&
        sock != BROKER_SOCKET_INVALID) {
        wolfIP_sock_close(wctx->stack, sock);
    }
    return MQTT_CODE_SUCCESS;
}

int MqttBrokerNet_wolfIP_Init(MqttBrokerNet* net, void* wolfIP_stack)
{
    if (net == NULL || wolfIP_stack == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    XMEMSET(net, 0, sizeof(*net));
    XMEMSET(&broker_wolfip_ctx, 0, sizeof(broker_wolfip_ctx));
    broker_wolfip_ctx.stack = (struct wolfIP*)wolfIP_stack;

    net->listen = BrokerWolfIP_Listen;
    net->accept = BrokerWolfIP_Accept;
    net->read   = BrokerWolfIP_Read;
    net->write  = BrokerWolfIP_Write;
    net->close  = BrokerWolfIP_Close;
    net->ctx    = &broker_wolfip_ctx;
    return MQTT_CODE_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Default POSIX network backend                                               */
/* -------------------------------------------------------------------------- */
#elif !defined(WOLFMQTT_BROKER_CUSTOM_NET)

static int BrokerPosix_SetNonBlocking(BROKER_SOCKET_T fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return MQTT_CODE_ERROR_SYSTEM;
    }
    return MQTT_CODE_SUCCESS;
}

static int BrokerPosix_Listen(void* ctx, BROKER_SOCKET_T* sock,
    word16 port, int backlog)
{
    struct sockaddr_in addr;
    int opt = 1;
    BROKER_SOCKET_T fd;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        WBLOG_ERR((MqttBroker*)ctx, "broker: socket failed (%d)", errno);
        return MQTT_CODE_ERROR_NETWORK;
    }

    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (BrokerPosix_SetNonBlocking(fd) != MQTT_CODE_SUCCESS) {
        WBLOG_ERR((MqttBroker*)ctx, "broker: set nonblocking failed (%d)", errno);
        close(fd);
        return MQTT_CODE_ERROR_SYSTEM;
    }

    XMEMSET(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        WBLOG_ERR((MqttBroker*)ctx, "broker: bind failed (%d)", errno);
        close(fd);
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (listen(fd, backlog) < 0) {
        WBLOG_ERR((MqttBroker*)ctx, "broker: listen failed (%d)", errno);
        close(fd);
        return MQTT_CODE_ERROR_NETWORK;
    }

    *sock = fd;
    return MQTT_CODE_SUCCESS;
}

static int BrokerPosix_Accept(void* ctx, BROKER_SOCKET_T listen_sock,
    BROKER_SOCKET_T* client_sock)
{
    BROKER_SOCKET_T fd;
    int err;
#ifdef SO_NOSIGPIPE
    int on = 1;
#endif
    (void)ctx;

    fd = accept(listen_sock, NULL, NULL);
    if (fd < 0) {
        err = errno;
        /* Only an unusable listening socket is fatal. Per-connection and
         * resource errors (ECONNABORTED, EINTR, EMFILE, pending network
         * errors) are retried, so a peer cannot stop the broker by
         * aborting its own handshake or exhausting descriptors. */
        if (err == EBADF || err == EINVAL || err == ENOTSOCK ||
                err == EFAULT) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        if (err == EAGAIN || err == EWOULDBLOCK) {
            /* No pending connection. */
            (void)BrokerAcceptLog_Update((MqttBroker*)ctx, listen_sock, 0);
        }
        else if (err != EINTR &&
                BrokerAcceptLog_Update((MqttBroker*)ctx, listen_sock, err)) {
            WBLOG_ERR((MqttBroker*)ctx,
                "broker: accept failed sock=%d errno=%d, retrying",
                (int)listen_sock, err);
        }
        return MQTT_CODE_CONTINUE;
    }
    (void)BrokerAcceptLog_Update((MqttBroker*)ctx, listen_sock, 0);
    if (BrokerPosix_SetNonBlocking(fd) != MQTT_CODE_SUCCESS) {
        /* Drop just this connection; the listener is still healthy. */
        WBLOG_ERR((MqttBroker*)ctx,
            "broker: accept sock=%d set nonblocking failed errno=%d",
            (int)fd, errno);
        close(fd);
        return MQTT_CODE_CONTINUE;
    }
#ifdef SO_NOSIGPIPE
    /* macOS / BSDs: suppress SIGPIPE on writes to a peer-closed socket.
     * Without this (and without MSG_NOSIGNAL in send()), a client that
     * publishes QoS>0 and immediately closes its socket would cause the
     * broker's PUBACK/PUBREC write to deliver SIGPIPE, terminating the
     * broker. Linux uses MSG_NOSIGNAL in BrokerPosix_Write instead. */
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
    *client_sock = fd;
    return MQTT_CODE_SUCCESS;
}

static int BrokerPosix_Read(void* ctx, BROKER_SOCKET_T sock,
    byte* buf, int buf_len, int timeout_ms)
{
    fd_set rfds;
    struct timeval tv;
    int rc;

    if (buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (sock < 0 || sock >= FD_SETSIZE) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select(sock + 1, &rfds, NULL, NULL, &tv);
    if (rc == 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    if (rc < 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    rc = (int)recv(sock, buf, (size_t)buf_len, 0);
    if (rc <= 0) {
        if (rc < 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) {
            return MQTT_CODE_CONTINUE;
        }
        WBLOG_ERR((MqttBroker*)ctx, "broker: recv error sock=%d rc=%d errno=%d",
            (int)sock, rc, errno);
        return MQTT_CODE_ERROR_NETWORK;
    }
    return rc;
}

static int BrokerPosix_Write(void* ctx, BROKER_SOCKET_T sock,
    const byte* buf, int buf_len, int timeout_ms)
{
    fd_set wfds;
    struct timeval tv;
    int rc;

    if (buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (sock < 0 || sock >= FD_SETSIZE) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    FD_ZERO(&wfds);
    FD_SET(sock, &wfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select(sock + 1, NULL, &wfds, NULL, &tv);
    if (rc == 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    if (rc < 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    /* MSG_NOSIGNAL (Linux/BSDs that define it) prevents SIGPIPE delivery when
     * the peer has already closed the connection - the syscall just returns
     * EPIPE and we treat it as a normal network error. Platforms without
     * MSG_NOSIGNAL (e.g. macOS) rely on the SO_NOSIGPIPE socket option set
     * in BrokerPosix_Accept. */
#ifdef MSG_NOSIGNAL
    rc = (int)send(sock, buf, (size_t)buf_len, MSG_NOSIGNAL);
#else
    rc = (int)send(sock, buf, (size_t)buf_len, 0);
#endif
    if (rc <= 0) {
        if (rc < 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) {
            return MQTT_CODE_CONTINUE;
        }
        WBLOG_ERR((MqttBroker*)ctx, "broker: send error sock=%d rc=%d errno=%d",
            (int)sock, rc, errno);
        return MQTT_CODE_ERROR_NETWORK;
    }
    return rc;
}

static int BrokerPosix_Close(void* ctx, BROKER_SOCKET_T sock)
{
    (void)ctx;
    if (sock != BROKER_SOCKET_INVALID) {
        close(sock);
    }
    return MQTT_CODE_SUCCESS;
}

int MqttBrokerNet_Init(MqttBrokerNet* net)
{
#ifdef SIGPIPE
    struct sigaction sa;
#endif
    if (net == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#ifdef SIGPIPE
    /* Backstop the per-send (MSG_NOSIGNAL) and per-socket (SO_NOSIGPIPE)
     * suppression so a write to a peer-closed socket cannot terminate the
     * process on platforms that define neither, or if the SO_NOSIGPIPE
     * setsockopt in BrokerPosix_Accept fails. Only install the ignore when
     * SIGPIPE is still at its default disposition, so we never clobber a
     * SIGPIPE handler the embedding application has already chosen. The
     * targeted mechanisms remain primary so send() still returns EPIPE for
     * clean client teardown. */
    if (sigaction(SIGPIPE, NULL, &sa) == 0 && sa.sa_handler == SIG_DFL) {
        sa.sa_handler = SIG_IGN;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        (void)sigaction(SIGPIPE, &sa, NULL);
    }
#endif
    XMEMSET(net, 0, sizeof(*net));
    net->listen = BrokerPosix_Listen;
    net->accept = BrokerPosix_Accept;
    net->read   = BrokerPosix_Read;
    net->write  = BrokerPosix_Write;
    net->close  = BrokerPosix_Close;
    net->ctx    = NULL;
    return MQTT_CODE_SUCCESS;
}



#endif /* WOLFMQTT_WOLFIP / !WOLFMQTT_BROKER_CUSTOM_NET */

#ifndef WOLFMQTT_STATIC_MEMORY
/* A WebSocket client has no raw socket to close, so a broker-initiated close
 * (e.g. a queue-full DISCONNECT) marks it instead and BrokerClient_Process
 * reaps it on the next step through BrokerClient_AbnormalClose, as the static
 * build does. A TCP client's socket was already closed by the caller. */
static void BrokerClient_MarkWsClose(BrokerClient* bc)
{
#ifdef ENABLE_MQTT_WEBSOCKET
    if (bc->ws_ctx != NULL) {
        BrokerWsCtx* ws = (BrokerWsCtx*)bc->ws_ctx;

        if (!ws->pending_remove) {
            ws->pending_close = 1;
        }
    }
#else
    (void)bc;
#endif
}
#endif

#ifndef WOLFMQTT_STATIC_MEMORY
/* Admission cap for dynamic-memory builds. Every accepted socket gets a
 * client and its buffers before CONNECT, so the number of clients must be
 * bounded the way the static client table bounds it. */
static int BrokerClient_AtCapacity(const MqttBroker* broker)
{
    const BrokerClient* cur;
    int count = 0;

    for (cur = broker->clients; cur != NULL; cur = cur->next) {
        count++;
        if (count >= BROKER_MAX_DYN_CLIENTS) {
            return 1;
        }
    }
    return 0;
}
#endif

/* -------------------------------------------------------------------------- */
/* WebSocket server support (libwebsockets)                                    */
/* -------------------------------------------------------------------------- */
#ifdef ENABLE_MQTT_WEBSOCKET

#include <libwebsockets.h>

/* Compatibility for older libwebsockets versions (pre-4.1) */
#ifndef LWS_PROTOCOL_LIST_TERM
    #define LWS_PROTOCOL_LIST_TERM { NULL, NULL, 0, 0, 0, NULL, 0 }
#endif

/* Forward declaration for the no-op connect callback (defined after WS section) */
static int BrokerNetConnect(void* context, const char* host, word16 port,
    int timeout_ms);

/* Forward declarations for WS-specific MqttNet callbacks */
static int BrokerWsNetRead(void* context, byte* buf, int buf_len,
    int timeout_ms);
static int BrokerWsNetWrite(void* context, const byte* buf, int buf_len,
    int timeout_ms);
static int BrokerWsNetDisconnect(void* context);

/* Forward declarations for client management used by lws callback */
static void BrokerSubs_OrphanClient(MqttBroker* broker, BrokerClient* bc);
static void BrokerClient_Remove(MqttBroker* broker, BrokerClient* bc);
#ifdef WOLFMQTT_BROKER_WILL
static void BrokerClient_PublishWill(MqttBroker* broker, BrokerClient* bc);
#endif

static int BrokerClient_SessionPersists(const BrokerClient* bc)
{
    if (bc == NULL) {
        return 0;
    }
#ifdef WOLFMQTT_V5
    /* MQTT 5.0 section 3.1.2.11.2: Session Expiry, not Clean Start,
     * determines whether session state survives the network connection. */
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        return bc->session_expiry_sec != 0;
    }
#endif
    return !bc->clean_session;
}

/* Scrub and release the WebSocket outbound staging buffer. The staged copy
 * holds plaintext MQTT payloads (forwarded PUBLISH, retained and will
 * messages) that the source tx_buf scrub cannot reach, because the network
 * callback deep-copies into this heap block before the caller wipes tx_buf.
 * Zero it before returning the block, mirroring the rx_buffer scrub on the
 * inbound side. tx_len is still valid at every call site. */
static void BrokerWs_FreeTx(BrokerWsCtx* ws)
{
    if (ws->tx_pending != NULL) {
        BROKER_FORCE_ZERO(ws->tx_pending, (word32)(LWS_PRE + ws->tx_len));
        WOLFMQTT_FREE(ws->tx_pending);
        ws->tx_pending = NULL;
        ws->tx_len = 0;
    }
}

static BrokerClient* BrokerClient_AddWs(MqttBroker* broker, struct lws *wsi)
{
    BrokerClient* bc = NULL;
    int rc = MQTT_CODE_SUCCESS;
    BrokerWsCtx* ws;

#ifdef WOLFMQTT_STATIC_MEMORY
    {
        int i;
        for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
            if (!broker->clients[i].in_use) {
                bc = &broker->clients[i];
                break;
            }
        }
        if (bc == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMSET(bc, 0, sizeof(*bc));
            bc->in_use = 1;
        }
    }
#else
    if (BrokerClient_AtCapacity(broker)) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        bc = (BrokerClient*)WOLFMQTT_MALLOC(sizeof(BrokerClient));
        if (bc == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
    if (rc == MQTT_CODE_SUCCESS) {
        XMEMSET(bc, 0, sizeof(*bc));
        bc->tx_buf_len = BROKER_TX_BUF_SZ;
        bc->rx_buf_len = BROKER_RX_BUF_SZ;
        bc->tx_buf = (byte*)WOLFMQTT_MALLOC(bc->tx_buf_len);
        bc->rx_buf = (byte*)WOLFMQTT_MALLOC(bc->rx_buf_len);
        if (bc->tx_buf == NULL || bc->rx_buf == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
#endif

    /* Allocate WebSocket context */
    if (rc == MQTT_CODE_SUCCESS) {
        ws = (BrokerWsCtx*)WOLFMQTT_MALLOC(sizeof(BrokerWsCtx));
        if (ws == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        else {
            XMEMSET(ws, 0, sizeof(*ws));
            ws->wsi = wsi;
            ws->status = 1; /* established */
            bc->ws_ctx = ws;
        }
    }

    if (rc == MQTT_CODE_SUCCESS) {
        bc->sock = BROKER_SOCKET_INVALID;
        bc->broker = broker;
        bc->protocol_level = 0;
        bc->keep_alive_sec = 0;
        bc->last_rx = WOLFMQTT_BROKER_GET_TIME_S();

        /* Use WS-specific MqttNet callbacks instead of broker->net */
        bc->net.context = bc;
        bc->net.connect = BrokerNetConnect; /* no-op, but must be non-NULL */
        bc->net.read = BrokerWsNetRead;
        bc->net.write = BrokerWsNetWrite;
        bc->net.disconnect = BrokerWsNetDisconnect;

#ifdef ENABLE_MQTT_TLS
        /* lws handles TLS internally for WSS - skip wolfSSL setup */
        bc->tls_handshake_done = 1;
#endif

        rc = MqttClient_Init(&bc->client, &bc->net, NULL,
                bc->tx_buf, BROKER_CLIENT_TX_SZ(bc),
                bc->rx_buf, BROKER_CLIENT_RX_SZ(bc), BROKER_TIMEOUT_MS);
        if (rc != MQTT_CODE_SUCCESS) {
            WBLOG_ERR(broker, "broker: ws client init failed rc=%d", rc);
        }
    }

    if (rc == MQTT_CODE_SUCCESS) {
#ifndef WOLFMQTT_STATIC_MEMORY
        bc->next = broker->clients;
        broker->clients = bc;
        broker->clients_gen++;
#endif
        WBLOG_INFO(broker, "broker: ws client added (wsi=%p)", (void*)wsi);
    }
    else if (bc != NULL) {
        if (bc->ws_ctx) {
            WOLFMQTT_FREE(bc->ws_ctx);
            bc->ws_ctx = NULL;
        }
#ifdef WOLFMQTT_STATIC_MEMORY
        XMEMSET(bc, 0, sizeof(*bc));
#else
        if (bc->tx_buf) WOLFMQTT_FREE(bc->tx_buf);
        if (bc->rx_buf) WOLFMQTT_FREE(bc->rx_buf);
        WOLFMQTT_FREE(bc);
#endif
        bc = NULL;
    }

    return bc;
}

/* lws server protocol callback */
static int callback_broker_mqtt(struct lws *wsi,
    enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
    struct lws_context *ctx = lws_get_context(wsi);
    MqttBroker *broker = (MqttBroker*)lws_context_user(ctx);
    BrokerWsCtx *ws;
    BrokerClient *bc;

    (void)user;

    if (reason == LWS_CALLBACK_OPENSSL_PERFORM_CLIENT_CERT_VERIFICATION) {
        /* lws replaces the TLS library's verdict with this return value
         * (0 = accept), so keep preverify_ok (in len) to reject a client
         * certificate that does not chain to ws_tls_ca. */
        return (len != 0) ? 0 : 1;
    }

    if (reason == LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION) {
        /* CSWSH defense: when an Origin allowlist is configured, reject a
         * browser-supplied Origin that does not match exactly. Requests with
         * no Origin header (native clients) are not browser-originated and are
         * allowed through unless ws_require_origin is set. */
        if (broker != NULL && broker->ws_allowed_origin != NULL) {
            /* Distinguish an absent Origin (native, non-browser client that is
             * allowed through) from one that is present but does not fit the
             * scratch buffer. lws_hdr_total_length() reports the true length
             * regardless of copy-buffer size; an Origin of 256 bytes or more
             * makes lws_hdr_copy() return -1, and the old "olen > 0" gate
             * silently treated that as allowed - reopening the CSWSH hole the
             * allowlist exists to close. A present Origin must therefore fail
             * closed on any copy failure or mismatch. */
            int tot = lws_hdr_total_length(wsi, WSI_TOKEN_ORIGIN);
            if (tot > 0) {
                char origin[256];
                int olen = lws_hdr_copy(wsi, origin, (int)sizeof(origin),
                    WSI_TOKEN_ORIGIN);
                if (olen <= 0 ||
                        XSTRCMP(origin, broker->ws_allowed_origin) != 0) {
                    WBLOG_ERR(broker,
                        "broker: ws origin rejected (len=%d)", tot);
                    return -1;
                }
            }
            else if (broker->ws_require_origin) {
                WBLOG_ERR(broker, "broker: ws origin missing, rejected");
                return -1;
            }
        }
    }
    else if (reason == LWS_CALLBACK_ESTABLISHED) {
        bc = BrokerClient_AddWs(broker, wsi);
        if (bc == NULL) {
            WBLOG_ERR(broker, "broker: ws accept rejected (alloc)");
            return -1; /* reject connection */
        }
        /* Store BrokerClient pointer in lws user data for later lookup */
        *((BrokerClient**)lws_wsi_user(wsi)) = bc;
    }
    else if (reason == LWS_CALLBACK_RECEIVE) {
        BrokerClient **bc_ptr = (BrokerClient**)lws_wsi_user(wsi);
        if (bc_ptr == NULL || *bc_ptr == NULL) return 0;
        bc = *bc_ptr;
        ws = (BrokerWsCtx*)bc->ws_ctx;
        if (ws == NULL) return 0;

        /* [MQTT-6.0.0-1] MQTT over WebSocket is carried in binary data
         * frames: "If any other type of data frame is received the recipient
         * MUST close the Network Connection." A text frame's payload is not
         * an MQTT byte stream, so it must never reach the packet parser. The
         * rule is about the frame type, not its payload, so this runs before
         * the empty-frame check below - an empty text frame must close the
         * connection too. */
        if (!lws_frame_is_binary(wsi)) {
            WBLOG_ERR(broker, "broker: ws non-binary data frame wsi=%p "
                "[MQTT-6.0.0-1]", (void*)wsi);
            return -1; /* close connection */
        }
        if (in == NULL || len == 0) return 0;

        /* Append data to rx_buffer */
        if (ws->rx_len + len <= sizeof(ws->rx_buffer)) {
            XMEMCPY(ws->rx_buffer + ws->rx_len, in, len);
            ws->rx_len += len;
        }
        else {
            /* Dropping bytes would desynchronize MQTT packet framing,
             * so treat overflow as a fatal protocol error. */
            WBLOG_ERR(broker, "broker: ws rx buffer overflow "
                "(wsi=%p, have=%d, need=%d, max=%d)",
                (void*)wsi, (int)ws->rx_len, (int)len,
                (int)sizeof(ws->rx_buffer));
            return -1; /* close connection */
        }
    }
    else if (reason == LWS_CALLBACK_SERVER_WRITEABLE) {
        BrokerClient **bc_ptr = (BrokerClient**)lws_wsi_user(wsi);
        if (bc_ptr == NULL || *bc_ptr == NULL) return 0;
        bc = *bc_ptr;
        ws = (BrokerWsCtx*)bc->ws_ctx;
        if (ws == NULL) return 0;

        if (ws->pending_close) {
            /* Broker-initiated close: stage the close code here (inside a
             * callback) where lws_close_reason() is actually effective, then
             * return -1 to trigger the WebSocket close handshake. */
            lws_close_reason(wsi, LWS_CLOSE_STATUS_NORMAL, NULL, 0);
            return -1;
        }

        if (ws->tx_pending != NULL && ws->tx_len > 0) {
            int n = lws_write(wsi, ws->tx_pending + LWS_PRE,
                ws->tx_len, LWS_WRITE_BINARY);
            if (n < (int)ws->tx_len) {
                WBLOG_ERR(broker, "broker: ws write failed (wsi=%p, "
                    "n=%d, len=%d)", (void*)wsi, n, (int)ws->tx_len);
                BrokerWs_FreeTx(ws);
                ws->status = -1;
                return -1;
            }
            BrokerWs_FreeTx(ws);
        }
    }
    else if (reason == LWS_CALLBACK_CLOSED) {
        BrokerClient **bc_ptr = (BrokerClient**)lws_wsi_user(wsi);
        if (bc_ptr == NULL || *bc_ptr == NULL) return 0;
        bc = *bc_ptr;
        ws = (BrokerWsCtx*)bc->ws_ctx;

        WBLOG_INFO(broker, "broker: ws closed (wsi=%p)", (void*)wsi);

        /* Mark WS context as closed so disconnect callback won't
         * try to close the wsi again */
        if (ws != NULL) {
            ws->status = 0;
            ws->wsi = NULL;

            if (ws->pending_close) {
                /* Broker-initiated close: BrokerClient_Remove is already on
                 * the call stack (BrokerWsNetDisconnect's spin loop drove us
                 * here). Signal completion and return - do NOT call
                 * BrokerClient_Remove again. */
                *bc_ptr = NULL;
                return 0;
            }
        }

        /* Peer-initiated close: publish will and preserve persistent state. */
        BrokerClient_PublishWill(broker, bc);
        if (!bc->session_established) {
            /* A rejected CONNECT has not acquired this Client Identifier's
             * Session. Limit cleanup to state owned by this connection so an
             * unauthenticated peer cannot delete an existing Session. */
            BrokerSubs_RemoveClient(broker, bc);
        }
        else if (BrokerClient_SessionPersists(bc)) {
            BrokerSubs_OrphanClient(broker, bc);
        }
        else {
            BrokerSubs_EndClientSession(broker, bc);
        }
        *bc_ptr = NULL;
        if (ws != NULL && ws->processing) {
            /* bc is on the call stack inside BrokerClient_Process (a packet
             * handler triggered a lws_service spin that delivered this CLOSED
             * callback).  Freeing bc now would leave dangling pointers in the
             * packet handler - e.g. the fan-out payload pointing into rx_buf,
             * or the post-fan-out PUBACK write into tx_buf.  Defer the free;
             * BrokerClient_Process will call BrokerClient_Remove on return. */
            ws->pending_remove = 1;
        }
        else {
            BrokerClient_Remove(broker, bc);
        }
    }

    return 0;
}

static const struct lws_protocols broker_ws_protocols[] = {
    {
        "mqtt",
        callback_broker_mqtt,
        sizeof(BrokerClient*),      /* per-session user data = pointer */
        BROKER_WS_RX_BUF_SZ,       /* rx buffer size */
        0,                          /* id */
        NULL,                       /* user */
        0                           /* tx_packet_size */
    },
    LWS_PROTOCOL_LIST_TERM
};

/* WS-specific MqttNet callbacks */
static int BrokerWsNetRead(void* context, byte* buf, int buf_len,
    int timeout_ms)
{
    BrokerClient* bc = (BrokerClient*)context;
    BrokerWsCtx* ws;
    int ret;

    (void)timeout_ms;

    if (bc == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    ws = (BrokerWsCtx*)bc->ws_ctx;
    if (ws == NULL || ws->status <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    if (ws->rx_len == 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }

    ret = (ws->rx_len <= (size_t)buf_len) ? (int)ws->rx_len : buf_len;
    XMEMCPY(buf, ws->rx_buffer, ret);

    if (ret < (int)ws->rx_len) {
        XMEMMOVE(ws->rx_buffer, ws->rx_buffer + ret, ws->rx_len - ret);
        ws->rx_len -= ret;
        /* Scrub the vacated tail so consumed CONNECT credentials do not
         * linger in the WS staging buffer. */
        BROKER_FORCE_ZERO(ws->rx_buffer + ws->rx_len, (word32)ret);
    }
    else {
        /* Scrub the whole consumed buffer (may hold username/password). */
        BROKER_FORCE_ZERO(ws->rx_buffer, (word32)ws->rx_len);
        ws->rx_len = 0;
    }

    return ret;
}

static int BrokerWsNetWrite(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    BrokerClient* bc = (BrokerClient*)context;
    BrokerWsCtx* ws;
    int attempts = 0;
    int prev_processing;

    (void)timeout_ms;

    if (bc == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    ws = (BrokerWsCtx*)bc->ws_ctx;
    if (ws == NULL || ws->status <= 0 || ws->wsi == NULL) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    /* Free any prior unsent data */
    BrokerWs_FreeTx(ws);

    /* Allocate buffer with LWS_PRE prefix space */
    ws->tx_pending = (byte*)WOLFMQTT_MALLOC(LWS_PRE + buf_len);
    if (ws->tx_pending == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    XMEMCPY(ws->tx_pending + LWS_PRE, buf, buf_len);
    ws->tx_len = (size_t)buf_len;

    /* Request writable callback and service until data is flushed. Mark this
     * context busy across the spin so a peer-initiated LWS_CALLBACK_CLOSED for
     * this wsi (e.g. a subscriber whose peer closes during publish fan-out)
     * takes the deferred-remove path instead of freeing ws and bc out from
     * under this function. Mirrors the publisher guard in BrokerClient_Process. */
    lws_callback_on_writable((struct lws*)ws->wsi);
    prev_processing = ws->processing;
    ws->processing = 1;
    while (ws->tx_pending != NULL && ws->status > 0 && attempts < 100) {
        lws_service(lws_get_context((struct lws*)ws->wsi), 0);
        attempts++;
    }
    ws->processing = prev_processing;

    if (ws->tx_pending != NULL) {
        /* Data was not flushed - connection may be in bad state */
        BrokerWs_FreeTx(ws);
        return MQTT_CODE_ERROR_NETWORK;
    }

    /* Check if the write callback reported an error (it frees tx_pending
     * and sets status to -1 before returning -1 to lws) */
    if (ws->status < 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    return buf_len;
}

static int BrokerWsNetDisconnect(void* context)
{
    BrokerClient* bc = (BrokerClient*)context;
    BrokerWsCtx* ws;

    if (bc == NULL) {
        return MQTT_CODE_SUCCESS;
    }

    ws = (BrokerWsCtx*)bc->ws_ctx;
    if (ws == NULL) {
        return MQTT_CODE_SUCCESS;
    }

    if (ws->wsi != NULL && ws->status > 0) {
        struct lws *wsi_local = (struct lws*)ws->wsi;
        struct lws_context *lws_ctx = lws_get_context(wsi_local);
        int attempts = 0;

        WBLOG_INFO(bc->broker, "broker: ws disconnect (wsi=%p)", (void*)ws->wsi);

        /* Signal the WRITEABLE callback to send a close frame and return -1.
         * lws_close_reason() is only effective from inside a callback, so the
         * flag + writable-callback + return(-1) pattern is used here to
         * properly initiate the WebSocket close handshake. */
        ws->pending_close = 1;
        lws_callback_on_writable(wsi_local);

        /* Spin until LWS_CALLBACK_CLOSED fires and clears ws->wsi. */
        while (ws->wsi != NULL && attempts < 100) {
            lws_service(lws_ctx, 0);
            attempts++;
        }

        /* Fallback: if the close handshake did not complete in time, null out
         * the per-session user data so any future callback cannot dereference
         * the about-to-be-freed bc. The wsi is left for lws to reclaim via
         * its own keep-alive machinery. */
        if (ws->wsi != NULL) {
            BrokerClient **bc_ptr = (BrokerClient**)lws_wsi_user(wsi_local);
            if (bc_ptr != NULL) {
                *bc_ptr = NULL;
            }
            ws->wsi = NULL;
        }
    }

    BrokerWs_FreeTx(ws);
    /* Scrub any unconsumed staged bytes (may hold credentials) before free. */
    BROKER_FORCE_ZERO(ws->rx_buffer, (word32)sizeof(ws->rx_buffer));
    ws->rx_len = 0;
    ws->status = 0;

    WOLFMQTT_FREE(ws);
    bc->ws_ctx = NULL;

    return MQTT_CODE_SUCCESS;
}

static int BrokerWs_Init(MqttBroker* broker)
{
    struct lws_context_creation_info info;

    XMEMSET(&info, 0, sizeof(info));
    info.port = broker->ws_port;
    info.protocols = broker_ws_protocols;
    info.gid = -1;
    info.uid = -1;
    info.user = broker;

    /* WSS (TLS over WebSocket) configuration */
    if (broker->ws_tls_cert != NULL) {
        info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
        info.ssl_cert_filepath = broker->ws_tls_cert;
        info.ssl_private_key_filepath = broker->ws_tls_key;
        if (broker->ws_tls_ca != NULL) {
            /* Request a client certificate and fail the handshake when none
             * is presented or it does not chain to ws_tls_ca, matching the
             * native TLS listener's mutual TLS. */
            info.options |= LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT;
            info.ssl_ca_filepath = broker->ws_tls_ca;
        }
    }

    broker->ws_ctx = lws_create_context(&info);
    if (broker->ws_ctx == NULL) {
        WBLOG_ERR(broker, "broker: lws_create_context failed");
        return MQTT_CODE_ERROR_NETWORK;
    }

    WBLOG_INFO(broker, "broker: WebSocket listening on port %d%s",
        broker->ws_port, broker->ws_tls_cert ? " (WSS)" : "");
    return MQTT_CODE_SUCCESS;
}

static void BrokerWs_Free(MqttBroker* broker)
{
    if (broker->ws_ctx != NULL) {
        lws_context_destroy(broker->ws_ctx);
        broker->ws_ctx = NULL;
    }
}

#endif /* ENABLE_MQTT_WEBSOCKET */

/* BrokerNextPacketId forward declaration. The body lives in the broker
 * core section below. Used by both the WebSocket branch and the orphan
 * enqueue helpers earlier in the file, so the forward decl is hoisted
 * out of the ENABLE_MQTT_WEBSOCKET guard. */
#ifdef WOLFMQTT_STATIC_MEMORY
static word16 BrokerNextPacketId(MqttBroker* broker);
#else
static word16 BrokerNextPacketIdForQueue(MqttBroker* broker,
    const BrokerOutPub* out_q);
#endif

/* -------------------------------------------------------------------------- */
/* Per-client MqttNet callbacks (route through MqttBrokerNet)                  */
/* -------------------------------------------------------------------------- */
static int BrokerNetConnect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    /* Server side: connection already established via accept() */
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int BrokerNetRead(void* context, byte* buf, int buf_len,
    int timeout_ms)
{
    BrokerClient* bc = (BrokerClient*)context;
    if (bc == NULL || bc->broker == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    return bc->broker->net.read(bc->broker->net.ctx, bc->sock,
        buf, buf_len, timeout_ms);
}

static int BrokerNetWrite(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    BrokerClient* bc = (BrokerClient*)context;
    if (bc == NULL || bc->broker == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    return bc->broker->net.write(bc->broker->net.ctx, bc->sock,
        buf, buf_len, timeout_ms);
}

static int BrokerNetDisconnect(void* context)
{
    BrokerClient* bc = (BrokerClient*)context;
    if (bc != NULL && bc->broker != NULL &&
        bc->sock != BROKER_SOCKET_INVALID) {
        WBLOG_INFO(bc->broker, "broker: disconnect sock=%d", (int)bc->sock);
        bc->broker->net.close(bc->broker->net.ctx, bc->sock);
        bc->sock = BROKER_SOCKET_INVALID;
    }
    return MQTT_CODE_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Client management                                                           */
/* -------------------------------------------------------------------------- */
/* -------------------------------------------------------------------------- */
/* Inbound QoS 2 dedup state (per [MQTT-4.3.3])                                */
/*                                                                             */
/* Track packet IDs for which we've sent PUBREC and are waiting for PUBREL.    */
/* A duplicate PUBLISH carrying the same packet ID gets PUBREC'd again but     */
/* must NOT be re-delivered to subscribers. The state is per-client and is    */
/* cleared on disconnect; surviving across reconnect would require the         */
/* broader session-state work (see #485/#489/#494).                            */
/*                                                                             */
/* The entire QoS 2 inbound state and PUBREL/PUBREC/PUBCOMP handling is        */
/* compiled out when WOLFMQTT_MAX_QOS < 2. Subscribe-grant capping and         */
/* inbound-publish QoS rejection cover the corresponding wire paths.           */
/* -------------------------------------------------------------------------- */

#if WOLFMQTT_MAX_QOS >= 2
/* Returns 1 if packet_id is currently awaiting PUBREL, 0 otherwise. */
static int BrokerInboundQos2_Contains(BrokerClient* bc, word16 packet_id)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerInboundQos2* cur;
#endif

    if (bc == NULL || packet_id == 0) {
        return 0;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_INBOUND_QOS2; i++) {
        if (bc->qos2_pending[i] == packet_id) {
            return 1;
        }
    }
#else
    cur = bc->qos2_pending;
    while (cur != NULL) {
        if (cur->packet_id == packet_id) {
            return 1;
        }
        cur = cur->next;
    }
#endif
    return 0;
}

/* Add packet_id to the awaiting-PUBREL set. Returns MQTT_CODE_SUCCESS on
 * success, MQTT_CODE_ERROR_OUT_OF_BUFFER if the per-client cap is reached,
 * or MQTT_CODE_ERROR_MEMORY if the underlying allocator fails. Idempotent:
 * a second add of an already-present packet_id is a no-op success. */
static int BrokerInboundQos2_Add(BrokerClient* bc, word16 packet_id)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerInboundQos2 *node;
#endif

    if (bc == NULL || packet_id == 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (BrokerInboundQos2_Contains(bc, packet_id)) {
        return MQTT_CODE_SUCCESS;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_INBOUND_QOS2; i++) {
        if (bc->qos2_pending[i] == 0) {
            bc->qos2_pending[i] = packet_id;
            return MQTT_CODE_SUCCESS;
        }
    }
    return MQTT_CODE_ERROR_OUT_OF_BUFFER;
#else
    /* Enforce the same per-client cap in dynamic-memory builds so a
     * misbehaving client cannot grow the list to ~65 535 entries. */
    if (bc->qos2_pending_count >= BROKER_MAX_INBOUND_QOS2) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    node = (BrokerInboundQos2*)WOLFMQTT_MALLOC(sizeof(*node));
    if (node == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    node->packet_id = packet_id;
    node->next = bc->qos2_pending;
    bc->qos2_pending = node;
    bc->qos2_pending_count++;
    return MQTT_CODE_SUCCESS;
#endif
}

/* Remove packet_id from the awaiting-PUBREL set. No-op if not present. */
static void BrokerInboundQos2_Remove(BrokerClient* bc, word16 packet_id)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerInboundQos2* prev = NULL;
    BrokerInboundQos2* cur;
#endif

    if (bc == NULL || packet_id == 0) {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_INBOUND_QOS2; i++) {
        if (bc->qos2_pending[i] == packet_id) {
            bc->qos2_pending[i] = 0;
            return;
        }
    }
#else
    cur = bc->qos2_pending;
    while (cur != NULL) {
        if (cur->packet_id == packet_id) {
            if (prev == NULL) {
                bc->qos2_pending = cur->next;
            }
            else {
                prev->next = cur->next;
            }
            WOLFMQTT_FREE(cur);
            if (bc->qos2_pending_count > 0) {
                bc->qos2_pending_count--;
            }
            else {
                /* This should never happen.
                 * Count should never be negative. */
                WBLOG_ERR(bc->broker,
                    "broker: qos2_pending_count underflow");
            }
            return;
        }
        prev = cur;
        cur = cur->next;
    }
#endif
}

/* Clear all entries (called on client free / disconnect). */
static void BrokerInboundQos2_Clear(BrokerClient* bc)
{
#ifndef WOLFMQTT_STATIC_MEMORY
    BrokerInboundQos2* cur;
#endif

    if (bc == NULL) {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    XMEMSET(bc->qos2_pending, 0, sizeof(bc->qos2_pending));
#else
    cur = bc->qos2_pending;
    while (cur != NULL) {
        BrokerInboundQos2* next = cur->next;
        WOLFMQTT_FREE(cur);
        cur = next;
    }
    bc->qos2_pending = NULL;
    bc->qos2_pending_count = 0;
#endif
}

/* Returns 1 if the client holds any inbound QoS2 dedup state. */
static int BrokerInboundQos2_HasPending(const BrokerClient* bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
    for (i = 0; i < BROKER_MAX_INBOUND_QOS2; i++) {
        if (bc->qos2_pending[i] != 0) {
            return 1;
        }
    }
    return 0;
#else
    return (bc->qos2_pending_count > 0);
#endif
}

/* Move the old client's inbound QoS2 dedup state to the new client on a live
 * same-ClientId takeover, but only if the old session survives: a v5 session
 * with Session Expiry 0 (or a v3.1.1 CleanSession=1 session) ends at takeover,
 * so its packet ids must not carry into the new session (they would suppress a
 * fresh QoS2 message as a duplicate). Returns 1 if state carried, so the caller
 * reports Session Present. The dropped case leaves old's state to be freed with
 * the old client. */
static int BrokerInboundQos2_Takeover(BrokerClient* new_bc, BrokerClient* old)
{
    int old_persists = (old->clean_session == 0);
#ifdef WOLFMQTT_V5
    if (old->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        old_persists = (old->session_expiry_sec != 0);
    }
#endif
    if (!old_persists || !BrokerInboundQos2_HasPending(old)) {
        return 0;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    XMEMCPY(new_bc->qos2_pending, old->qos2_pending,
        sizeof(new_bc->qos2_pending));
    XMEMSET(old->qos2_pending, 0, sizeof(old->qos2_pending));
#else
    new_bc->qos2_pending       = old->qos2_pending;
    new_bc->qos2_pending_count = old->qos2_pending_count;
    old->qos2_pending          = NULL;
    old->qos2_pending_count    = 0;
#endif
    return 1;
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* Preserve direct broker responses across a deferred transport write. */
static int BrokerClient_WriteDirect(BrokerClient* bc, int packet_len)
{
    int rc;

    if (bc == NULL || packet_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#ifndef WOLFMQTT_STATIC_MEMORY
    if (bc->direct_pending_len != 0 &&
            bc->direct_pending_len != packet_len) {
        return MQTT_CODE_ERROR_SYSTEM;
    }
#endif
    rc = MqttPacket_Write(&bc->client, bc->tx_buf, packet_len);
#ifndef WOLFMQTT_STATIC_MEMORY
    if (rc == MQTT_CODE_CONTINUE) {
        bc->direct_pending_len = packet_len;
    }
    else {
        bc->direct_pending_len = 0;
    }
#endif
    return rc;
}

/* Write a direct response and normalize the result for the dispatch loop:
 *   packet_len            - the whole frame is out.
 *   MQTT_CODE_CONTINUE    - a deferral, not a failure: the transport is still
 *                           draining the frame and BrokerClient_ResumeDirect
 *                           finishes it, so it is passed through untouched.
 *   MQTT_CODE_ERROR_NETWORK - the write failed, or stopped short with no way
 *                           to resume.
 * Mapping every result that cannot be resumed onto one code lets
 * BrokerRcIsFatal close the connection, which is what [MQTT-3.1.2-8] requires
 * so the Will is published. */
static int BrokerClient_WriteResp(BrokerClient* bc, int packet_len)
{
    int rc = BrokerClient_WriteDirect(bc, packet_len);

    if (rc == packet_len || rc == MQTT_CODE_CONTINUE) {
        return rc;
    }
    return MQTT_CODE_ERROR_NETWORK;
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* -------------------------------------------------------------------------- */
/* Per-subscriber outbound publish queue (dynamic memory only).
 *
 * Adds the message-shaping layer asked for in customer report #7 (ordered
 * delivery) and consumed later by report-#5 follow-up work and PR2's
 * offline queue. Fan-out enqueues; drain dispatches up to the inflight
 * cap. Drain is also called from PUBACK / PUBREC / PUBCOMP handlers and
 * once per select() tick so a slow subscriber that just opened a window
 * gets unblocked promptly.                                                  */
/* -------------------------------------------------------------------------- */

#ifdef WOLFMQTT_V5
/* Deep-copy props so they outlive rx_buf; free via BrokerProps_FreeClone,
 * not MqttProps_Free (this bypasses the shared fixed-size pool). */
static void BrokerProps_FreeClone(MqttProp* head);

/* Returns NULL on OOM (never a partial list): a truncated v5 property
 * list would go out on the wire silently short, so any allocation
 * failure frees what was built and fails the whole clone. */
static MqttProp* BrokerProps_Clone(const MqttProp* src)
{
    MqttProp* head = NULL;
    MqttProp* tail = NULL;

    for (; src != NULL; src = src->next) {
        MqttProp* dst = (MqttProp*)WOLFMQTT_MALLOC(sizeof(MqttProp));
        if (dst == NULL) {
            BrokerProps_FreeClone(head);
            return NULL;
        }
        XMEMSET(dst, 0, sizeof(*dst));
        dst->type = src->type;
        dst->data_byte = src->data_byte;
        dst->data_short = src->data_short;
        dst->data_int = src->data_int;
        dst->data_str.len = 0;
        dst->data_str.str = NULL;
        dst->data_str2.len = 0;
        dst->data_str2.str = NULL;
        dst->data_bin.len = 0;
        dst->data_bin.data = NULL;
        if (src->data_str.len > 0 && src->data_str.str != NULL) {
            dst->data_str.str = (char*)WOLFMQTT_MALLOC(src->data_str.len);
            if (dst->data_str.str == NULL) {
                BrokerProps_FreeClone(dst);
                BrokerProps_FreeClone(head);
                return NULL;
            }
            XMEMCPY(dst->data_str.str, src->data_str.str, src->data_str.len);
            dst->data_str.len = src->data_str.len;
        }
        if (src->data_str2.len > 0 && src->data_str2.str != NULL) {
            dst->data_str2.str = (char*)WOLFMQTT_MALLOC(src->data_str2.len);
            if (dst->data_str2.str == NULL) {
                BrokerProps_FreeClone(dst);
                BrokerProps_FreeClone(head);
                return NULL;
            }
            XMEMCPY(dst->data_str2.str, src->data_str2.str,
                src->data_str2.len);
            dst->data_str2.len = src->data_str2.len;
        }
        if (src->data_bin.len > 0 && src->data_bin.data != NULL) {
            dst->data_bin.data = (byte*)WOLFMQTT_MALLOC(src->data_bin.len);
            if (dst->data_bin.data == NULL) {
                BrokerProps_FreeClone(dst);
                BrokerProps_FreeClone(head);
                return NULL;
            }
            XMEMCPY(dst->data_bin.data, src->data_bin.data,
                src->data_bin.len);
            dst->data_bin.len = src->data_bin.len;
        }
        dst->next = NULL;
        if (tail == NULL) {
            head = dst;
        }
        else {
            tail->next = dst;
        }
        tail = dst;
    }
    return head;
}

/* Free a property list allocated by BrokerProps_Clone(). */
static void BrokerProps_FreeClone(MqttProp* head)
{
    while (head != NULL) {
        MqttProp* next = head->next;
        /* Cloned Correlation Data / User Properties / Content Type can carry
         * application secrets; scrub before free, matching the queue cleanup. */
        if (head->data_str.str != NULL) {
            BROKER_FORCE_ZERO(head->data_str.str, head->data_str.len);
            WOLFMQTT_FREE(head->data_str.str);
        }
        if (head->data_str2.str != NULL) {
            BROKER_FORCE_ZERO(head->data_str2.str, head->data_str2.len);
            WOLFMQTT_FREE(head->data_str2.str);
        }
        if (head->data_bin.data != NULL) {
            BROKER_FORCE_ZERO(head->data_bin.data, head->data_bin.len);
            WOLFMQTT_FREE(head->data_bin.data);
        }
        BROKER_FORCE_ZERO(head, sizeof(*head));
        WOLFMQTT_FREE(head);
        head = next;
    }
}

/* Encode e->props as PUBLISH Properties (no length prefix) into buf, or only
 * size them when buf is NULL. Returns the length or a negative error. */
WOLFMQTT_LOCAL int BrokerOutPub_EncodeProps(const BrokerOutPub* e, byte* buf)
{
    if (e == NULL) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }
    if (e->props == NULL) {
        return 0;
    }
    return MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, e->props, buf);
}

/* Decode PUBLISH Properties written by BrokerOutPub_EncodeProps into a
 * broker-owned list on e. The whole buffer must decode, and a Message Expiry
 * Interval must be present exactly when e->has_expiry is set, as
 * BrokerOutPub_Alloc records it. */
WOLFMQTT_LOCAL int BrokerOutPub_DecodeProps(BrokerOutPub* e, const byte* buf,
    word32 len)
{
    MqttProp* decoded = NULL;
    const MqttProp* prop;
    int rc;
    int expiry_found = 0;

    if (e == NULL || e->props != NULL || (buf == NULL && len > 0)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }
    if (len == 0) {
        return e->has_expiry ? MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA)
            : 0;
    }
    /* The broker's own property pool reference (MqttBroker_Init) covers
     * restore, which runs before any client exists. */
    rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &decoded, (byte*)buf,
        len, len);
    if (rc >= 0 && (word32)rc != len) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    if (rc >= 0) {
        for (prop = decoded; prop != NULL; prop = prop->next) {
            if (prop->type == MQTT_PROP_MSG_EXPIRY_INTERVAL) {
                expiry_found = 1;
                break;
            }
        }
        if (expiry_found != (e->has_expiry ? 1 : 0)) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    }
    if (rc >= 0) {
        /* The decoded list points into buf, so keep a deep copy. */
        e->props = BrokerProps_Clone(decoded);
        if (e->props == NULL) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MEMORY);
        }
    }
    if (decoded != NULL) {
        (void)MqttProps_Free(decoded);
    }
    return (rc < 0) ? rc : 0;
}
#endif /* WOLFMQTT_V5 */

/* MQTT 5.0 section 3.3.2.3.3: has the copy's Message Expiry Interval passed?
 * Time is in whole seconds, so an explicit zero interval has passed once a
 * second has: a copy whose delivery starts at once still goes out. A
 * non-zero interval has passed for certain only once the elapsed count
 * exceeds it, since enq_time is truncated to its second. */
static int BrokerOutPub_Expired(const BrokerOutPub* e,
    WOLFMQTT_BROKER_TIME_T now)
{
    WOLFMQTT_BROKER_TIME_T elapsed;

    if (!e->has_expiry || now < e->enq_time) {
        return 0;
    }
    elapsed = now - e->enq_time;
    if (e->expiry_sec == 0) {
        return (elapsed > 0) ? 1 : 0;
    }
    return (elapsed > e->expiry_sec) ? 1 : 0;
}

/* Free a single queue entry (topic, payload, props, the entry itself). */
static void BrokerOutPub_Free(BrokerOutPub* e)
{
    if (e == NULL) {
        return;
    }
    if (e->topic != NULL) {
        BROKER_FORCE_ZERO(e->topic, XSTRLEN(e->topic) + 1);
        WOLFMQTT_FREE(e->topic);
        e->topic = NULL;
    }
    if (e->payload != NULL) {
        BROKER_FORCE_ZERO(e->payload, e->payload_len);
        WOLFMQTT_FREE(e->payload);
        e->payload = NULL;
    }
#ifdef WOLFMQTT_V5
    if (e->props != NULL) {
        BrokerProps_FreeClone(e->props);
        e->props = NULL;
    }
#endif
    WOLFMQTT_FREE(e);
}

/* Returns 1 when the PUBLISH that BrokerClient_DrainOutQueue would encode for
 * topic, payload_len, qos and props, sent to a client at protocol_level, fits
 * a transmit buffer of tx_len bytes. The encoder clamps an oversized payload
 * to the buffer while the fixed header still declares all of it [MQTT 3.1.1
 * section 2.2.3], so such a message can never be delivered. */
static int BrokerOutPub_FitsTx(const char* topic, word32 payload_len,
    MqttQoS qos, byte protocol_level
#ifdef WOLFMQTT_V5
    , const MqttProp* props
#endif
    , int tx_len)
{
    word32 remain_len;
    int vbi_len;
#ifdef WOLFMQTT_V5
    int props_len;
#endif

    /* Topic Name (MQTT 3.1.1 section 3.3.2.1), Packet Identifier for QoS 1
     * and 2 (section 3.3.2.2), then the payload. */
    remain_len = MQTT_DATA_LEN_SIZE + (word32)XSTRLEN(topic) + payload_len;
    if (qos > MQTT_QOS_0) {
        remain_len += MQTT_DATA_LEN_SIZE;
    }
#ifdef WOLFMQTT_V5
    /* Property Length and Properties (MQTT 5.0 section 3.3.2.3). */
    if (protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        props_len = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH,
            (MqttProp*)props, NULL);
        if (props_len < 0) {
            return 0;
        }
        vbi_len = MqttEncode_Vbi(NULL, (word32)props_len);
        if (vbi_len < 0) {
            return 0;
        }
        remain_len += (word32)props_len + (word32)vbi_len;
    }
#else
    (void)protocol_level;
#endif
    vbi_len = MqttEncode_Vbi(NULL, remain_len);
    if (vbi_len < 0 || tx_len <= 0) {
        return 0;
    }
    /* Fixed header byte and Remaining Length (MQTT 3.1.1 section 2.2). */
    return (remain_len <= (word32)tx_len &&
            1 + (word32)vbi_len + remain_len <= (word32)tx_len) ? 1 : 0;
}

/* Allocate a new entry holding a deep copy of topic + payload (+ props if
 * src_props is non-NULL). Returns NULL on allocation failure (caller
 * decides whether that means drop or close). Fields are zero-initialized;
 * caller fills qos / packet_id / etc. and links into out_q. */
static BrokerOutPub* BrokerOutPub_Alloc(const char* topic,
    const byte* payload, word32 payload_len
#ifdef WOLFMQTT_V5
    , const MqttProp* src_props
#endif
    )
{
    BrokerOutPub* e;
    size_t topic_len;
#ifdef WOLFMQTT_V5
    const MqttProp* prop;
#endif

    if (topic == NULL) {
        return NULL;
    }
    topic_len = XSTRLEN(topic);

    e = (BrokerOutPub*)WOLFMQTT_MALLOC(sizeof(BrokerOutPub));
    if (e == NULL) {
        return NULL;
    }
    XMEMSET(e, 0, sizeof(*e));

    e->topic = (char*)WOLFMQTT_MALLOC(topic_len + 1);
    if (e->topic == NULL) {
        BrokerOutPub_Free(e);
        return NULL;
    }
    XMEMCPY(e->topic, topic, topic_len);
    e->topic[topic_len] = '\0';

    if (payload_len > 0 && payload != NULL) {
        e->payload = (byte*)WOLFMQTT_MALLOC(payload_len);
        if (e->payload == NULL) {
            BrokerOutPub_Free(e);
            return NULL;
        }
        XMEMCPY(e->payload, payload, payload_len);
        e->payload_len = payload_len;
    }
#ifdef WOLFMQTT_V5
    if (src_props != NULL) {
        e->props = BrokerProps_Clone(src_props);
        if (e->props == NULL) {
            /* Clone failed (OOM): drop the whole entry rather than
             * queue a PUBLISH silently missing its v5 properties. */
            BrokerOutPub_Free(e);
            return NULL;
        }
        /* MQTT 5.0 section 3.3.2.3.3: the copy expires this long after it
         * was queued. */
        for (prop = e->props; prop != NULL; prop = prop->next) {
            if (prop->type == MQTT_PROP_MSG_EXPIRY_INTERVAL) {
                e->has_expiry = 1;
                e->expiry_sec = prop->data_int;
                break;
            }
        }
    }
#endif
    e->enq_time = WOLFMQTT_BROKER_GET_TIME_S();
    return e;
}

/* Append e to the subscriber's out_q tail. Caller is responsible for
 * counting against any caps before allocation. */
static void BrokerClient_EnqueueOutPub(BrokerClient* bc, BrokerOutPub* e)
{
    if (bc == NULL || e == NULL) {
        return;
    }
    e->next = NULL;
    if (bc->out_q_tail == NULL) {
        bc->out_q_head = e;
        bc->out_q_tail = e;
    }
    else {
        bc->out_q_tail->next = e;
        bc->out_q_tail = e;
    }
    bc->out_q_count++;
}

/* Walk out_q and free every entry. Called from BrokerClient_Free. */
static void BrokerClient_FreeOutQueue(BrokerClient* bc)
{
    BrokerOutPub* cur;

    if (bc == NULL) {
        return;
    }
    cur = bc->out_q_head;
    while (cur != NULL) {
        BrokerOutPub* next = cur->next;
        BrokerOutPub_Free(cur);
        cur = next;
    }
    bc->out_q_head = NULL;
    bc->out_q_tail = NULL;
    bc->out_q_count = 0;
    bc->out_q_inflight = 0;
    bc->out_q_pending_len = 0;
}

/* Unlink cur (preceded by prev) from bc's out_q, drop any persisted copy and
 * free it. Returns the entry that followed cur. */
static BrokerOutPub* BrokerClient_OutQRemove(BrokerClient* bc,
    BrokerOutPub* prev, BrokerOutPub* cur)
{
    BrokerOutPub* next = cur->next;

    if (prev == NULL) {
        bc->out_q_head = next;
    }
    else {
        prev->next = next;
    }
    if (bc->out_q_tail == cur) {
        bc->out_q_tail = prev;
    }
    bc->out_q_count--;
#ifdef WOLFMQTT_BROKER_PERSIST
    /* If this entry was previously shadow-written (orphan path), drop the
     * disk record now so a future restart cannot replay it. Idempotent for
     * entries that were never persisted (QoS 0, or not-yet-orphaned). */
    if (cur->qos > MQTT_QOS_0 && BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_DelOutPub(bc->broker, bc->client_id,
            cur->packet_id);
    }
#endif
    BrokerOutPub_Free(cur);
    return next;
}

#ifndef WOLFMQTT_STATIC_MEMORY
static void BrokerOrphan_ReconcileSent(MqttBroker* broker,
    const char* client_id, BrokerOutPub* sent);
#endif

/* A write can service this client's close callback before returning - the
 * WebSocket transport runs lws_service inline - which hands the queue to the
 * Session carrier. The walked entries came from bc->out_q_head, so an empty
 * head while one is still held means the carrier owns them now. onWire says
 * whether any of this packet reached the subscriber, since the markers the
 * drain would have set below are skipped once the entry is gone. Returns
 * non-zero when the drain must stop and leave them to it. */
static int BrokerClient_OutQueueMoved(BrokerClient* bc, BrokerOutPub* sent,
    int onWire, int enc_len)
{
    if (bc->out_q_head != NULL) {
        return 0;
    }
#ifndef WOLFMQTT_STATIC_MEMORY
    if (onWire) {
        BrokerOrphan_ReconcileSent(bc->broker, bc->client_id, sent);
    }
#else
    (void)sent;
    (void)onWire;
#endif
    bc->out_q_pending_len = 0;
    BROKER_FORCE_ZERO(bc->tx_buf, enc_len);
    return 1;
}


/* Send as many QUEUED entries from out_q as the inflight cap allows.
 *
 * Ordering: walks from out_q_head, never reorders. Already-sent entries
 * (state != QUEUED) are stepped over - their PUBLISH already hit the
 * wire in publish order. The cap stops the drain at the first QUEUED
 * QoS>0 entry that would exceed BROKER_MAX_INFLIGHT_PER_SUB (or the v5
 * client's Receive Maximum, whichever is smaller). [MQTT-4.6.0-3] is
 * preserved: even a QUEUED QoS 0 behind a capped QoS>0 stays put. Returns the
 * number of completed writes, MQTT_CODE_CONTINUE for an in-progress write,
 * or a negative error for a terminal write failure. */
static int BrokerClient_DrainOutQueue(BrokerClient* bc)
{
    BrokerOutPub* cur;
    BrokerOutPub* prev;
    int effective_cap;
    int sent = 0;

    if (bc == NULL || bc->out_q_head == NULL ||
            bc->connack_pending_len != 0 || bc->direct_pending_len != 0) {
        return 0;
    }

    effective_cap = BROKER_MAX_INFLIGHT_PER_SUB;
    if (bc->client_receive_max != 0 &&
        (int)bc->client_receive_max < effective_cap) {
        effective_cap = (int)bc->client_receive_max;
    }

    prev = NULL;
    cur = bc->out_q_head;
    while (cur != NULL) {
        MqttPublish out_pub;
        int enc_rc;
        WOLFMQTT_BROKER_TIME_T now;
    #ifdef WOLFMQTT_V5
        MqttProp* prop;
    #endif

        if (cur->state != BROKER_OUTQ_QUEUED) {
#if WOLFMQTT_MAX_QOS >= 2
            /* A QoS 2 entry restored to PUBREL_SENT by BrokerOrphan_Reclaim
             * (retransmit_dup set) must have its PUBREL re-sent on session
             * resume per MQTT-4.4.0-1: the subscriber will not re-send
             * PUBREC, so without this the entry and its inflight slot stay
             * stuck forever. Re-send once, then keep awaiting PUBCOMP. */
            if (cur->state == BROKER_OUTQ_PUBREL_SENT && cur->retransmit_dup) {
                MqttPublishResp rel;
                int rel_rc;
                int wr_rc;
                XMEMSET(&rel, 0, sizeof(rel));
                rel.packet_id = cur->packet_id;
            #ifdef WOLFMQTT_V5
                rel.protocol_level = cur->protocol_level;
                rel.reason_code = MQTT_REASON_SUCCESS;
            #endif
                rel_rc = MqttEncode_PublishResp(bc->tx_buf,
                            BROKER_CLIENT_TX_SZ(bc),
                            MQTT_PACKET_TYPE_PUBLISH_REL, &rel);
                if (rel_rc > 0) {
                    if (bc->out_q_pending_len != 0 &&
                            bc->out_q_pending_len != rel_rc) {
                        return MQTT_CODE_ERROR_SYSTEM;
                    }
                    wr_rc = MqttPacket_Write(&bc->client, bc->tx_buf, rel_rc);
                    if (BrokerClient_OutQueueMoved(bc, cur,
                            wr_rc == rel_rc || bc->client.write.pos > 0,
                            rel_rc)) {
                        return sent;
                    }
                    if (wr_rc == MQTT_CODE_CONTINUE) {
                        bc->out_q_pending_len = rel_rc;
                        return wr_rc;
                    }
                    bc->out_q_pending_len = 0;
                    if (wr_rc != rel_rc) {
                        return (wr_rc < 0) ? wr_rc : MQTT_CODE_ERROR_NETWORK;
                    }
                    cur->retransmit_dup = 0;
                    sent++;
                    WBLOG_DBG(bc->broker,
                        "broker: drain re-send PUBREL sock=%d packet_id=%u",
                        (int)bc->sock, (unsigned)cur->packet_id);
                }
            }
#endif
            prev = cur;
            cur = cur->next;
            continue;
        }
        /* Expiry applies until onward delivery starts; a deferred write or a
         * DUP retransmission reuses the interval it was first sent with. */
        if (cur->has_expiry && bc->out_q_pending_len == 0 &&
                !cur->retransmit_dup && !cur->partial_send) {
            now = WOLFMQTT_BROKER_GET_TIME_S();
            if (BrokerOutPub_Expired(cur, now)) {
                /* [MQTT-3.3.2-5] Delete the expired copy */
                WBLOG_DBG(bc->broker,
                    "broker: drain dropped expired PUBLISH sock=%d topic=%s",
                    (int)bc->sock, BrokerLog_Sanitize(cur->topic));
                cur = BrokerClient_OutQRemove(bc, prev, cur);
                continue;
            }
            if (now > cur->enq_time) {
                /* Keep the same deadline, measured from now */
                cur->expiry_sec -= (word32)(now - cur->enq_time);
                cur->enq_time = now;
            }
        }
        if (cur->qos > MQTT_QOS_0 && bc->out_q_inflight >= effective_cap) {
            /* Cap reached. Stop here - cannot send anything behind it
             * either, because [MQTT-4.6.0-3] requires ordered delivery. */
            break;
        }

        XMEMSET(&out_pub, 0, sizeof(out_pub));
        out_pub.topic_name = cur->topic;
        out_pub.qos        = cur->qos;
        out_pub.packet_id  = cur->packet_id;
        out_pub.retain     = cur->retain;
        /* MQTT-4.4.0-1: DUP=1 on re-send of an unacked PUBLISH after
         * session resumption. Set by BrokerOrphan_Reclaim when an
         * entry was previously in PUBLISH_SENT and got reset to
         * QUEUED here for retransmit. */
        out_pub.duplicate  = cur->retransmit_dup;
        out_pub.buffer     = cur->payload;
        out_pub.total_len  = cur->payload_len;
    #ifdef WOLFMQTT_V5
        out_pub.protocol_level = cur->protocol_level;
        out_pub.props = cur->props;
        /* [MQTT-3.3.2-6] Send the interval remaining after the wait */
        for (prop = cur->props; prop != NULL; prop = prop->next) {
            if (prop->type == MQTT_PROP_MSG_EXPIRY_INTERVAL) {
                prop->data_int = cur->expiry_sec;
                break;
            }
        }
    #endif

        enc_rc = MqttEncode_Publish(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc),
                    &out_pub, 0);
        /* A payload clamped to tx_buf leaves Remaining Length declaring bytes
         * the frame does not carry [MQTT 3.1.1 section 2.2.3]. */
        if (enc_rc > 0 && out_pub.buffer_pos != cur->payload_len) {
            enc_rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
        }
        if (enc_rc <= 0) {
            if (bc->out_q_pending_len != 0) {
                return (enc_rc < 0) ? enc_rc : MQTT_CODE_ERROR_SYSTEM;
            }
            WBLOG_ERR(bc->broker,
                "broker: drain encode failed sock=%d topic=%s rc=%d",
                (int)bc->sock, BrokerLog_Sanitize(cur->topic), enc_rc);
            /* Encode length is unknown on failure, so scrub the whole buffer
             * in case a partial payload was written. */
            BROKER_FORCE_ZERO(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc));
            /* Drop just this entry and continue. Encoding failure for
             * a single message is not fatal to the connection. */
            cur = BrokerClient_OutQRemove(bc, prev, cur);
            continue;
        }
        if (bc->out_q_pending_len != 0 &&
                bc->out_q_pending_len != enc_rc) {
            return MQTT_CODE_ERROR_SYSTEM;
        }
        {
            int wr_rc;
            wr_rc = MqttPacket_Write(&bc->client, bc->tx_buf, enc_rc);
            if (BrokerClient_OutQueueMoved(bc, cur,
                    wr_rc == enc_rc || bc->client.write.pos > 0,
                    enc_rc)) {
                return sent;
            }
            /* Scrub the forwarded PUBLISH (which may carry a replayed will or
             * an application payload) once the buffer is idle. Skip only the
             * MQTT_CODE_CONTINUE case, where a non-blocking or TLS-async send
             * still references bc->tx_buf. */
            if (wr_rc == MQTT_CODE_CONTINUE) {
                bc->out_q_pending_len = enc_rc;
                if (cur->qos == MQTT_QOS_0 && bc->client.write.pos > 0) {
                    cur->partial_send = 1;
                }
                if (cur->qos > MQTT_QOS_0 && bc->client.write.pos > 0) {
                    /* This PUBLISH has been attempted on the current
                     * connection. If the partial write later fails and the
                     * Session is resumed, [MQTT-3.3.1-1] requires the retry
                     * to carry DUP=1 even though it never reached the
                     * PUBLISH_SENT acknowledgement state. */
                    cur->retransmit_dup = 1;
                }
                return wr_rc;
            }
            bc->out_q_pending_len = 0;
            BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
            if (wr_rc != enc_rc) {
                if (cur->qos == MQTT_QOS_0 && bc->client.write.pos > 0) {
                    cur->partial_send = 1;
                }
                /* Socket dropped (EPIPE/ECONNRESET/etc). Leave this
                 * entry in QUEUED state, do not advance, do not bump
                 * inflight. The broker's read path will detect the
                 * close on the next step and re-orphan the client;
                 * still-QUEUED entries follow the orphan and replay
                 * on the next reconnect. Subsequent writes on the
                 * same dead socket would just stack more errors, so
                 * stop the drain here. */
                WBLOG_ERR(bc->broker,
                    "broker: drain write failed sock=%d topic=%s rc=%d",
                    (int)bc->sock, BrokerLog_Sanitize(cur->topic), wr_rc);
                if (bc->client.write.pos > 0 && cur->qos > MQTT_QOS_0) {
                    /* Part of this PUBLISH did reach the subscriber before
                     * the error - a blocking write loop leaves write.pos at
                     * what it managed to send, and a resumed nonblocking
                     * write keeps its offset. The replay after session
                     * recovery is therefore a re-delivery attempt and
                     * [MQTT-3.3.1-1] requires it to carry DUP=1, the same
                     * as the MQTT_CODE_CONTINUE case above. */
                    cur->retransmit_dup = 1;
                }
                else if (bc->client.write.pos > 0 &&
                        wr_rc != MQTT_CODE_ERROR_TIMEOUT) {
                    /* MQTT 3.1.1 section 4.3.1: at QoS 0 "no retry is
                     * performed by the sender" and the message "arrives at the
                     * receiver either once or not at all". Bytes of this
                     * PUBLISH are already on the wire, so leaving the entry
                     * queued would let it follow the Session into an orphan
                     * and be sent a second time after reconnect. Section 4.1
                     * makes only QoS 0 messages *pending transmission*
                     * optional Session state, and this one is no longer
                     * pending - drop it.
                     *
                     * MQTT_CODE_ERROR_TIMEOUT is excluded because it is not a
                     * dead socket: BrokerPosix_Write returns it when select()
                     * merely times out. Dropping the entry there would clear
                     * client.write.pos, so a caller that keeps the connection
                     * (the fan-out drains discard this return value) would
                     * write the next queued PUBLISH straight behind the
                     * truncated prefix and the subscriber would parse its head
                     * as the previous packet's payload. The entry stays queued
                     * and the drain resumes from write.pos instead. The main
                     * loop still tears the connection down on this result, and
                     * the orphan hand-off then drops the half-sent QoS 0 entry
                     * for the same section 4.3.1 reason. */
                    BrokerOutPub* free_me = cur;

                    if (prev == NULL) {
                        bc->out_q_head = cur->next;
                    }
                    else {
                        prev->next = cur->next;
                    }
                    if (bc->out_q_tail == cur) {
                        bc->out_q_tail = prev;
                    }
                    bc->out_q_count--;
                    BrokerOutPub_Free(free_me);
                    /* MqttSocket_Write resumes a partial send at
                     * client.write.pos inside the caller's buffer and only
                     * clears it after a completed write. The entry those bytes
                     * belonged to is gone, so leaving the offset set would make
                     * the next queued PUBLISH start mid-buffer and go out
                     * truncated. */
                    bc->client.write.pos = 0;
                    bc->client.write.len = 0;
                }
                return (wr_rc < 0) ? wr_rc : MQTT_CODE_ERROR_NETWORK;
            }
        }
        WBLOG_DBG(bc->broker,
            "broker: drain send sock=%d topic=%s qos=%d packet_id=%u dup=%d",
            (int)bc->sock, BrokerLog_Sanitize(cur->topic), (int)cur->qos,
            (unsigned)cur->packet_id, (int)cur->retransmit_dup);
        cur->retransmit_dup = 0;
        sent++;

        if (cur->qos == MQTT_QOS_0) {
            BrokerOutPub* free_me = cur;
            if (prev == NULL) {
                bc->out_q_head = cur->next;
            }
            else {
                prev->next = cur->next;
            }
            if (bc->out_q_tail == cur) {
                bc->out_q_tail = prev;
            }
            bc->out_q_count--;
            cur = cur->next;
            BrokerOutPub_Free(free_me);
            /* prev unchanged */
        }
        else {
            cur->state = BROKER_OUTQ_PUBLISH_SENT;
            bc->out_q_inflight++;
            prev = cur;
            cur = cur->next;
        }
    }
    return sent;
}

/* Locate the queue entry that matches packet_id and is awaiting an ack
 * in the given expected_state. Returns NULL if no match (e.g., spurious
 * ack, or our state has already moved on). On match returns the entry
 * (still linked) and sets *out_prev to the predecessor (or NULL when
 * the match is at head) so the caller can unlink in O(1). */
static BrokerOutPub* BrokerClient_FindOutPub(BrokerClient* bc,
    word16 packet_id, byte expected_state, BrokerOutPub** out_prev)
{
    BrokerOutPub* prev = NULL;
    BrokerOutPub* cur;

    if (bc == NULL || packet_id == 0) {
        return NULL;
    }
    cur = bc->out_q_head;
    while (cur != NULL) {
        if (cur->packet_id == packet_id && cur->state == expected_state) {
            if (out_prev != NULL) {
                *out_prev = prev;
            }
            return cur;
        }
        prev = cur;
        cur = cur->next;
    }
    return NULL;
}

/* Unlink and free the entry; decrement inflight if it was counted. */
static void BrokerClient_UnlinkOutPub(BrokerClient* bc, BrokerOutPub* prev,
    BrokerOutPub* e)
{
    if (bc == NULL || e == NULL) {
        return;
    }
    if (prev == NULL) {
        bc->out_q_head = e->next;
    }
    else {
        prev->next = e->next;
    }
    if (bc->out_q_tail == e) {
        bc->out_q_tail = prev;
    }
    bc->out_q_count--;
    if (e->state == BROKER_OUTQ_PUBLISH_SENT ||
        e->state == BROKER_OUTQ_PUBREL_SENT) {
        if (bc->out_q_inflight > 0) {
            bc->out_q_inflight--;
        }
    }
    BrokerOutPub_Free(e);
}

/* PUBACK from subscriber - completes a QoS 1 delivery. */
static void BrokerClient_OnPubAck(BrokerClient* bc, word16 packet_id)
{
    BrokerOutPub* prev = NULL;
    BrokerOutPub* e;

    if (bc == NULL) {
        return;
    }
    e = BrokerClient_FindOutPub(bc, packet_id, BROKER_OUTQ_PUBLISH_SENT,
            &prev);
    if (e == NULL) {
        WBLOG_DBG(bc->broker,
            "broker: spurious PUBACK sock=%d packet_id=%u",
            (int)bc->sock, (unsigned)packet_id);
        return;
    }
    /* A PUBACK completes only a QoS 1 exchange. Leave a QoS 2 entry awaiting
     * its PUBREC so the identifier is not released early [MQTT-2.3.1-3]. */
    if (e->qos != MQTT_QOS_1) {
        WBLOG_DBG(bc->broker,
            "broker: PUBACK for QoS %d PUBLISH sock=%d packet_id=%u",
            (int)e->qos, (int)bc->sock, (unsigned)packet_id);
        return;
    }
    BrokerClient_UnlinkOutPub(bc, prev, e);
#ifdef WOLFMQTT_BROKER_PERSIST
    /* Defense in depth: in normal flow the orphan-reclaim path already
     * wiped this client's disk records, but if the entry was ever
     * shadow-written (e.g., a previous orphan cycle) make sure the
     * on-disk record is gone so a crash before the next reclaim cannot
     * cause duplicate redelivery. Idempotent on a missing key. */
    if (BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_DelOutPub(bc->broker, bc->client_id, packet_id);
    }
#endif
    BrokerClient_DrainOutQueue(bc);
}

#if WOLFMQTT_MAX_QOS >= 2
/* PUBREC from subscriber - advance the QoS 2 entry to PUBREL_SENT.
 * Returns 1 if a matching QoS 2 entry in PUBLISH_SENT state was advanced;
 * 0 if no entry matches (spurious PUBREC), in which case the caller still
 * answers with PUBREL; -1 if the matching entry is a QoS 1 delivery (a
 * Protocol Error), in which case the caller sends no PUBREL and treats it
 * as fatal. */
static int BrokerClient_OnPubRec(BrokerClient* bc, word16 packet_id)
{
    BrokerOutPub* prev = NULL;
    BrokerOutPub* e;

    if (bc == NULL) {
        return 0;
    }
    e = BrokerClient_FindOutPub(bc, packet_id, BROKER_OUTQ_PUBLISH_SENT,
            &prev);
    if (e == NULL) {
        WBLOG_DBG(bc->broker,
            "broker: spurious PUBREC sock=%d packet_id=%u",
            (int)bc->sock, (unsigned)packet_id);
        return 0;
    }
    /* A PUBREC belongs only to a QoS 2 exchange. One arriving for a QoS 1
     * PUBLISH is a peer protocol error: leave the entry awaiting its PUBACK
     * and tell the caller not to answer with a PUBREL the flow cannot back. */
    if (e->qos != MQTT_QOS_2) {
        WBLOG_DBG(bc->broker,
            "broker: PUBREC for QoS %d PUBLISH sock=%d packet_id=%u",
            (int)e->qos, (int)bc->sock, (unsigned)packet_id);
        return -1;
    }
    e->state = BROKER_OUTQ_PUBREL_SENT;
    /* Inflight stays counted - the delivery is still outstanding until
     * PUBCOMP returns. */
    return 1;
}

#ifdef WOLFMQTT_V5
/* A v5 PUBREC with an error Reason Code completes the QoS 2 exchange; the
 * sender MUST NOT follow it with PUBREL (MQTT 5.0 section 4.3.3). */
static void BrokerClient_OnPubReject(BrokerClient* bc, word16 packet_id)
{
    BrokerOutPub* prev = NULL;
    BrokerOutPub* e;

    if (bc == NULL) {
        return;
    }
    e = BrokerClient_FindOutPub(bc, packet_id,
        BROKER_OUTQ_PUBLISH_SENT, &prev);
    if (e == NULL || e->qos != MQTT_QOS_2) {
        return;
    }
    BrokerClient_UnlinkOutPub(bc, prev, e);
#ifdef WOLFMQTT_BROKER_PERSIST
    if (BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_DelOutPub(bc->broker, bc->client_id, packet_id);
    }
#endif
    BrokerClient_DrainOutQueue(bc);
}
#endif

/* PUBCOMP from subscriber - completes a QoS 2 delivery. */
static void BrokerClient_OnPubComp(BrokerClient* bc, word16 packet_id)
{
    BrokerOutPub* prev = NULL;
    BrokerOutPub* e;

    if (bc == NULL) {
        return;
    }
    e = BrokerClient_FindOutPub(bc, packet_id, BROKER_OUTQ_PUBREL_SENT,
            &prev);
    if (e == NULL) {
        WBLOG_DBG(bc->broker,
            "broker: spurious PUBCOMP sock=%d packet_id=%u",
            (int)bc->sock, (unsigned)packet_id);
        return;
    }
    BrokerClient_UnlinkOutPub(bc, prev, e);
#ifdef WOLFMQTT_BROKER_PERSIST
    /* See BrokerClient_OnPubAck: defense-in-depth disk record purge. */
    if (BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_DelOutPub(bc->broker, bc->client_id, packet_id);
    }
#endif
    BrokerClient_DrainOutQueue(bc);
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */
#endif /* !WOLFMQTT_STATIC_MEMORY */

#if defined(WOLFMQTT_BROKER_WILL) && defined(WOLFMQTT_V5) && \
    !defined(WOLFMQTT_STATIC_MEMORY)
/* Release a pending-Will record reserved at CONNECT and not used. */
static void BrokerClient_FreeWillRsv(BrokerClient* bc)
{
    if (bc->will_rsv != NULL) {
        if (bc->will_rsv->client_id != NULL) {
            WOLFMQTT_FREE(bc->will_rsv->client_id);
        }
        WOLFMQTT_FREE(bc->will_rsv);
        bc->will_rsv = NULL;
    }
}
#endif

static void BrokerClient_Free(BrokerClient* bc)
{
    if (bc == NULL) {
        return;
    }
#if WOLFMQTT_MAX_QOS >= 2
    BrokerInboundQos2_Clear(bc);
#endif
#ifndef WOLFMQTT_STATIC_MEMORY
    BrokerClient_FreeOutQueue(bc);
#endif

#ifdef ENABLE_MQTT_WEBSOCKET
    if (bc->ws_ctx != NULL) {
        (void)BrokerWsNetDisconnect(bc);
    }
#endif
#ifdef ENABLE_MQTT_TLS
    if (bc->client.tls.ssl != NULL) {
        /* Send close_notify before closing the socket, because
         * wolfSSL_shutdown uses I/O callbacks that need a valid fd */
        if (bc->tls_handshake_done) {
            wolfSSL_shutdown(bc->client.tls.ssl);
        }
        wolfSSL_free(bc->client.tls.ssl);
        bc->client.tls.ssl = NULL;
    }
#endif
    /* Always attempt the socket close; BrokerNetDisconnect is internally
     * guarded on sock != BROKER_SOCKET_INVALID, so it is a no-op for the
     * WebSocket clients that never own a real descriptor. */
    (void)BrokerNetDisconnect(bc);
    MqttClient_DeInit(&bc->client);
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(bc, sizeof(*bc));
    /* in_use is now 0 after zeroization */
#else
    if (bc->client_id) {
        WOLFMQTT_FREE(bc->client_id);
    }
#ifdef WOLFMQTT_BROKER_AUTH
    if (bc->username) {
        BROKER_FORCE_ZERO(bc->username, XSTRLEN(bc->username) + 1);
        WOLFMQTT_FREE(bc->username);
    }
    if (bc->password) {
        /* Wipe the full stored binary length plus the trailing NUL byte
         * appended by BrokerStore_String. password_len reflects the actual
         * decoded length, since [MQTT-3.1.3.5] Password may contain 0x00. */
        BROKER_FORCE_ZERO(bc->password, (size_t)bc->password_len + 1);
        WOLFMQTT_FREE(bc->password);
    }
#endif
#ifdef WOLFMQTT_BROKER_WILL
    if (bc->will_topic) {
        BROKER_FORCE_ZERO(bc->will_topic, XSTRLEN(bc->will_topic) + 1);
        WOLFMQTT_FREE(bc->will_topic);
    }
    if (bc->will_payload) {
        BROKER_FORCE_ZERO(bc->will_payload, bc->will_payload_len);
        WOLFMQTT_FREE(bc->will_payload);
    }
#ifdef WOLFMQTT_V5
    if (bc->will_props) {
        BROKER_FORCE_ZERO(bc->will_props, bc->will_props_len);
        WOLFMQTT_FREE(bc->will_props);
    }
    BrokerClient_FreeWillRsv(bc);
#endif
#endif
    if (bc->tx_buf) {
        BROKER_FORCE_ZERO(bc->tx_buf, bc->tx_buf_len);
        WOLFMQTT_FREE(bc->tx_buf);
    }
    if (bc->rx_buf) {
        BROKER_FORCE_ZERO(bc->rx_buf, bc->rx_buf_len);
        WOLFMQTT_FREE(bc->rx_buf);
    }
    WOLFMQTT_FREE(bc);
#endif
}

static BrokerClient* BrokerClient_Add(MqttBroker* broker,
    BROKER_SOCKET_T sock, int is_tls)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#endif
    BrokerClient* bc = NULL;
    int rc = MQTT_CODE_SUCCESS;

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
        if (!broker->clients[i].in_use) {
            bc = &broker->clients[i];
            break;
        }
    }
    if (bc == NULL) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        XMEMSET(bc, 0, sizeof(*bc));
        bc->in_use = 1;
    }
#else
    if (BrokerClient_AtCapacity(broker)) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        bc = (BrokerClient*)WOLFMQTT_MALLOC(sizeof(BrokerClient));
        if (bc == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
    if (rc == MQTT_CODE_SUCCESS) {
        XMEMSET(bc, 0, sizeof(*bc));
        bc->tx_buf_len = BROKER_TX_BUF_SZ;
        bc->rx_buf_len = BROKER_RX_BUF_SZ;
        bc->tx_buf = (byte*)WOLFMQTT_MALLOC(bc->tx_buf_len);
        bc->rx_buf = (byte*)WOLFMQTT_MALLOC(bc->rx_buf_len);
        if (bc->tx_buf == NULL || bc->rx_buf == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
#endif

    if (rc == MQTT_CODE_SUCCESS) {
        bc->sock = sock;
        bc->broker = broker;
        bc->protocol_level = 0;
        bc->keep_alive_sec = 0;
        bc->last_rx = WOLFMQTT_BROKER_GET_TIME_S();

        bc->net.context = bc;
        bc->net.connect = BrokerNetConnect;
        bc->net.read = BrokerNetRead;
        bc->net.write = BrokerNetWrite;
        bc->net.disconnect = BrokerNetDisconnect;

        rc = MqttClient_Init(&bc->client, &bc->net, NULL,
                bc->tx_buf, BROKER_CLIENT_TX_SZ(bc),
                bc->rx_buf, BROKER_CLIENT_RX_SZ(bc), BROKER_TIMEOUT_MS);
        if (rc != MQTT_CODE_SUCCESS) {
            WBLOG_ERR(broker, "broker: client init failed rc=%d", rc);
        }
    }

#ifdef ENABLE_MQTT_TLS
    if (rc == MQTT_CODE_SUCCESS) {
        if (is_tls && broker->tls_ctx) {
            bc->client.tls.ssl = wolfSSL_new(broker->tls_ctx);
            if (bc->client.tls.ssl == NULL) {
                WBLOG_ERR(broker, "broker: wolfSSL_new failed sock=%d", (int)sock);
                rc = MQTT_CODE_ERROR_MEMORY;
            }
            else {
                wolfSSL_SetIOReadCtx(bc->client.tls.ssl, &bc->client);
                wolfSSL_SetIOWriteCtx(bc->client.tls.ssl, &bc->client);
                MqttClient_Flags(&bc->client, 0, MQTT_CLIENT_FLAG_IS_TLS);
                bc->tls_handshake_done = 0;
            }
        }
        else if (is_tls) {
            WBLOG_ERR(broker, "broker: TLS ctx not set, rejecting sock=%d",
                (int)sock);
            rc = MQTT_CODE_ERROR_BAD_ARG;
        }
        else {
            bc->tls_handshake_done = 1;
        }
    }
#else
    (void)is_tls;
#endif

    if (rc == MQTT_CODE_SUCCESS) {
#ifndef WOLFMQTT_STATIC_MEMORY
        /* Prepend to linked list */
        bc->next = broker->clients;
        broker->clients = bc;
        broker->clients_gen++;
#endif
    }
    else if (bc != NULL) {
        /* The caller closes the rejected socket */
        bc->sock = BROKER_SOCKET_INVALID;
        BrokerClient_Free(bc);
        bc = NULL;
    }

    return bc;
}

static void BrokerClient_Remove(MqttBroker* broker, BrokerClient* bc)
{
#ifndef WOLFMQTT_STATIC_MEMORY
    BrokerClient* cur;
    BrokerClient* prev = NULL;
    int found = 0;
#endif

    if (broker == NULL || bc == NULL) {
        return;
    }

#ifndef WOLFMQTT_STATIC_MEMORY
    cur = broker->clients;
    while (cur) {
        if (cur == bc) {
            if (prev) {
                prev->next = cur->next;
            }
            else {
                broker->clients = cur->next;
            }
            found = 1;
            break;
        }
        prev = cur;
        cur = cur->next;
    }
    /* Only free when bc was actually unlinked. A re-entrant close callback
     * (e.g. WebSocket LWS_CALLBACK_CLOSED during a takeover fan-out) can have
     * already removed and freed bc; freeing again here would double-free. */
    if (found) {
        broker->clients_gen++;
        BrokerClient_Free(bc);
    }
#else
    BrokerClient_Free(bc);
#endif
}

/* -------------------------------------------------------------------------- */
/* Subscription management                                                     */
/* -------------------------------------------------------------------------- */

/* Orphan subscriptions for session persistence (clean_session=0).
 * Sets client pointer to NULL but keeps the subscription for reconnect. */
#ifdef WOLFMQTT_STATIC_MEMORY
/* -------------------------------------------------------------------------- */
/* Static-memory orphan session pool.                                         */
/*                                                                            */
/* Static builds cannot transfer a heap queue out of BrokerClient. Keep a    */
/* bounded, broker-owned copy instead so a disconnected persistent session   */
/* retains QoS 1/2 publications until it reconnects.                          */
/* -------------------------------------------------------------------------- */

static BrokerStaticOrphanSession* BrokerStaticOrphan_Find(MqttBroker* broker,
    const char* client_id)
{
    int i;

    if (broker == NULL || !BROKER_STR_VALID(client_id)) {
        return NULL;
    }
    for (i = 0; i < BROKER_MAX_STATIC_ORPHAN_SESSIONS; i++) {
        BrokerStaticOrphanSession* orphan = &broker->static_orphans[i];
        if (orphan->in_use && XSTRCMP(orphan->client_id, client_id) == 0) {
            return orphan;
        }
    }
    return NULL;
}

static void BrokerStaticOrphan_Clear(BrokerStaticOrphanSession* orphan)
{
    if (orphan != NULL) {
        BROKER_FORCE_ZERO(orphan, sizeof(*orphan));
    }
}

WOLFMQTT_LOCAL void BrokerStaticOrphan_DropFull(MqttBroker* broker,
    BrokerStaticOrphanSession* orphan)
{
    if (broker == NULL || orphan == NULL || !orphan->in_use) {
        return;
    }
    BrokerSubs_RemoveByClientId(broker, orphan->client_id);
#ifdef WOLFMQTT_BROKER_PERSIST
    (void)BrokerPersist_DelSubs(broker, orphan->client_id);
    (void)BrokerPersist_DelSession(broker, orphan->client_id);
    (void)BrokerPersist_DelOutQueue(broker, orphan->client_id);
#endif
    BrokerStaticOrphan_Clear(orphan);
}

static void BrokerStaticOrphan_RemoveAt(BrokerStaticOrphanSession* orphan,
    int index)
{
    int i;

    if (orphan == NULL || index < 0 || index >= orphan->out_q_count) {
        return;
    }
    for (i = index; i + 1 < orphan->out_q_count; i++) {
        orphan->out_q[i] = orphan->out_q[i + 1];
    }
    orphan->out_q_count--;
    BROKER_FORCE_ZERO(&orphan->out_q[orphan->out_q_count],
        sizeof(orphan->out_q[0]));
}

/* MQTT 5.0 section 3.3.2.3.3: has an unsent copy's Message Expiry Interval
 * passed? Same rule as BrokerOutPub_Expired: time is in whole seconds, so an
 * explicit zero interval has passed only once a second has. */
static int BrokerStaticOutPub_Expired(const BrokerStaticOutPub* entry,
    WOLFMQTT_BROKER_TIME_T now)
{
    WOLFMQTT_BROKER_TIME_T elapsed;

    if (entry->was_sent || !entry->has_expiry || now < entry->enq_time) {
        return 0;
    }
    elapsed = now - entry->enq_time;
    if (entry->expiry_sec == 0) {
        return (elapsed > 0) ? 1 : 0;
    }
    return (elapsed > entry->expiry_sec) ? 1 : 0;
}

static void BrokerStaticOrphan_RemoveExpiredQueued(
    BrokerStaticOrphanSession* orphan, WOLFMQTT_BROKER_TIME_T now)
{
    int i = 0;

    if (orphan == NULL) {
        return;
    }
    while (i < orphan->out_q_count) {
        BrokerStaticOutPub* entry = &orphan->out_q[i];
        if (entry->state == BROKER_OUTQ_QUEUED &&
                BrokerStaticOutPub_Expired(entry, now)) {
            BrokerStaticOrphan_RemoveAt(orphan, i);
        }
        else {
            i++;
        }
    }
}

#if WOLFMQTT_MAX_QOS >= 2
static void BrokerStaticOrphan_SaveInboundQos2(
    BrokerStaticOrphanSession* orphan, BrokerClient* bc)
{
    if (orphan != NULL && bc != NULL &&
            BrokerInboundQos2_HasPending(bc)) {
        XMEMCPY(orphan->qos2_pending, bc->qos2_pending,
            sizeof(orphan->qos2_pending));
        XMEMSET(bc->qos2_pending, 0, sizeof(bc->qos2_pending));
    }
}

static void BrokerStaticOrphan_ReclaimInboundQos2(
    BrokerStaticOrphanSession* orphan, BrokerClient* bc)
{
    int i;

    if (orphan != NULL && bc != NULL) {
        for (i = 0; i < BROKER_MAX_INBOUND_QOS2; i++) {
            if (orphan->qos2_pending[i] != 0 &&
                    BrokerInboundQos2_Add(bc,
                        orphan->qos2_pending[i]) == MQTT_CODE_SUCCESS) {
                orphan->qos2_pending[i] = 0;
            }
        }
    }
}
#endif

static void BrokerStaticOrphan_ResetDelivery(
    BrokerStaticOrphanSession* orphan)
{
    int i;

    if (orphan == NULL) {
        return;
    }
    orphan->out_q_inflight = 0;
    for (i = 0; i < orphan->out_q_count; i++) {
        if (orphan->out_q[i].state == BROKER_OUTQ_PUBLISH_SENT) {
            /* Unacknowledged PUBLISH: re-send from QUEUED with DUP=1. */
            orphan->out_q[i].state = BROKER_OUTQ_QUEUED;
            orphan->out_q[i].duplicate = 1;
        }
        else if (orphan->out_q[i].state == BROKER_OUTQ_PUBREL_SENT) {
            /* PUBREL sent, awaiting PUBCOMP. Keep the handshake stage and
             * re-send PUBREL, not PUBLISH, so a completed QoS 2 delivery is
             * not repeated as a new message [MQTT-4.4.0-1]. */
            orphan->out_q[i].duplicate = 1;
            orphan->out_q_inflight++;
        }
    }
}

static int BrokerStaticOrphan_IsExpired(BrokerStaticOrphanSession* orphan,
    WOLFMQTT_BROKER_TIME_T now)
{
    if (orphan == NULL || !orphan->in_use) {
        return 0;
    }
    /* [MQTT-3.1.2-23] Whole-second clock: an interval has passed for certain
     * only one tick after it would by the clock, so compare with >. A zero
     * interval ends the Session at once. */
    return orphan->session_expiry_sec != 0xFFFFFFFFu &&
        now >= orphan->orphan_since &&
        (orphan->session_expiry_sec == 0 ||
         now - orphan->orphan_since > orphan->session_expiry_sec);
}

static int BrokerStaticOrphan_HasLiveClient(MqttBroker* broker,
    const char* client_id)
{
    int i;

    if (broker == NULL || !BROKER_STR_VALID(client_id)) {
        return 0;
    }
    for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
        BrokerClient* bc = &broker->clients[i];
        if (bc->in_use && bc->connected &&
                BROKER_STR_VALID(bc->client_id) &&
                XSTRCMP(bc->client_id, client_id) == 0) {
            return 1;
        }
    }
    return 0;
}

static void BrokerStaticOrphan_Sweep(MqttBroker* broker,
    WOLFMQTT_BROKER_TIME_T now)
{
    int i;

    for (i = 0; i < BROKER_MAX_STATIC_ORPHAN_SESSIONS; i++) {
        BrokerStaticOrphanSession* orphan = &broker->static_orphans[i];
        BrokerStaticOrphan_RemoveExpiredQueued(orphan, now);
        if (BrokerStaticOrphan_IsExpired(orphan, now)) {
            /* A carrier can survive reconnect while a nonblocking write is
             * pending. The session is live again in that state; expiry only
             * applies while it is disconnected. */
            if (BrokerStaticOrphan_HasLiveClient(broker, orphan->client_id)) {
                continue;
            }
            BrokerStaticOrphan_DropFull(broker, orphan);
        }
    }
}

static BrokerStaticOrphanSession* BrokerStaticOrphan_Take(MqttBroker* broker,
    BrokerClient* bc, int* reused)
{
    int i;
    WOLFMQTT_BROKER_TIME_T now;
    BrokerStaticOrphanSession* free_slot = NULL;

    if (reused != NULL) {
        *reused = 0;
    }
    if (broker == NULL || bc == NULL ||
            !BROKER_STR_VALID(bc->client_id)) {
        return NULL;
    }

    now = WOLFMQTT_BROKER_GET_TIME_S();
    BrokerStaticOrphan_Sweep(broker, now);
    free_slot = BrokerStaticOrphan_Find(broker, bc->client_id);
    if (free_slot != NULL && reused != NULL) {
        /* Report reuse only after the expiry sweep. CONNECT uses this result
         * for Session Present [MQTT-3.2.2-2]. */
        *reused = 1;
    }
    if (free_slot == NULL) {
        for (i = 0; i < BROKER_MAX_STATIC_ORPHAN_SESSIONS; i++) {
            if (!broker->static_orphans[i].in_use) {
                free_slot = &broker->static_orphans[i];
                break;
            }
        }
    }
    if (free_slot == NULL) {
        return NULL;
    }

    /* Preserve a queue when a duplicate close notification reaches this path. */
    if (!free_slot->in_use) {
        XMEMSET(free_slot, 0, sizeof(*free_slot));
        free_slot->in_use = 1;
        BROKER_STORE_STR(free_slot->client_id, bc->client_id,
            XSTRLEN(bc->client_id), BROKER_MAX_CLIENT_ID_LEN);
    }
    else {
        /* Delivery state belongs to the old socket. Replay any PUBLISH that
         * was written but not acknowledged after the next reconnect. */
        BrokerStaticOrphan_ResetDelivery(free_slot);
    }
    free_slot->protocol_level = bc->protocol_level;
    free_slot->session_expiry_sec = bc->session_expiry_sec;
    free_slot->orphan_since = now;
    return free_slot;
}

/* Copy one QoS 1/2 delivery into a fixed queue entry: topic, the encoded
 * Properties followed by the payload, and the Message Expiry Interval so it
 * can be reduced by the time the entry waits [MQTT-3.3.2-6]. The packet
 * identifier is left to the caller. */
static int BrokerStaticOutPub_Fill(BrokerStaticOutPub* entry,
    const char* topic, const byte* payload, word32 payload_len, MqttQoS qos,
    byte retain
#ifdef WOLFMQTT_V5
    , MqttProp* props
#endif
    , WOLFMQTT_BROKER_TIME_T now)
{
    size_t topic_len;
    word32 wire_len;
#ifdef WOLFMQTT_V5
    int rc;
    int prop_len = 0;
    MqttProp* prop;
#endif

    topic_len = BROKER_STR_VALID(topic) ? XSTRLEN(topic) : 0;
    if (entry == NULL || topic_len == 0 || qos == MQTT_QOS_0 ||
            topic_len >= BROKER_MAX_TOPIC_LEN ||
            (payload_len > 0 && payload == NULL)) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#ifdef WOLFMQTT_V5
    if (props != NULL) {
        prop_len = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, props, NULL);
        if (prop_len < 0) {
            return prop_len;
        }
    }
    if ((word32)prop_len + payload_len >
            BROKER_MAX_STATIC_OFFLINE_DATA_LEN) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
#else
    if (payload_len > BROKER_MAX_STATIC_OFFLINE_DATA_LEN) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
#endif

    /* Reserve the maximum fixed header and property-length VBI so a stored
     * entry always fits when re-encoded for a v5 subscriber. */
    wire_len = 1 + MQTT_PACKET_MAX_LEN_BYTES + MQTT_DATA_LEN_SIZE +
        (word32)topic_len + MQTT_DATA_LEN_SIZE +
#ifdef WOLFMQTT_V5
        MQTT_PACKET_MAX_LEN_BYTES + (word32)prop_len +
#endif
        payload_len;
    if (wire_len > BROKER_TX_BUF_SZ) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }

    XMEMSET(entry, 0, sizeof(*entry));
    XMEMCPY(entry->topic, topic, topic_len + 1);
#ifdef WOLFMQTT_V5
    if (prop_len > 0) {
        rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, props, entry->data);
        if (rc != prop_len) {
            BROKER_FORCE_ZERO(entry, sizeof(*entry));
            return (rc < 0) ? rc : MQTT_CODE_ERROR_PROPERTY;
        }
        entry->prop_len = (word32)prop_len;
    }
    for (prop = props; prop != NULL; prop = prop->next) {
        if (prop->type == MQTT_PROP_MSG_EXPIRY_INTERVAL) {
            entry->has_expiry = 1;
            entry->expiry_sec = prop->data_int;
            break;
        }
    }
#endif
    if (payload_len > 0) {
#ifdef WOLFMQTT_V5
        XMEMCPY(&entry->data[entry->prop_len], payload, payload_len);
#else
        XMEMCPY(entry->data, payload, payload_len);
#endif
    }
    entry->payload_len = payload_len;
    entry->qos = qos;
    entry->retain = retain;
    entry->enq_time = now;
    return MQTT_CODE_SUCCESS;
}

static int BrokerStaticOrphan_Enqueue(MqttBroker* broker,
    BrokerStaticOrphanSession* orphan, const char* topic, const byte* payload,
    word32 payload_len, MqttQoS qos, byte retain, word16 packet_id
#ifdef WOLFMQTT_V5
    , MqttProp* props
#endif
    )
{
    BrokerStaticOutPub* entry;
    word16 candidate_id;
    int i;
    int id_in_use;
    int rc;
    WOLFMQTT_BROKER_TIME_T now;

    if (broker == NULL || orphan == NULL || !orphan->in_use) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    now = WOLFMQTT_BROKER_GET_TIME_S();
    BrokerStaticOrphan_RemoveExpiredQueued(orphan, now);
    if (orphan->out_q_count >= BROKER_MAX_STATIC_OFFLINE_MSGS_PER_SUB) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }

    entry = &orphan->out_q[orphan->out_q_count];
    rc = BrokerStaticOutPub_Fill(entry, topic, payload, payload_len, qos,
        retain
#ifdef WOLFMQTT_V5
        , props
#endif
        , now);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    candidate_id = packet_id;
    do {
        if (candidate_id == 0) {
            candidate_id = BrokerNextPacketId(broker);
        }
        id_in_use = 0;
        for (i = 0; i < orphan->out_q_count; i++) {
            if (orphan->out_q[i].packet_id == candidate_id) {
                id_in_use = 1;
                break;
            }
        }
        if (id_in_use && packet_id != 0) {
            BROKER_FORCE_ZERO(entry, sizeof(*entry));
            return MQTT_CODE_ERROR_PACKET_ID;
        }
        if (id_in_use) {
            candidate_id = 0;
        }
    } while (id_in_use);
    entry->packet_id = candidate_id;
    orphan->out_q_count++;
    return MQTT_CODE_SUCCESS;
}

static void BrokerStaticClient_Close(MqttBroker* broker, BrokerClient* bc)
{
    BrokerStaticOrphanSession* orphan;

    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    if (orphan != NULL) {
        /* Session Expiry starts when the network connection closes, not when
         * the carrier was first reserved [MQTT-3.1.2.11.2]. */
        orphan->protocol_level = bc->protocol_level;
        orphan->session_expiry_sec = bc->session_expiry_sec;
        orphan->orphan_since = WOLFMQTT_BROKER_GET_TIME_S();
#ifdef WOLFMQTT_BROKER_PERSIST
        if (orphan->session_expiry_sec != 0) {
            (void)BrokerPersist_PutOrphanSession(broker,
                orphan->client_id, orphan->protocol_level,
                orphan->session_expiry_sec, orphan->orphan_since);
        }
#endif
    }
    if (bc->sock != BROKER_SOCKET_INVALID) {
        broker->net.close(broker->net.ctx, bc->sock);
        bc->sock = BROKER_SOCKET_INVALID;
    }
#ifdef ENABLE_MQTT_WEBSOCKET
    if (bc->ws_ctx != NULL) {
        BrokerWsCtx* ws = (BrokerWsCtx*)bc->ws_ctx;

        /* WebSocket clients intentionally have no raw socket. Mark only a
         * broker-requested close so the static reaper can distinguish it
         * from a healthy pre-CONNECT WebSocket. If its peer-close callback
         * already handled the Session, leave pending_remove for the normal
         * deferred-removal path instead of running teardown twice. */
        if (!ws->pending_remove) {
            ws->pending_close = 1;
        }
    }
#endif
    bc->client.write.pos = 0;
    bc->client.write.total = 0;
    bc->connected = 0;
}

static int BrokerStaticClient_ClosePending(BrokerClient* bc)
{
    if (bc == NULL || bc->connected) {
        return 0;
    }
#ifdef ENABLE_MQTT_WEBSOCKET
    if (bc->ws_ctx != NULL) {
        BrokerWsCtx* ws = (BrokerWsCtx*)bc->ws_ctx;

        if (ws->pending_remove) {
            return 0;
        }
        return ws->pending_close;
    }
#endif
    return bc->sock == BROKER_SOCKET_INVALID;
}

static int BrokerStaticClient_TransportActive(const BrokerClient* bc)
{
    if (bc == NULL) {
        return 0;
    }
#ifdef ENABLE_MQTT_WEBSOCKET
    if (bc->ws_ctx != NULL) {
        const BrokerWsCtx* ws = (const BrokerWsCtx*)bc->ws_ctx;

        return ws->status > 0 && ws->wsi != NULL &&
            !ws->pending_close && !ws->pending_remove;
    }
#endif
    return bc->sock != BROKER_SOCKET_INVALID;
}

/* Encode a queued entry as a PUBLISH for bc into bc->tx_buf. The Message
 * Expiry Interval goes out reduced by the time the entry waited, or, on a DUP
 * retransmission, as first sent [MQTT-4.3.3-7]. Returns the encoded length,
 * or a negative code (logged) when the entry cannot be sent. */
static int BrokerStaticOutPub_Encode(MqttBroker* broker, BrokerClient* bc,
    const BrokerStaticOutPub* entry, WOLFMQTT_BROKER_TIME_T now
#ifdef WOLFMQTT_V5
    , byte* wire_has_expiry, word32* wire_expiry_sec
#endif
    )
{
    MqttPublish pub;
    int enc_rc;
#ifdef WOLFMQTT_V5
    int prop_rc = 0;
    MqttProp* expiry_prop;

    *wire_has_expiry = 0;
    *wire_expiry_sec = 0;
#endif

    XMEMSET(&pub, 0, sizeof(pub));
    pub.topic_name = (char*)entry->topic;
    pub.qos = entry->qos;
    pub.packet_id = entry->packet_id;
    pub.retain = entry->retain;
    pub.duplicate = entry->duplicate;
    pub.buffer = (byte*)&entry->data[
#ifdef WOLFMQTT_V5
        entry->prop_len
#else
        0
#endif
        ];
    pub.total_len = entry->payload_len;
    pub.buffer_len = entry->payload_len;
#ifdef WOLFMQTT_V5
    pub.protocol_level = bc->protocol_level;
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            entry->prop_len > 0) {
        prop_rc = MqttDecode_Props(MQTT_PACKET_TYPE_PUBLISH, &pub.props,
            (byte*)entry->data, entry->prop_len, entry->prop_len);
        if (prop_rc < 0 || (word32)prop_rc != entry->prop_len) {
            if (pub.props != NULL) {
                (void)MqttProps_Free(pub.props);
            }
            WBLOG_ERR(broker,
                "broker: static queued property decode failed "
                "sock=%d rc=%d", (int)bc->sock, prop_rc);
            return (prop_rc < 0) ? prop_rc : MQTT_CODE_ERROR_PROPERTY;
        }
        expiry_prop = pub.props;
        while (expiry_prop != NULL &&
                expiry_prop->type != MQTT_PROP_MSG_EXPIRY_INTERVAL) {
            expiry_prop = expiry_prop->next;
        }
        if (expiry_prop != NULL) {
            *wire_has_expiry = 1;
            if (entry->was_sent) {
                /* A DUP retransmission continues the original delivery;
                 * reuse the interval sent when onward delivery started
                 * rather than extending or reapplying expiry
                 * [MQTT-4.3.3-7]. */
                expiry_prop->data_int = entry->expiry_sec;
            }
            else if (now >= entry->enq_time) {
                expiry_prop->data_int = entry->expiry_sec -
                    (word32)(now - entry->enq_time);
            }
            *wire_expiry_sec = expiry_prop->data_int;
        }
    }
#else
    (void)now;
#endif
    enc_rc = MqttEncode_Publish(bc->tx_buf,
        BROKER_CLIENT_TX_SZ(bc), &pub, 0);
#ifdef WOLFMQTT_V5
    if (pub.props != NULL) {
        (void)MqttProps_Free(pub.props);
        pub.props = NULL;
    }
#endif
    if (enc_rc <= 0) {
        WBLOG_ERR(broker,
            "broker: static queued publish encode failed sock=%d rc=%d",
            (int)bc->sock, enc_rc);
        BROKER_FORCE_ZERO(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc));
        return (enc_rc < 0) ? enc_rc : MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    if (pub.buffer_pos != pub.total_len) {
        WBLOG_ERR(broker,
            "broker: static queued publish exceeds tx buffer sock=%d",
            (int)bc->sock);
        BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    return enc_rc;
}

static void BrokerStaticOrphan_Drain(MqttBroker* broker, BrokerClient* bc)
{
    BrokerStaticOrphanSession* orphan;
#if WOLFMQTT_MAX_QOS >= 2
    BrokerStaticOutPub* re;
    MqttPublishResp rel;
    int j;
    int rel_rc;
    int w;
#endif

    if (broker == NULL || bc == NULL || !bc->connected ||
            !BrokerStaticClient_TransportActive(bc) ||
            bc->client.write.pos != 0 ||
            !BROKER_STR_VALID(bc->client_id)) {
        return;
    }
    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    if (orphan == NULL) {
        return;
    }

#if WOLFMQTT_MAX_QOS >= 2
    /* Re-send PUBREL for QoS 2 entries whose handshake reached PUBREL before
     * the prior socket closed. The subscriber will not re-send PUBREC, so the
     * broker must drive PUBREL/PUBCOMP itself; a plain PUBLISH would duplicate
     * a completed delivery. Re-send once, then keep awaiting PUBCOMP. */
    for (j = 0; j < orphan->out_q_count; j++) {
        re = &orphan->out_q[j];
        if (re->state != BROKER_OUTQ_PUBREL_SENT || !re->duplicate) {
            continue;
        }
        XMEMSET(&rel, 0, sizeof(rel));
        rel.packet_id = re->packet_id;
        #ifdef WOLFMQTT_V5
        rel.protocol_level = bc->protocol_level;
        rel.reason_code = MQTT_REASON_SUCCESS;
        #endif
        rel_rc = MqttEncode_PublishResp(bc->tx_buf,
            BROKER_CLIENT_TX_SZ(bc), MQTT_PACKET_TYPE_PUBLISH_REL, &rel);
        if (rel_rc <= 0) {
            BROKER_FORCE_ZERO(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc));
            BrokerStaticClient_Close(broker, bc);
            return;
        }
        w = BrokerClient_WriteDirect(bc, rel_rc);
        if (w != rel_rc) {
            /* MqttPacket_Write may retain this exact buffer across a TLS
             * WANT_WRITE / async CONTINUE. Close and free the transport
             * before the client slot is scrubbed; replay PUBREL after the
             * persistent Session reconnects. */
            BrokerStaticClient_Close(broker, bc);
            return;
        }
        BROKER_FORCE_ZERO(bc->tx_buf, rel_rc);
        re->duplicate = 0;
    }
#endif

    while (orphan->out_q_count > 0) {
        BrokerStaticOutPub* entry = NULL;
        int enc_rc;
        int wr_rc;
        int i;
#ifdef WOLFMQTT_V5
        byte wire_has_expiry = 0;
        word32 wire_expiry_sec = 0;
#endif
        WOLFMQTT_BROKER_TIME_T now;

        for (i = 0; i < orphan->out_q_count; i++) {
            if (orphan->out_q[i].state == BROKER_OUTQ_QUEUED) {
                entry = &orphan->out_q[i];
                break;
            }
        }
        if (entry == NULL) {
            /* All queued PUBLISHes are awaiting their QoS handshake. */
            break;
        }
        now = WOLFMQTT_BROKER_GET_TIME_S();
        if (BrokerStaticOutPub_Expired(entry, now)) {
            BrokerStaticOrphan_RemoveAt(orphan, i);
            continue;
        }
        if (orphan->out_q_inflight >= BROKER_MAX_INFLIGHT_PER_SUB) {
            break;
        }
        if (bc->static_client_receive_max != 0 &&
                orphan->out_q_inflight >= bc->static_client_receive_max) {
            break;
        }

        enc_rc = BrokerStaticOutPub_Encode(broker, bc, entry, now
#ifdef WOLFMQTT_V5
            , &wire_has_expiry, &wire_expiry_sec
#endif
            );
        if (enc_rc <= 0) {
            BrokerStaticOrphan_RemoveAt(orphan, i);
            continue;
        }

        wr_rc = BrokerClient_WriteDirect(bc, enc_rc);
        if (wr_rc != enc_rc) {
            entry->duplicate = 1;
            /* Static memory has no connection-owned staging buffer. Any
             * incomplete frame is abandoned and replayed with DUP after the
             * connection is orphaned; retaining it on this socket or
             * scrubbing a TLS WANT_WRITE buffer would corrupt the stream.
             * Once the connection is closed the frame can be scrubbed. */
            BrokerStaticClient_Close(broker, bc);
            BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
            return;
        }
        BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
        entry->state = BROKER_OUTQ_PUBLISH_SENT;
#ifdef WOLFMQTT_V5
        if (wire_has_expiry) {
            /* Preserve the first wire value for any DUP retransmission. */
            entry->expiry_sec = wire_expiry_sec;
        }
#endif
        entry->was_sent = 1;
        entry->duplicate = 0;
        orphan->out_q_inflight++;
    }
}

static BrokerStaticOutPub* BrokerStaticOrphan_FindPub(
    BrokerStaticOrphanSession* orphan, word16 packet_id, byte state)
{
    int i;

    if (orphan == NULL) {
        return NULL;
    }
    for (i = 0; i < orphan->out_q_count; i++) {
        if (orphan->out_q[i].packet_id == packet_id &&
                orphan->out_q[i].state == state) {
            return &orphan->out_q[i];
        }
    }
    return NULL;
}

static void BrokerStaticOrphan_OnPubAck(MqttBroker* broker, BrokerClient* bc,
    word16 packet_id)
{
    BrokerStaticOrphanSession* orphan;
    BrokerStaticOutPub* entry;
    int index;

    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    entry = BrokerStaticOrphan_FindPub(orphan, packet_id,
        BROKER_OUTQ_PUBLISH_SENT);
    if (entry == NULL || entry->qos != MQTT_QOS_1) {
        return;
    }
    index = (int)(entry - orphan->out_q);
    BrokerStaticOrphan_RemoveAt(orphan, index);
    if (orphan->out_q_inflight > 0) {
        orphan->out_q_inflight--;
    }
}

#if WOLFMQTT_MAX_QOS >= 2
static int BrokerStaticOrphan_OnPubRec(MqttBroker* broker, BrokerClient* bc,
    word16 packet_id)
{
    BrokerStaticOrphanSession* orphan;
    BrokerStaticOutPub* entry;

    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    entry = BrokerStaticOrphan_FindPub(orphan, packet_id,
        BROKER_OUTQ_PUBLISH_SENT);
    if (entry == NULL) {
        entry = BrokerStaticOrphan_FindPub(orphan, packet_id,
            BROKER_OUTQ_PUBREL_SENT);
    }
    if (entry != NULL && entry->qos == MQTT_QOS_2) {
        entry->state = BROKER_OUTQ_PUBREL_SENT;
        /* Keep this set until the PUBREL write completes. A zero-progress
         * nonblocking write is retried by BrokerStaticOrphan_Drain. */
        entry->duplicate = 1;
        return 1;
    }
    return 0;
}

#ifdef WOLFMQTT_V5
static void BrokerStaticOrphan_OnPubReject(MqttBroker* broker,
    BrokerClient* bc, word16 packet_id)
{
    BrokerStaticOrphanSession* orphan;
    BrokerStaticOutPub* entry;
    int index;

    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    entry = BrokerStaticOrphan_FindPub(orphan, packet_id,
        BROKER_OUTQ_PUBLISH_SENT);
    if (entry == NULL || entry->qos != MQTT_QOS_2) {
        return;
    }
    index = (int)(entry - orphan->out_q);
    BrokerStaticOrphan_RemoveAt(orphan, index);
    if (orphan->out_q_inflight > 0) {
        orphan->out_q_inflight--;
    }
}
#endif

static void BrokerStaticOrphan_PubRelWritten(MqttBroker* broker,
    BrokerClient* bc, word16 packet_id)
{
    BrokerStaticOrphanSession* orphan;
    BrokerStaticOutPub* entry;

    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    entry = BrokerStaticOrphan_FindPub(orphan, packet_id,
        BROKER_OUTQ_PUBREL_SENT);
    if (entry != NULL && entry->qos == MQTT_QOS_2) {
        entry->duplicate = 0;
    }
}

static void BrokerStaticOrphan_OnPubComp(MqttBroker* broker, BrokerClient* bc,
    word16 packet_id)
{
    BrokerStaticOrphanSession* orphan;
    BrokerStaticOutPub* entry;
    int index;

    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    entry = BrokerStaticOrphan_FindPub(orphan, packet_id,
        BROKER_OUTQ_PUBREL_SENT);
    if (entry == NULL) {
        return;
    }
    index = (int)(entry - orphan->out_q);
    BrokerStaticOrphan_RemoveAt(orphan, index);
    if (orphan->out_q_inflight > 0) {
        orphan->out_q_inflight--;
    }
}
#endif
#endif /* WOLFMQTT_STATIC_MEMORY */

#ifndef WOLFMQTT_STATIC_MEMORY
/* -------------------------------------------------------------------------- */
/* Orphan session pool (dynamic memory only).                                  */
/* -------------------------------------------------------------------------- */

/* Find the orphan slot whose client_id matches. NULL if none. */
static BrokerOrphanSession* BrokerOrphan_Find(MqttBroker* broker,
    const char* client_id)
{
    BrokerOrphanSession* cur;
    if (broker == NULL || client_id == NULL) {
        return NULL;
    }
    for (cur = broker->orphan_sessions; cur != NULL; cur = cur->next) {
        if (cur->client_id != NULL &&
                XSTRCMP(cur->client_id, client_id) == 0) {
            return cur;
        }
    }
    return NULL;
}

/* Persistent Sessions held by ClientIds other than client_id: saved offline
 * Sessions plus established connections whose Session outlives them. A
 * Session client_id already holds is excluded, since resuming or taking it
 * over does not add one. */
static int BrokerSession_CountOthers(MqttBroker* broker,
    const char* client_id)
{
    BrokerOrphanSession* o;
    BrokerClient* c;
    int count = 0;

    for (o = broker->orphan_sessions; o != NULL; o = o->next) {
        if (o->client_id != NULL && XSTRCMP(o->client_id, client_id) != 0) {
            count++;
        }
    }
    for (c = broker->clients; c != NULL; c = c->next) {
        if (c->session_established && c->session_expiry_sec != 0 &&
                BROKER_STR_VALID(c->client_id) &&
                XSTRCMP(c->client_id, client_id) != 0) {
            count++;
        }
    }
    return count;
}

/* Account for a write that reached the subscriber, whole or in part, after the
 * hand-off moved the queue here. A QoS 0 entry is spent either way - MQTT 3.1.1
 * section 4.3.1 allows no retry - so retire it rather than let the resume send
 * it again. A QoS > 0 entry is still unacknowledged and stays, but its resume
 * copy is a re-delivery and needs DUP [MQTT-3.3.1-1]. Found by walking the
 * carrier, so an entry the hand-off dropped on its way in is simply absent. */
static void BrokerOrphan_ReconcileSent(MqttBroker* broker,
    const char* client_id, BrokerOutPub* sent)
{
    BrokerOrphanSession* o;
    BrokerOutPub* prev = NULL;
    BrokerOutPub* cur;

    if (sent == NULL || !BROKER_STR_VALID(client_id)) {
        return;
    }
    o = BrokerOrphan_Find(broker, client_id);
    if (o == NULL) {
        return;
    }
    for (cur = o->out_q_head; cur != NULL; prev = cur, cur = cur->next) {
        if (cur != sent) {
            continue;
        }
        if (cur->qos != MQTT_QOS_0) {
            cur->retransmit_dup = 1;
        #ifdef WOLFMQTT_BROKER_PERSIST
            /* BrokerOrphan_Take shadow-wrote this entry before the write
             * returned, so the stored copy still says it was never sent. */
            (void)BrokerPersist_PutOutPub(broker, client_id, cur);
        #endif
            return;
        }
        if (prev == NULL) {
            o->out_q_head = cur->next;
        }
        else {
            prev->next = cur->next;
        }
        if (o->out_q_tail == cur) {
            o->out_q_tail = prev;
        }
        o->out_q_count--;
        WBLOG_DBG(broker,
            "broker: retiring delivered qos0 topic=%s client_id=%s",
            BrokerLog_Sanitize(cur->topic), BrokerLog_Sanitize(client_id));
        BrokerOutPub_Free(cur);
        return;
    }
}

/* Free everything an orphan owns (queue entries + client_id) but do
 * NOT unlink from broker->orphan_sessions; the caller does that. */
static void BrokerOrphan_FreeContents(BrokerOrphanSession* o)
{
    BrokerOutPub* cur;
    if (o == NULL) {
        return;
    }
    cur = o->out_q_head;
    while (cur != NULL) {
        BrokerOutPub* next = cur->next;
        BrokerOutPub_Free(cur);
        cur = next;
    }
    o->out_q_head = NULL;
    o->out_q_tail = NULL;
    o->out_q_count = 0;
    o->out_q_inflight = 0;
#if WOLFMQTT_MAX_QOS >= 2
    {
        BrokerInboundQos2* q2cur = o->qos2_pending;
        while (q2cur != NULL) {
            BrokerInboundQos2* q2next = q2cur->next;
            WOLFMQTT_FREE(q2cur);
            q2cur = q2next;
        }
        o->qos2_pending = NULL;
        o->qos2_pending_count = 0;
    }
#endif
    if (o->client_id != NULL) {
        WOLFMQTT_FREE(o->client_id);
        o->client_id = NULL;
    }
}

/* Unlink + free a single orphan from broker->orphan_sessions. */
static void BrokerOrphan_Remove(MqttBroker* broker, BrokerOrphanSession* o)
{
    BrokerOrphanSession** pp;
    if (broker == NULL || o == NULL) {
        return;
    }
    pp = &broker->orphan_sessions;
    while (*pp != NULL && *pp != o) {
        pp = &(*pp)->next;
    }
    if (*pp == o) {
        *pp = o->next;
        if (broker->orphan_session_count > 0) {
            broker->orphan_session_count--;
        }
    }
    BrokerOrphan_FreeContents(o);
    WOLFMQTT_FREE(o);
}

/* Drop the oldest orphan (smallest orphan_since) and its subs+persist.
 * Returns 1 if one was dropped, 0 if pool was empty.
 *
 * Complexity is O(N) over the orphan pool because the list is singly
 * linked and we scan for the minimum orphan_since timestamp. With the
 * default BROKER_MAX_PERSIST_SESSIONS = 64 this is in the noise.
 * Operators raising the cap into the thousands should swap this for a
 * doubly-linked LRU (next/prev pointers and an oldest-tail pointer on
 * MqttBroker) so eviction stays O(1). */
static int BrokerOrphan_EvictOldest(MqttBroker* broker)
{
    BrokerOrphanSession* cur;
    BrokerOrphanSession* oldest = NULL;
    if (broker == NULL) {
        return 0;
    }
    for (cur = broker->orphan_sessions; cur != NULL; cur = cur->next) {
        if (oldest == NULL || cur->orphan_since < oldest->orphan_since) {
            oldest = cur;
        }
    }
    if (oldest == NULL) {
        return 0;
    }
    WBLOG_INFO(broker,
        "broker: evicting oldest orphan client_id=%s (cap reached)",
        BrokerLog_Sanitize(BROKER_STR_VALID(oldest->client_id)
            ? oldest->client_id : "(null)"));
    BrokerOrphan_DropFull(broker, oldest);
    return 1;
}

/* Shared orphan teardown (callable from broker_persist.c too, hence
 * WOLFMQTT_LOCAL linkage). Deletes persisted records, drops the
 * orphan's still-NULL-bound subs from broker->subs, and unlinks +
 * frees the orphan slot itself. Caller already validated that o is
 * actually linked into broker->orphan_sessions. */
WOLFMQTT_LOCAL void BrokerOrphan_DropFull(MqttBroker* broker,
    BrokerOrphanSession* o)
{
    if (broker == NULL || o == NULL) {
        return;
    }
#ifdef WOLFMQTT_BROKER_PERSIST
    if (o->client_id != NULL) {
        (void)BrokerPersist_DelSubs(broker, o->client_id);
        (void)BrokerPersist_DelSession(broker, o->client_id);
        (void)BrokerPersist_DelOutQueue(broker, o->client_id);
    }
#endif
    /* Drop the orphan's subs entirely (their session is gone). */
    {
        BrokerSub* sp = broker->subs;
        BrokerSub* prev = NULL;
        while (sp != NULL) {
            BrokerSub* next = sp->next;
            if (sp->client == NULL && sp->client_id != NULL &&
                o->client_id != NULL &&
                XSTRCMP(sp->client_id, o->client_id) == 0) {
                if (prev != NULL) {
                    prev->next = next;
                }
                else {
                    broker->subs = next;
                }
                if (sp->filter) {
                    BROKER_FORCE_ZERO(sp->filter, XSTRLEN(sp->filter) + 1);
                    WOLFMQTT_FREE(sp->filter);
                }
                if (sp->client_id) {
                    BROKER_FORCE_ZERO(sp->client_id,
                        XSTRLEN(sp->client_id) + 1);
                    WOLFMQTT_FREE(sp->client_id);
                }
                WOLFMQTT_FREE(sp);
                broker->subs_gen++;
            }
            else {
                prev = sp;
            }
            sp = next;
        }
    }
    BrokerOrphan_Remove(broker, o);
}

/* MQTT 3.1.1 section 4.3.1: QoS 0 is not retried after a PUBLISH has
 * started on a connection. The marker belongs to the queue entry, so a
 * later direct write cannot hide it or implicate a different entry. */
static void BrokerClient_DropPartialQos0(MqttBroker* broker, BrokerClient* bc)
{
    BrokerOutPub* cur = bc->out_q_head;
    BrokerOutPub* prev = NULL;

    while (cur != NULL) {
        if (cur->qos == MQTT_QOS_0 && cur->partial_send) {
            if (prev == NULL) {
                bc->out_q_head = cur->next;
            }
            else {
                prev->next = cur->next;
            }
            if (bc->out_q_tail == cur) {
                bc->out_q_tail = prev;
            }
            bc->out_q_count--;
            WBLOG_INFO(broker,
                "broker: drop partial QoS0 client_id=%s",
                BrokerLog_Sanitize(bc->client_id));
            BrokerOutPub_Free(cur);
            break;
        }
        prev = cur;
        cur = cur->next;
    }
}

/* [MQTT-4.4.0-1] Resume unacknowledged deliveries with their Packet
 * Identifiers. PUBREL remains in flight while it awaits PUBCOMP. */
static void BrokerClient_ResumeOutQueue(MqttBroker* broker, BrokerClient* bc)
{
    BrokerOutPub* e;
    int retx = 0;

    bc->out_q_inflight = 0;
    for (e = bc->out_q_head; e != NULL; e = e->next) {
#ifdef WOLFMQTT_V5
        e->protocol_level = bc->protocol_level;
#endif
        if (e->state == BROKER_OUTQ_PUBLISH_SENT) {
            e->state = BROKER_OUTQ_QUEUED;
            e->retransmit_dup = 1;
            retx++;
        }
#if WOLFMQTT_MAX_QOS >= 2
        else if (e->state == BROKER_OUTQ_PUBREL_SENT) {
            e->retransmit_dup = 1;
            bc->out_q_inflight++;
        }
#endif
    }
    if (retx > 0) {
        WBLOG_INFO(broker,
            "broker: session resume queued retransmit=%d client_id=%s",
            retx, BrokerLog_Sanitize(bc->client_id));
    }
}

/* Allocate or recycle an orphan slot, then transfer the persistent
 * state of bc into it. Subs already point at NULL (caller handled);
 * the out_q on bc is unlinked from bc before this returns so
 * BrokerClient_Free does not free it. */
static BrokerOrphanSession* BrokerOrphan_Take(MqttBroker* broker,
    BrokerClient* bc)
{
    BrokerOrphanSession* o;
    BrokerOrphanSession* existing;
    size_t cid_len;

    if (broker == NULL || bc == NULL || !BROKER_STR_VALID(bc->client_id)) {
        return NULL;
    }

    /* If an orphan already exists for this client_id (e.g., the same
     * client took over its own session via duplicate CONNECT), drop it
     * before staging the new orphan. */
    existing = BrokerOrphan_Find(broker, bc->client_id);
    if (existing != NULL) {
        BrokerOrphan_Remove(broker, existing);
    #ifdef WOLFMQTT_BROKER_PERSIST
        /* Purge the previous orphan's persisted outbound queue so its
         * (different packet_id) records cannot be restored and replayed
         * after a restart once the new orphan shadow-writes its own. */
        (void)BrokerPersist_DelOutQueue(broker, bc->client_id);
    #endif
    }

    /* Backstop only: BrokerHandle_Connect refuses a new persistent Session at
     * BROKER_MAX_PERSIST_SESSIONS, so the cap is not normally reached here. */
    while (broker->orphan_session_count >= BROKER_MAX_PERSIST_SESSIONS) {
        if (!BrokerOrphan_EvictOldest(broker)) {
            break;
        }
    }

    o = (BrokerOrphanSession*)WOLFMQTT_MALLOC(sizeof(*o));
    if (o == NULL) {
        return NULL;
    }
    XMEMSET(o, 0, sizeof(*o));
    cid_len = XSTRLEN(bc->client_id);
    o->client_id = (char*)WOLFMQTT_MALLOC(cid_len + 1);
    if (o->client_id == NULL) {
        WOLFMQTT_FREE(o);
        return NULL;
    }
    XMEMCPY(o->client_id, bc->client_id, cid_len);
    o->client_id[cid_len] = '\0';

    o->protocol_level = bc->protocol_level;
    o->session_expiry_sec = bc->session_expiry_sec;
    o->orphan_since = WOLFMQTT_BROKER_GET_TIME_S();

    /* A QoS 0 PUBLISH whose bytes are partly on the wire is no longer
     * "pending transmission", so MQTT 3.1.1 section 4.1 does not carry it into
     * the Session and section 4.3.1 forbids a retry. Drop it here rather than
     * let it follow the orphan and be delivered a second time after reconnect.
     *
     * The per-entry marker is set by BrokerClient_DrainOutQueue. Shared
     * client.write.pos may instead belong to a direct broker response. */
    BrokerClient_DropPartialQos0(broker, bc);

    /* Move out_q ownership. bc->out_q_* must be cleared so
     * BrokerClient_FreeOutQueue (called from BrokerClient_Free)
     * doesn't double-free. */
    o->out_q_head     = bc->out_q_head;
    o->out_q_tail     = bc->out_q_tail;
    o->out_q_count    = bc->out_q_count;
    o->out_q_inflight = bc->out_q_inflight;
    bc->out_q_head    = NULL;
    bc->out_q_tail    = NULL;
    bc->out_q_count   = 0;
    bc->out_q_inflight = 0;

#if WOLFMQTT_MAX_QOS >= 2
    /* Move QoS 2 dedup state too, so a retransmit after reconnect is
     * still recognized instead of re-fanned-out. Same move-not-copy
     * pattern as out_q above. */
    o->qos2_pending       = bc->qos2_pending;
    o->qos2_pending_count = bc->qos2_pending_count;
    bc->qos2_pending       = NULL;
    bc->qos2_pending_count = 0;
#endif

    /* Link at head; orphan_session_count tracks size. */
    o->next = broker->orphan_sessions;
    broker->orphan_sessions = o;
    broker->orphan_session_count++;
    WBLOG_INFO(broker,
        "broker: orphan session created client_id=%s queued=%d",
        BrokerLog_Sanitize(o->client_id), o->out_q_count);

#ifdef WOLFMQTT_BROKER_PERSIST
    /* Re-persist the session record stamped with the orphan time so the v5
     * Session Expiry timer is measured from disconnect, not from the next
     * broker restart. */
    (void)BrokerPersist_PutOrphanSession(broker, o->client_id,
        o->protocol_level, o->session_expiry_sec, o->orphan_since);
    /* Shadow-write every transferred QoS 1/2 entry so the queue
     * survives a broker restart. QoS 0 entries (if any leaked into
     * the queue) are skipped by PutOutPub. */
    {
        BrokerOutPub* cur;
        word64 enqueue_seq = 1;

        for (cur = o->out_q_head; cur != NULL; cur = cur->next) {
            cur->enqueue_seq = enqueue_seq++;
            if (cur->qos > MQTT_QOS_0) {
                (void)BrokerPersist_PutOutPub(broker, o->client_id, cur);
            }
        }
    }
#endif
    return o;
}

/* On reconnect with same client_id: transfer the orphan's queue back
 * to the new live BrokerClient and remove the orphan. Returns 1 if an
 * orphan was consumed, 0 otherwise. */
static int BrokerOrphan_Reclaim(MqttBroker* broker, BrokerClient* new_bc)
{
    BrokerOrphanSession* o;
    if (broker == NULL || new_bc == NULL ||
            !BROKER_STR_VALID(new_bc->client_id)) {
        return 0;
    }
    o = BrokerOrphan_Find(broker, new_bc->client_id);
    if (o == NULL) {
        return 0;
    }
    /* Move queue ownership back. The new bc's own out_q is expected
     * to be empty at this point (fresh BrokerClient post-CONNECT). */
    new_bc->out_q_head     = o->out_q_head;
    new_bc->out_q_tail     = o->out_q_tail;
    new_bc->out_q_count    = o->out_q_count;
    new_bc->out_q_inflight = 0;
    o->out_q_head = NULL;
    o->out_q_tail = NULL;
    o->out_q_count = 0;
    o->out_q_inflight = 0;
#if WOLFMQTT_MAX_QOS >= 2
    /* Move QoS 2 dedup state back before any new PUBLISH is processed. */
    new_bc->qos2_pending       = o->qos2_pending;
    new_bc->qos2_pending_count = o->qos2_pending_count;
    o->qos2_pending       = NULL;
    o->qos2_pending_count = 0;
#endif
    BrokerClient_ResumeOutQueue(broker, new_bc);
    WBLOG_INFO(broker,
        "broker: orphan reclaimed client_id=%s queued=%d",
        BrokerLog_Sanitize(new_bc->client_id), new_bc->out_q_count);
    /* Keep the durable OUTQ records: each is removed only by its terminal ack
     * (BrokerClient_OnPubAck / OnPubComp). Wiping them here would lose every
     * unacknowledged message if the broker stopped before those acks. */
    BrokerOrphan_Remove(broker, o);
    return 1;
}

/* Enqueue a fan-out target onto an orphan session's queue. Called from
 * BrokerHandle_Publish when sub->client is NULL but an orphan with the
 * matching client_id exists. QoS 0 is dropped per spec; only persistent
 * messages live in the offline queue. Returns MQTT_CODE_ERROR_MEMORY when
 * the message copy cannot be allocated, MQTT_CODE_ERROR_OUT_OF_BUFFER when it
 * is too large to deliver, otherwise MQTT_CODE_SUCCESS. */
static int BrokerOrphan_Enqueue(MqttBroker* broker, BrokerOrphanSession* o,
    const char* topic, const byte* payload, word32 payload_len,
    MqttQoS qos, byte retain
#ifdef WOLFMQTT_V5
    , const MqttProp* src_props
#endif
    )
{
    BrokerOutPub* e;
    if (broker == NULL || o == NULL || topic == NULL ||
            qos == MQTT_QOS_0) {
        return MQTT_CODE_SUCCESS;
    }
    /* A copy too large for the transmit buffer of the client that resumes
     * this Session could never be delivered. Refuse it before evicting an
     * older message to make room. */
    if (!BrokerOutPub_FitsTx(topic, payload_len, qos, o->protocol_level
        #ifdef WOLFMQTT_V5
            , src_props
        #endif
            , BROKER_TX_BUF_SZ)) {
        WBLOG_ERR(broker,
            "broker: orphan enqueue too large client_id=%s",
            BrokerLog_Sanitize(
                BROKER_STR_VALID(o->client_id) ? o->client_id : "(null)"));
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    /* Drop-oldest eviction when the per-session offline queue is full. */
    while (o->out_q_count >= BROKER_MAX_OFFLINE_MSGS_PER_SUB) {
        BrokerOutPub* head = o->out_q_head;
        if (head == NULL) {
            break;
        }
        o->out_q_head = head->next;
        if (o->out_q_tail == head) {
            o->out_q_tail = NULL;
        }
        if (o->out_q_count > 0) {
            o->out_q_count--;
        }
        /* Keep inflight accounting consistent if the evicted head was an
         * in-flight QoS 1/2 message, else the cap drifts after reclaim. */
        if ((head->state == BROKER_OUTQ_PUBLISH_SENT ||
                head->state == BROKER_OUTQ_PUBREL_SENT) &&
                o->out_q_inflight > 0) {
            o->out_q_inflight--;
        }
    #ifdef WOLFMQTT_BROKER_PERSIST
        if (o->client_id != NULL && head->packet_id != 0) {
            (void)BrokerPersist_DelOutPub(broker, o->client_id,
                head->packet_id);
        }
    #endif
        BrokerOutPub_Free(head);
    }

    e = BrokerOutPub_Alloc(topic, payload, payload_len
#ifdef WOLFMQTT_V5
        , src_props
#endif
        );
    if (e == NULL) {
        WBLOG_ERR(broker,
            "broker: orphan enqueue alloc failed client_id=%s",
            BrokerLog_Sanitize(
                BROKER_STR_VALID(o->client_id) ? o->client_id : "(null)"));
        return MQTT_CODE_ERROR_MEMORY;
    }
    e->qos = qos;
    e->packet_id = BrokerNextPacketIdForQueue(broker, o->out_q_head);
    if (e->packet_id == 0) {
        WBLOG_ERR(broker,
            "broker: orphan packet IDs exhausted client_id=%s",
            BrokerLog_Sanitize(
                BROKER_STR_VALID(o->client_id) ? o->client_id : "(null)"));
        BrokerOutPub_Free(e);
        return MQTT_CODE_SUCCESS;
    }
    e->retain = retain;
    e->state = BROKER_OUTQ_QUEUED;
    e->enq_time = WOLFMQTT_BROKER_GET_TIME_S();
    if (o->out_q_tail == NULL) {
        e->enqueue_seq = 1;
    }
    else if (o->out_q_tail->enqueue_seq == ~(word64)0) {
        WBLOG_ERR(broker,
            "broker: orphan enqueue sequence exhausted client_id=%s",
            BrokerLog_Sanitize(
                BROKER_STR_VALID(o->client_id) ? o->client_id : "(null)"));
        BrokerOutPub_Free(e);
        return MQTT_CODE_SUCCESS;
    }
    else {
        e->enqueue_seq = o->out_q_tail->enqueue_seq + 1;
    }
    e->protocol_level = o->protocol_level;
    e->next = NULL;
    if (o->out_q_tail != NULL) {
        o->out_q_tail->next = e;
    }
    else {
        o->out_q_head = e;
    }
    o->out_q_tail = e;
    o->out_q_count++;
#ifdef WOLFMQTT_BROKER_PERSIST
    (void)BrokerPersist_PutOutPub(broker, o->client_id, e);
#endif
    WBLOG_DBG(broker,
        "broker: orphan enqueue client_id=%s topic=%s qos=%d count=%d",
        BrokerLog_Sanitize(
            BROKER_STR_VALID(o->client_id) ? o->client_id : "(null)"),
        BrokerLog_Sanitize(topic), (int)qos, o->out_q_count);
    return MQTT_CODE_SUCCESS;
}

/* Free every orphan (used by MqttBroker_Free and by wipe paths). */
static void BrokerOrphan_FreeAll(MqttBroker* broker)
{
    BrokerOrphanSession* cur;
    if (broker == NULL) {
        return;
    }
    cur = broker->orphan_sessions;
    while (cur != NULL) {
        BrokerOrphanSession* next = cur->next;
        BrokerOrphan_FreeContents(cur);
        WOLFMQTT_FREE(cur);
        cur = next;
    }
    broker->orphan_sessions = NULL;
    broker->orphan_session_count = 0;
}

/* Drop orphan sessions whose finite Session Expiry has elapsed. */
static void BrokerOrphan_ExpireSweep(MqttBroker* broker)
{
    BrokerOrphanSession* cur;
    WOLFMQTT_BROKER_TIME_T now;
    int dropped;
    if (broker == NULL) {
        return;
    }
    now = WOLFMQTT_BROKER_GET_TIME_S();
    /* Re-scan from head after each removal; DropFull mutates the list. */
    do {
        dropped = 0;
        for (cur = broker->orphan_sessions; cur != NULL; cur = cur->next) {
            /* Compare in WOLFMQTT_BROKER_TIME_T (may be wider than word32)
             * rather than narrowing the elapsed delta down to compare
             * against session_expiry_sec. */
            /* [MQTT-3.1.2-23] On the whole-second clock the interval has
             * passed for certain only once the elapsed count exceeds it. */
            if (cur->session_expiry_sec != 0xFFFFFFFFu &&
                    now >= cur->orphan_since &&
                    (cur->session_expiry_sec == 0 ||
                     (now - cur->orphan_since) >
                        (WOLFMQTT_BROKER_TIME_T)cur->session_expiry_sec)) {
                WBLOG_INFO(broker,
                    "broker: orphan session expired client_id=%s",
                    BrokerLog_Sanitize(BROKER_STR_VALID(cur->client_id)
                        ? cur->client_id : "(null)"));
                BrokerOrphan_DropFull(broker, cur);
                dropped = 1;
                break;
            }
        }
    } while (dropped);
}
#endif /* !WOLFMQTT_STATIC_MEMORY */

static void BrokerSubs_OrphanClient(MqttBroker* broker, BrokerClient* bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    BrokerStaticOrphanSession* static_orphan;
    int i;
#else
    BrokerSub *cur;
#endif
    int count = 0;

    /* First pass: count matching subs without yet detaching them. We
     * must not flip cur->client to NULL until we know the orphan
     * carrier was successfully created - otherwise an allocation
     * failure inside BrokerOrphan_Take would leave dangling subs in
     * broker->subs with no carrier and no way to be reclaimed. */
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        if (broker->subs[i].in_use && broker->subs[i].client == bc) {
            count++;
        }
    }
#else
    cur = broker->subs;
    while (cur) {
        if (cur->client == bc) {
            count++;
        }
        cur = cur->next;
    }
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
    if (count == 0) {
        /* An existing queue still belongs to the closing socket even after the
         * client unsubscribed from its last filter. Do not allocate a carrier
         * for an otherwise empty Session. */
        static_orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
        if (static_orphan != NULL) {
            BrokerStaticOrphan_ResetDelivery(static_orphan);
#if WOLFMQTT_MAX_QOS >= 2
            BrokerStaticOrphan_SaveInboundQos2(static_orphan, bc);
#endif
            static_orphan->session_expiry_sec = bc->session_expiry_sec;
            static_orphan->orphan_since = WOLFMQTT_BROKER_GET_TIME_S();
#ifdef WOLFMQTT_BROKER_PERSIST
            (void)BrokerPersist_PutOrphanSession(broker,
                static_orphan->client_id, static_orphan->protocol_level,
                static_orphan->session_expiry_sec,
                static_orphan->orphan_since);
#endif
        }
        return;
    }
    /* Reserve a bounded carrier before detaching subscriptions. */
    static_orphan = BrokerStaticOrphan_Take(broker, bc, NULL);
    if (static_orphan == NULL) {
        WBLOG_ERR(broker,
            "broker: static orphan pool full client_id=%s - removing %d subs",
            BrokerLog_Sanitize(
                BROKER_STR_VALID(bc->client_id) ? bc->client_id : "(null)"),
            count);
        BrokerSubs_RemoveClient(broker, bc);
#ifdef WOLFMQTT_BROKER_PERSIST
        (void)BrokerPersist_DelSubs(broker, bc->client_id);
        (void)BrokerPersist_DelSession(broker, bc->client_id);
        (void)BrokerPersist_DelOutQueue(broker, bc->client_id);
#endif
        return;
    }
#if WOLFMQTT_MAX_QOS >= 2
    BrokerStaticOrphan_SaveInboundQos2(static_orphan, bc);
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
    (void)BrokerPersist_PutOrphanSession(broker, static_orphan->client_id,
        static_orphan->protocol_level, static_orphan->session_expiry_sec,
        static_orphan->orphan_since);
#endif
#else
    /* Stage a persistent-session record in broker->orphan_sessions.
     * Carries the out_q ownership across the upcoming
     * BrokerClient_Free so messages published while disconnected
     * can still be queued for the eventual reconnect. If Take fails
     * (OOM), fall through to clean removal so subs are not left
     * dangling without a carrier. */
    if (BrokerOrphan_Take(broker, bc) == NULL) {
        WBLOG_ERR(broker,
            "broker: orphan take failed client_id=%s - removing %d subs",
            BrokerLog_Sanitize(
                BROKER_STR_VALID(bc->client_id) ? bc->client_id : "(null)"),
            count);
        BrokerSubs_RemoveClient(broker, bc);
        return;
    }
    if (count == 0) {
        /* No subs to detach; orphan record alone preserves the Session. */
        return;
    }
#endif

    /* Second pass: detach after the carrier was created. */
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        if (broker->subs[i].in_use && broker->subs[i].client == bc) {
            broker->subs[i].client = NULL;
        }
    }
#else
    cur = broker->subs;
    while (cur) {
        if (cur->client == bc) {
            cur->client = NULL;
        }
        cur = cur->next;
    }
#endif
    WBLOG_INFO(broker,
        "broker: orphaned %d subs for client_id=%s (session persist)",
        count, BrokerLog_Sanitize(
            BROKER_STR_VALID(bc->client_id) ? bc->client_id : "(null)"));
}

static void BrokerSubs_RemoveClient(MqttBroker* broker, BrokerClient* bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerSub* cur = broker->subs;
    BrokerSub* prev = NULL;
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        if (broker->subs[i].in_use && broker->subs[i].client == bc) {
            XMEMSET(&broker->subs[i], 0, sizeof(BrokerSub));
        }
    }
#else
    while (cur) {
        BrokerSub* next = cur->next;
        if (cur->client == bc) {
            if (prev) {
                prev->next = next;
            }
            else {
                broker->subs = next;
            }
            if (cur->filter) {
                BROKER_FORCE_ZERO(cur->filter, XSTRLEN(cur->filter) + 1);
                WOLFMQTT_FREE(cur->filter);
            }
            if (cur->client_id) {
                BROKER_FORCE_ZERO(cur->client_id,
                    XSTRLEN(cur->client_id) + 1);
                WOLFMQTT_FREE(cur->client_id);
            }
            WOLFMQTT_FREE(cur);
            broker->subs_gen++;
        }
        else {
            prev = cur;
        }
        cur = next;
    }
#endif
    bc->sub_count = 0;

#ifdef WOLFMQTT_BROKER_PERSIST
    if (bc->session_established &&
            bc->session_expiry_sec == 0 &&
            BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_DelSubs(broker, bc->client_id);
        (void)BrokerPersist_DelSession(broker, bc->client_id);
        (void)BrokerPersist_DelOutQueue(broker, bc->client_id);
    }
#endif
}

static void BrokerSubs_EndClientSession(MqttBroker* broker, BrokerClient* bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    BrokerStaticOrphanSession* orphan;
#else
    BrokerOrphanSession* orphan;
#endif

    BrokerSubs_RemoveClient(broker, bc);
    if (BROKER_STR_VALID(bc->client_id)) {
#ifdef WOLFMQTT_STATIC_MEMORY
        orphan =
            BrokerStaticOrphan_Find(broker, bc->client_id);
        if (orphan != NULL) {
            BrokerStaticOrphan_DropFull(broker, orphan);
        }
#else
        orphan =
            BrokerOrphan_Find(broker, bc->client_id);
        if (orphan != NULL) {
            BrokerOrphan_DropFull(broker, orphan);
        }
#endif
    }
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* Confirm a snapshotted fan-out destination is still a live client. Writing to
 * one subscriber can drive an lws_service spin whose LWS_CALLBACK_CLOSED fires
 * for a *different* subscriber; only the client whose own write is spinning has
 * ws->processing set and gets deferred removal, so that peer's BrokerClient is
 * unlinked and freed immediately. A destination collected before the write must
 * therefore be re-checked against broker->clients before it is used. Gated on
 * clients_gen so the common (nothing removed) case stays O(1). */
static int BrokerClients_StillLinked(const MqttBroker* broker,
    const BrokerClient* bc)
{
    const BrokerClient* cur = broker->clients;
    while (cur != NULL) {
        if (cur == bc) {
            return 1;
        }
        cur = cur->next;
    }
    return 0;
}

/* One resolved fan-out destination. Collected in a pass that performs no
 * writes, so the walk of broker->subs cannot be disturbed part way through and
 * the BrokerSub nodes are never dereferenced again once delivery starts. */
typedef struct BrokerFanoutTarget {
    BrokerClient* client;
    MqttQoS       qos;      /* already narrowed against the subscription */
    byte          retain;   /* RETAIN to forward (Retain As Published) */
} BrokerFanoutTarget;

/* Destinations a fan-out can hold without allocating. Sized for the common
 * handful of subscribers on a topic; beyond it the list moves to the heap. */
#ifndef BROKER_FANOUT_STACK_TARGETS
    #define BROKER_FANOUT_STACK_TARGETS 16
#endif

/* Growable destination list backed by a caller-supplied stack array. `heap` is
 * non-NULL once it has outgrown that array, and `truncated` records that an
 * allocation failed so the caller can report the dropped deliveries rather than
 * silently fanning out to a subset. */
typedef struct BrokerFanoutList {
    BrokerFanoutTarget* items;
    BrokerFanoutTarget* heap;
    int count;
    int cap;
    int truncated;
} BrokerFanoutList;

static void BrokerFanout_Init(BrokerFanoutList* fl, BrokerFanoutTarget* stack,
    int cap)
{
    fl->items = stack;
    fl->heap = NULL;
    fl->count = 0;
    fl->cap = cap;
    fl->truncated = 0;
}

static void BrokerFanout_Add(BrokerFanoutList* fl, BrokerClient* client,
    MqttQoS qos, byte retain)
{
    if (fl->truncated) {
        return;
    }
    if (fl->count == fl->cap) {
        int new_cap = fl->cap * 2;
        BrokerFanoutTarget* grown = (BrokerFanoutTarget*)WOLFMQTT_MALLOC(
            (size_t)new_cap * sizeof(BrokerFanoutTarget));
        if (grown == NULL) {
            fl->truncated = 1;
            return;
        }
        XMEMCPY(grown, fl->items,
            (size_t)fl->count * sizeof(BrokerFanoutTarget));
        if (fl->heap != NULL) {
            WOLFMQTT_FREE(fl->heap);
        }
        fl->heap = grown;
        fl->items = grown;
        fl->cap = new_cap;
    }
    fl->items[fl->count].client = client;
    fl->items[fl->count].qos = qos;
    fl->items[fl->count].retain = retain;
    fl->count++;
}

static void BrokerFanout_Free(BrokerFanoutList* fl)
{
    if (fl->heap != NULL) {
        WOLFMQTT_FREE(fl->heap);
        fl->heap = NULL;
    }
    fl->items = NULL;
    fl->count = 0;
    fl->cap = 0;
}
#endif

#ifdef WOLFMQTT_V5
/* [MQTT-3.8.3-3] No Local: never forward an Application Message to a
 * subscription owned by the ClientID that published it. */
static int BrokerSub_NoLocalSkip(const BrokerSub* sub, const BrokerClient* pub)
{
    if ((sub->options & MQTT_SUBSCRIBE_NO_LOCAL) == 0 || pub == NULL) {
        return 0;
    }
    if (sub->client == pub) {
        return 1;
    }
    return (BROKER_STR_VALID(sub->client_id) &&
            BROKER_STR_VALID(pub->client_id) &&
            XSTRCMP(sub->client_id, pub->client_id) == 0);
}

/* [MQTT-3.8.3-3] No Local by the publishing ClientID alone, for a Will
 * whose connection may already be gone. */
static int BrokerSub_NoLocalSkipId(const BrokerSub* sub, const char* pub_id)
{
    return ((sub->options & MQTT_SUBSCRIBE_NO_LOCAL) != 0 &&
            pub_id != NULL && pub_id[0] != '\0' &&
            BROKER_STR_VALID(sub->client_id) &&
            XSTRCMP(sub->client_id, pub_id) == 0);
}

/* Marks a queued delivery's RETAIN as coming from Retain As Published, as
 * opposed to a retained message sent for a new subscription. Only RETAIN
 * != 0 reaches the wire; the mark lets a v3.1.1 resume of the Session drop
 * it (see BrokerSession_DropV5Options). */
#define BROKER_RETAIN_FROM_RAP 0x02

/* [MQTT-3.3.1-12] / [MQTT-3.3.1-13] RETAIN on a forwarded PUBLISH is 0 unless
 * the subscription set Retain As Published. */
static byte BrokerSub_FwdRetain(const BrokerSub* sub, byte retain)
{
    return ((sub->options & MQTT_SUBSCRIBE_RETAIN_AS_PUBLISHED) != 0 &&
            retain != 0) ? (byte)(1 | BROKER_RETAIN_FROM_RAP) : 0;
}
#else
/* v3.1.1 has no subscription options: forward everything with RETAIN 0. */
#define BrokerSub_NoLocalSkip(sub, pub) 0
#define BrokerSub_NoLocalSkipId(sub, pub_id) 0
#define BrokerSub_FwdRetain(sub, retain) ((byte)0)
#endif

static int BrokerSubs_Add(MqttBroker* broker, BrokerClient* bc,
    const char* filter, word16 filter_len, MqttQoS qos, byte options)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerSub* cur = broker->subs;
#endif
    BrokerSub* sub = NULL;
    int rc = MQTT_CODE_SUCCESS;

    /* Check for existing subscription to same filter by same client */
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        if (broker->subs[i].in_use && broker->subs[i].client == bc &&
            (word16)XSTRLEN(broker->subs[i].filter) == filter_len &&
            XMEMCMP(broker->subs[i].filter, filter, filter_len) == 0) {
            broker->subs[i].qos = qos;
            broker->subs[i].options = options;
            WBLOG_INFO(broker, "broker: sub update sock=%d filter=%s qos=%d",
                (int)bc->sock, BrokerLog_Sanitize(broker->subs[i].filter), qos);
            return MQTT_CODE_SUCCESS;
        }
    }
#else
    while (cur) {
        if (cur->client == bc && cur->filter != NULL &&
            (word16)XSTRLEN(cur->filter) == filter_len &&
            XMEMCMP(cur->filter, filter, filter_len) == 0) {
            cur->qos = qos;
            cur->options = options;
            WBLOG_INFO(broker, "broker: sub update sock=%d filter=%s qos=%d",
                (int)bc->sock, BrokerLog_Sanitize(cur->filter), qos);
            return MQTT_CODE_SUCCESS;
        }
        cur = cur->next;
    }
#endif

    /* Per-client cap: prevent a single client from occupying the whole shared
     * subscription table and denying SUBSCRIBE to other clients. */
    if (bc->sub_count >= BROKER_MAX_SUBS_PER_CLIENT) {
        WBLOG_ERR(broker, "broker: sub cap reached sock=%d (max %d)",
            (int)bc->sock, BROKER_MAX_SUBS_PER_CLIENT);
        return MQTT_CODE_ERROR_MEMORY;
    }

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        if (!broker->subs[i].in_use) {
            sub = &broker->subs[i];
            break;
        }
    }
    if (sub == NULL) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        if (filter_len >= BROKER_MAX_FILTER_LEN) {
            rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
    }
    if (rc == MQTT_CODE_SUCCESS) {
        XMEMSET(sub, 0, sizeof(*sub));
        sub->in_use = 1;
        XMEMCPY(sub->filter, filter, filter_len);
        sub->filter[filter_len] = '\0';
    }
#else
    sub = (BrokerSub*)WOLFMQTT_MALLOC(sizeof(BrokerSub));
    if (sub == NULL) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        XMEMSET(sub, 0, sizeof(*sub));
        sub->filter = (char*)WOLFMQTT_MALLOC(filter_len + 1);
        if (sub->filter == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
    if (rc == MQTT_CODE_SUCCESS) {
        XMEMCPY(sub->filter, filter, filter_len);
        sub->filter[filter_len] = '\0';
    }
#endif

    if (rc == MQTT_CODE_SUCCESS) {
        sub->client = bc;
        sub->qos = qos;
        sub->options = options;
        /* Store client_id for session persistence */
#ifdef WOLFMQTT_STATIC_MEMORY
        if (BROKER_STR_VALID(bc->client_id)) {
            int id_len = (int)XSTRLEN(bc->client_id);
            if (id_len >= BROKER_MAX_CLIENT_ID_LEN) {
                id_len = BROKER_MAX_CLIENT_ID_LEN - 1;
            }
            XMEMCPY(sub->client_id, bc->client_id, (size_t)id_len);
            sub->client_id[id_len] = '\0';
        }
#else
        if (BROKER_STR_VALID(bc->client_id)) {
            int id_len = (int)XSTRLEN(bc->client_id);
            sub->client_id = (char*)WOLFMQTT_MALLOC((size_t)id_len + 1);
            if (sub->client_id != NULL) {
                XMEMCPY(sub->client_id, bc->client_id, (size_t)id_len + 1);
            }
            else {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
#endif
    }
#ifndef WOLFMQTT_STATIC_MEMORY
    if (rc == MQTT_CODE_SUCCESS) {
        sub->next = broker->subs;
        broker->subs = sub;
        broker->subs_gen++;
    }
    else if (sub != NULL) {
        if (sub->filter != NULL) {
            BROKER_FORCE_ZERO(sub->filter, (size_t)filter_len + 1);
            WOLFMQTT_FREE(sub->filter);
        }
        WOLFMQTT_FREE(sub);
    }
#endif
    if (rc == MQTT_CODE_SUCCESS) {
        bc->sub_count++;
        WBLOG_INFO(broker, "broker: sub add sock=%d filter=%s qos=%d",
            (int)bc->sock, BrokerLog_Sanitize(sub->filter), qos);
        /* 1 = newly created (vs. 0 = updated), for Retain Handling = 1. */
        return 1;
    }
    return rc;
}

/* Remove the subscription owned by 'bc' whose Topic Filter matches exactly.
 * Returns 1 if a matching subscription was found and removed, 0 if this
 * client had no matching subscription. Note this is a boolean result, not
 * the MQTT_CODE_SUCCESS(0) / negative-error convention used elsewhere. */
static int BrokerSubs_Remove(MqttBroker* broker, BrokerClient* bc,
    const char* filter, word16 filter_len)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerSub *cur;
    BrokerSub *prev = NULL;
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        BrokerSub* s = &broker->subs[i];
        if (s->in_use && s->client == bc &&
            s->filter[0] != '\0' &&
            (word16)XSTRLEN(s->filter) == filter_len &&
            XMEMCMP(s->filter, filter, filter_len) == 0) {
            WBLOG_INFO(broker, "broker: sub remove sock=%d filter=%s",
                (int)bc->sock, BrokerLog_Sanitize(s->filter));
            XMEMSET(s, 0, sizeof(BrokerSub));
            if (bc->sub_count > 0) {
                bc->sub_count--;
            }
            return 1;
        }
    }
#else
    cur = broker->subs;
    while (cur) {
        BrokerSub* next = cur->next;
        if (cur->client == bc &&
            cur->filter != NULL &&
            (word16)XSTRLEN(cur->filter) == filter_len &&
            XMEMCMP(cur->filter, filter, filter_len) == 0) {
            if (prev) {
                prev->next = next;
            }
            else {
                broker->subs = next;
            }
            WBLOG_INFO(broker, "broker: sub remove sock=%d filter=%s",
                (int)bc->sock, BrokerLog_Sanitize(cur->filter));
            BROKER_FORCE_ZERO(cur->filter, XSTRLEN(cur->filter) + 1);
            WOLFMQTT_FREE(cur->filter);
            if (cur->client_id) {
                BROKER_FORCE_ZERO(cur->client_id,
                    XSTRLEN(cur->client_id) + 1);
                WOLFMQTT_FREE(cur->client_id);
            }
            WOLFMQTT_FREE(cur);
            broker->subs_gen++;
            if (bc->sub_count > 0) {
                bc->sub_count--;
            }
            return 1;
        }
        prev = cur;
        cur = next;
    }
#endif
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Packet ID generation                                                        */
/* -------------------------------------------------------------------------- */
#ifdef WOLFMQTT_STATIC_MEMORY
static word16 BrokerNextPacketId(MqttBroker* broker)
{
    word16 id = broker->next_packet_id;

    if (id == 0) {
        id = 1;
    }
    broker->next_packet_id = (word16)(id + 1);
    if (broker->next_packet_id == 0) {
        broker->next_packet_id = 1;
    }
    return id;
}

/* Outbound Packet Identifier occupancy for the static-memory fan-out, which
 * has no per-subscriber queue to derive it from. [MQTT-2.3.1-4] holds a Server
 * sending a QoS > 0 PUBLISH to the same rule as a Client: the identifier stays
 * in use until the matching PUBACK (QoS 1) or PUBCOMP (QoS 2) is processed. */
static int BrokerStaticOutId_InUse(const BrokerClient* bc, word16 packet_id)
{
    int i;

    for (i = 0; i < BROKER_MAX_INFLIGHT_PER_SUB; i++) {
        if (bc->out_inflight[i].packet_id == packet_id) {
            return 1;
        }
    }
    return 0;
}

/* Free the slot only when the acknowledgement matches the QoS the delivery
 * went out with: MQTT 3.1.1 section 4.3.3 completes a QoS 2 delivery with
 * PUBCOMP, so a PUBACK naming that identifier must not release it while
 * PUBREC/PUBREL/PUBCOMP are still outstanding. */
static void BrokerStaticOutId_Release(BrokerClient* bc, word16 packet_id,
    MqttQoS qos)
{
    int i;

    if (bc == NULL || packet_id == 0) {
        return;
    }
    for (i = 0; i < BROKER_MAX_INFLIGHT_PER_SUB; i++) {
        if (bc->out_inflight[i].packet_id == packet_id &&
                bc->out_inflight[i].qos == (byte)qos) {
            bc->out_inflight[i].packet_id = 0;
            bc->out_inflight[i].qos = (byte)MQTT_QOS_0;
            return;
        }
    }
}

/* Pick an identifier this subscriber is not already waiting on and record it.
 * Returns 0 when every value is outstanding or the table is full, which the
 * callers treat as "cannot deliver this QoS > 0 PUBLISH now" rather than
 * reusing an identifier the client has not acknowledged. */
static word16 BrokerStaticOutId_Take(MqttBroker* broker, BrokerClient* bc,
    MqttQoS qos)
{
    word16 candidate;
    word16 first;
    int i;

    if (broker == NULL || bc == NULL) {
        return 0;
    }
    for (i = 0; i < BROKER_MAX_INFLIGHT_PER_SUB; i++) {
        if (bc->out_inflight[i].packet_id == 0) {
            break;
        }
    }
    if (i == BROKER_MAX_INFLIGHT_PER_SUB) {
        return 0; /* every in-flight slot is taken */
    }

    candidate = broker->next_packet_id;
    if (candidate == 0) {
        candidate = 1;
    }
    first = candidate;
    do {
        if (!BrokerStaticOutId_InUse(bc, candidate)) {
            broker->next_packet_id = (word16)(candidate + 1);
            if (broker->next_packet_id == 0) {
                broker->next_packet_id = 1;
            }
            bc->out_inflight[i].packet_id = candidate;
            bc->out_inflight[i].qos = (byte)qos;
            return candidate;
        }
        candidate++;
        if (candidate == 0) {
            candidate = 1;
        }
    } while (candidate != first);

    return 0;
}

/* Live delivery queue for a connected Session without a persistent carrier.
 * Once the publisher has been acknowledged the message is part of every
 * matching Session [MQTT-4.5.0-1], so a delivery the in-flight window cannot
 * take yet waits here, in order, instead of being dropped. */
#define BROKER_STATIC_LIVE_SEND   0
#define BROKER_STATIC_LIVE_QUEUED 1
#define BROKER_STATIC_LIVE_FULL   2

/* May another QoS 1/2 PUBLISH be sent to bc now? Bounded by the identifier
 * table and by the v5 Receive Maximum [MQTT-3.3.4-9]. */
static int BrokerStaticLive_WindowOpen(const BrokerClient* bc)
{
    int i;
    int n = 0;

    for (i = 0; i < BROKER_MAX_INFLIGHT_PER_SUB; i++) {
        if (bc->out_inflight[i].packet_id != 0) {
            n++;
        }
    }
    if (n >= BROKER_MAX_INFLIGHT_PER_SUB) {
        return 0;
    }
    if (bc->static_client_receive_max != 0 &&
            n >= (int)bc->static_client_receive_max) {
        return 0;
    }
    return 1;
}

static void BrokerStaticLive_RemoveAt(BrokerClient* bc, int index)
{
    int i;

    if (index < 0 || index >= bc->live_q_count) {
        return;
    }
    for (i = index; i + 1 < bc->live_q_count; i++) {
        bc->live_q[i] = bc->live_q[i + 1];
    }
    bc->live_q_count--;
    BROKER_FORCE_ZERO(&bc->live_q[bc->live_q_count], sizeof(bc->live_q[0]));
}

/* MQTT 5.0 section 3.3.2.3.3: a waiting copy whose Message Expiry Interval
 * has passed is not delivered. */
static void BrokerStaticLive_RemoveExpired(BrokerClient* bc,
    WOLFMQTT_BROKER_TIME_T now)
{
    int i = 0;

    while (i < bc->live_q_count) {
        if (BrokerStaticOutPub_Expired(&bc->live_q[i], now)) {
            BrokerStaticLive_RemoveAt(bc, i);
        }
        else {
            i++;
        }
    }
}

/* Decide how a delivery to connected bc goes out. Returns
 * BROKER_STATIC_LIVE_SEND with *packet_id set (0 for QoS 0) when it may be
 * written now, BROKER_STATIC_LIVE_QUEUED when it was kept for the drain,
 * BROKER_STATIC_LIVE_FULL when the queue has no free entry, or a negative
 * code when this message cannot be held, such as one larger than an entry. */
static int BrokerStaticLive_Admit(MqttBroker* broker, BrokerClient* bc,
    const char* topic, const byte* payload, word32 payload_len, MqttQoS qos,
    byte retain
#ifdef WOLFMQTT_V5
    , MqttProp* props
#endif
    , word16* packet_id)
{
    WOLFMQTT_BROKER_TIME_T now;
    int rc;

    *packet_id = 0;
    if (qos == MQTT_QOS_0) {
        return BROKER_STATIC_LIVE_SEND;
    }
    now = WOLFMQTT_BROKER_GET_TIME_S();
    BrokerStaticLive_RemoveExpired(bc, now);
    /* Anything already waiting goes first to keep the delivery order
     * [MQTT-4.6.0-6]. */
    if (bc->live_q_count == 0 && BrokerStaticLive_WindowOpen(bc)) {
        *packet_id = BrokerStaticOutId_Take(broker, bc, qos);
        if (*packet_id != 0) {
            return BROKER_STATIC_LIVE_SEND;
        }
    }
    if (bc->live_q_count >= BROKER_MAX_STATIC_LIVE_MSGS) {
        return BROKER_STATIC_LIVE_FULL;
    }
    rc = BrokerStaticOutPub_Fill(&bc->live_q[bc->live_q_count], topic,
        payload, payload_len, qos, retain
#ifdef WOLFMQTT_V5
        , props
#endif
        , now);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    bc->live_q_count++;
    return BROKER_STATIC_LIVE_QUEUED;
}

/* Send waiting deliveries while the in-flight window has room. */
static void BrokerStaticLive_Drain(MqttBroker* broker, BrokerClient* bc)
{
    BrokerStaticOutPub* entry;
    WOLFMQTT_BROKER_TIME_T now;
    int enc_rc;
    int wr_rc;
    MqttQoS qos;
#ifdef WOLFMQTT_V5
    byte wire_has_expiry;
    word32 wire_expiry_sec;
#endif

    while (bc->live_q_count > 0) {
        if (!bc->connected || !BrokerStaticClient_TransportActive(bc) ||
                bc->client.write.pos != 0) {
            return;
        }
        entry = &bc->live_q[0];
        now = WOLFMQTT_BROKER_GET_TIME_S();
        if (BrokerStaticOutPub_Expired(entry, now)) {
            BrokerStaticLive_RemoveAt(bc, 0);
            continue;
        }
        if (!BrokerStaticLive_WindowOpen(bc)) {
            return;
        }
        qos = entry->qos;
        entry->packet_id = BrokerStaticOutId_Take(broker, bc, qos);
        if (entry->packet_id == 0) {
            return;
        }
        enc_rc = BrokerStaticOutPub_Encode(broker, bc, entry, now
#ifdef WOLFMQTT_V5
            , &wire_has_expiry, &wire_expiry_sec
#endif
            );
        if (enc_rc <= 0) {
            /* Never reached the wire, so no acknowledgement will free the
             * identifier [MQTT-2.3.1-3]. */
            BrokerStaticOutId_Release(bc, entry->packet_id, qos);
            BrokerStaticLive_RemoveAt(bc, 0);
            continue;
        }
        BrokerStaticLive_RemoveAt(bc, 0);
        wr_rc = BrokerClient_WriteDirect(bc, enc_rc);
        if (wr_rc != enc_rc) {
            /* Same as the direct fan-out: a short write ends the connection,
             * and with it this non-persistent Session. */
            BrokerStaticClient_Close(broker, bc);
        }
        BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
        if (wr_rc != enc_rc) {
            return;
        }
    }
}
#else
static int BrokerPacketIdInQueue(const BrokerOutPub* out_q, word16 packet_id)
{
    const BrokerOutPub* out;

    for (out = out_q; out != NULL; out = out->next) {
        if (out->packet_id == packet_id) {
            return 1;
        }
    }
    return 0;
}

static word16 BrokerNextPacketIdForQueue(MqttBroker* broker,
    const BrokerOutPub* out_q)
{
    word16 candidate = broker->next_packet_id;
    word16 first;

    if (candidate == 0) {
        candidate = 1;
    }
    first = candidate;
    do {
        if (!BrokerPacketIdInQueue(out_q, candidate)) {
            /* Packet Identifiers are scoped to one client session
             * [MQTT-2.2.1-4]. */
            broker->next_packet_id = (word16)(candidate + 1);
            if (broker->next_packet_id == 0) {
                broker->next_packet_id = 1;
            }
            return candidate;
        }
        candidate++;
        if (candidate == 0) {
            candidate = 1;
        }
    } while (candidate != first);

    return 0;
}
#endif /* WOLFMQTT_STATIC_MEMORY */

/* -------------------------------------------------------------------------- */
/* Client lookup by ID                                                         */
/* -------------------------------------------------------------------------- */
static BrokerClient* BrokerClient_FindByClientId(MqttBroker* broker,
    const char* client_id, BrokerClient* exclude)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerClient* bc;
#endif

    if (broker == NULL || client_id == NULL || client_id[0] == '\0') {
        return NULL;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
        BrokerClient* bc = &broker->clients[i];
        if (!bc->in_use) continue;
        if (bc != exclude && BROKER_STR_VALID(bc->client_id) &&
            XSTRCMP(bc->client_id, client_id) == 0) {
            return bc;
        }
    }
#else
    bc = broker->clients;
    while (bc) {
        if (bc != exclude && BROKER_STR_VALID(bc->client_id) &&
            XSTRCMP(bc->client_id, client_id) == 0) {
            return bc;
        }
        bc = bc->next;
    }
#endif
    return NULL;
}

/* -------------------------------------------------------------------------- */
/* Subscription helpers for clean session                                      */
/* -------------------------------------------------------------------------- */
static void BrokerSubs_RemoveByClientId(MqttBroker* broker,
    const char* client_id)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerSub* cur;
    BrokerSub* prev = NULL;
#endif

    if (broker == NULL || client_id == NULL || client_id[0] == '\0') {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        BrokerSub* s = &broker->subs[i];
        if (!s->in_use) continue;
        /* Check active client subs */
        if (s->client != NULL &&
            s->client->client_id[0] != '\0' &&
            XSTRCMP(s->client->client_id, client_id) == 0) {
            XMEMSET(s, 0, sizeof(BrokerSub));
        }
        /* Check orphaned subs (stored client_id) */
        else if (s->client == NULL &&
            BROKER_STR_VALID(s->client_id) &&
            XSTRCMP(s->client_id, client_id) == 0) {
            XMEMSET(s, 0, sizeof(BrokerSub));
        }
    }
#else
    cur = broker->subs;
    while (cur) {
        BrokerSub* next = cur->next;
        int remove = 0;
        /* Check active client subs */
        if (cur->client != NULL && cur->client->client_id != NULL &&
            XSTRCMP(cur->client->client_id, client_id) == 0) {
            remove = 1;
        }
        /* Check orphaned subs (stored client_id) */
        else if (cur->client == NULL &&
            BROKER_STR_VALID(cur->client_id) &&
            XSTRCMP(cur->client_id, client_id) == 0) {
            remove = 1;
        }
        if (remove) {
            if (prev) {
                prev->next = next;
            }
            else {
                broker->subs = next;
            }
            if (cur->filter) {
                BROKER_FORCE_ZERO(cur->filter, XSTRLEN(cur->filter) + 1);
                WOLFMQTT_FREE(cur->filter);
            }
            if (cur->client_id) {
                BROKER_FORCE_ZERO(cur->client_id,
                    XSTRLEN(cur->client_id) + 1);
                WOLFMQTT_FREE(cur->client_id);
            }
            WOLFMQTT_FREE(cur);
            broker->subs_gen++;
        }
        else {
            prev = cur;
        }
        cur = next;
    }
#endif
}

/* Reattach orphaned (or active-takeover) subscriptions for `client_id` to
 * `new_bc`. Returns the number of reassociated subscriptions; the caller
 * uses a non-zero return as the [MQTT-3.2.2-2] "stored session state was
 * resumed" signal for CONNACK Session Present. */
static int BrokerSubs_ReassociateClient(MqttBroker* broker,
    const char* client_id, BrokerClient* new_bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerSub* s;
#endif

    int count = 0;
    if (broker == NULL || client_id == NULL || client_id[0] == '\0' ||
        new_bc == NULL) {
        return 0;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        BrokerSub* s = &broker->subs[i];
        if (!s->in_use) continue;
        /* Check orphaned subs (client=NULL, client_id stored in sub) */
        if (s->client == NULL && BROKER_STR_VALID(s->client_id) &&
            XSTRCMP(s->client_id, client_id) == 0) {
            s->client = new_bc;
            count++;
        }
        /* Check subs with active client (takeover scenario) */
        else if (s->client != NULL && BROKER_STR_VALID(s->client->client_id) &&
            XSTRCMP(s->client->client_id, client_id) == 0) {
            s->client = new_bc;
            count++;
        }
    }
#else
    s = broker->subs;
    while (s) {
        /* Check orphaned subs (client=NULL, client_id stored in sub) */
        if (s->client == NULL && BROKER_STR_VALID(s->client_id) &&
            XSTRCMP(s->client_id, client_id) == 0) {
            s->client = new_bc;
            count++;
        }
        /* Check subs with active client (takeover scenario) */
        else if (s->client != NULL && BROKER_STR_VALID(s->client->client_id) &&
            XSTRCMP(s->client->client_id, client_id) == 0) {
            s->client = new_bc;
            count++;
        }
        s = s->next;
    }
#endif
    if (count > 0) {
        /* The new client now owns these subs; reflect them in its cap count
         * so a reconnect cannot be used to exceed BROKER_MAX_SUBS_PER_CLIENT. */
        new_bc->sub_count += count;
        WBLOG_INFO(broker, "broker: reassociated %d subs for client_id=%s",
            count, BrokerLog_Sanitize(client_id));
    }
    return count;
}

#ifdef WOLFMQTT_V5
/* A v3.1.1 (or 3.1) CONNECT resumed a Session that may have been created
 * under v5. Those protocols have no subscription options, and RETAIN must
 * be 0 on a PUBLISH forwarded for an established subscription
 * [MQTT-3.3.1-9]: clear No Local and Retain As Published from the resumed
 * subscriptions, and drop a Retain As Published RETAIN from deliveries
 * queued under them. A retained message queued for a new subscription keeps
 * its RETAIN [MQTT-3.3.1-8]. */
static void BrokerSession_DropV5Options(MqttBroker* broker, BrokerClient* bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
    BrokerStaticOrphanSession* orphan;
#else
    BrokerSub* s;
    BrokerOutPub* e;
#endif
    int changed = 0;

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        BrokerSub* s = &broker->subs[i];
        if (s->in_use && s->client == bc && s->options != 0) {
            s->options = 0;
            changed = 1;
        }
    }
    orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
    if (orphan != NULL) {
        for (i = 0; i < orphan->out_q_count; i++) {
            if ((orphan->out_q[i].retain & BROKER_RETAIN_FROM_RAP) != 0) {
                orphan->out_q[i].retain = 0;
            }
        }
    }
#else
    for (s = broker->subs; s != NULL; s = s->next) {
        if (s->client == bc && s->options != 0) {
            s->options = 0;
            changed = 1;
        }
    }
    for (e = bc->out_q_head; e != NULL; e = e->next) {
        if ((e->retain & BROKER_RETAIN_FROM_RAP) != 0) {
            e->retain = 0;
        #ifdef WOLFMQTT_BROKER_PERSIST
            /* The stored copy is kept until the delivery's terminal
             * acknowledgement. Rewrite it so a restart cannot restore the
             * marker and send RETAIN through a subscription whose Retain As
             * Published is now 0 [MQTT-3.3.1-12]. */
            if (e->qos > MQTT_QOS_0 && BROKER_STR_VALID(bc->client_id)) {
                (void)BrokerPersist_PutOutPub(broker, bc->client_id, e);
            }
        #endif
        }
    }
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
    if (changed && bc->session_expiry_sec != 0 &&
            BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_PutSubs(broker, bc->client_id);
    }
#else
    (void)changed;
#endif
}
#endif /* WOLFMQTT_V5 */

/* -------------------------------------------------------------------------- */
/* Retained message management                                                 */
/* -------------------------------------------------------------------------- */
#ifdef WOLFMQTT_BROKER_RETAINED
#ifdef WOLFMQTT_BROKER_PERSIST
/* Retire the stored record behind a retained message that expiry is about to
 * drop from RAM. A backend refusal is reported rather than swallowed; the
 * restore sweep retries it on the next start. */
static void BrokerRetained_PersistExpired(MqttBroker* broker,
    const char* topic)
{
    if (BrokerPersist_DelRetained(broker, topic) != 0) {
        WBLOG_ERR(broker, "broker: retained expiry persist delete failed "
            "topic=%s", BrokerLog_Sanitize(topic));
    }
}
#else
    #define BrokerRetained_PersistExpired(b, t) \
        do { (void)(b); (void)(t); } while (0)
#endif

#ifndef WOLFMQTT_STATIC_MEMORY
/* Release a dynamic retained message's Properties copy (none before v5). */
static void BrokerRetained_FreeProps(BrokerRetainedMsg* msg)
{
#ifdef WOLFMQTT_V5
    if (msg->props != NULL) {
        BROKER_FORCE_ZERO(msg->props, msg->props_len);
        WOLFMQTT_FREE(msg->props);
        msg->props = NULL;
    }
    msg->props_len = 0;
#else
    (void)msg;
#endif
}
#endif

/* Free retained messages whose v5 Message Expiry Interval has elapsed so they
 * stop occupying a slot / the retained_count cap. Delivery also reaps expired
 * entries, but a publisher can hit the cap with only-expired entries before any
 * subscription triggers that path. */
static void BrokerRetained_ReapExpired(MqttBroker* broker,
    WOLFMQTT_BROKER_TIME_T now)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
    for (i = 0; i < BROKER_MAX_RETAINED; i++) {
        BrokerRetainedMsg* rm = &broker->retained[i];
        /* now >= store_time guards the unsigned subtraction so a backward
         * clock step reads as "not expired" instead of wrapping huge. */
        if (rm->in_use && rm->expiry_sec > 0 &&
            now >= rm->store_time &&
            (now - rm->store_time) > rm->expiry_sec) {
            WBLOG_DBG(broker, "broker: retained expired topic=%s",
                BrokerLog_Sanitize(rm->topic));
            BrokerRetained_PersistExpired(broker, rm->topic);
            BROKER_FORCE_ZERO(rm, sizeof(BrokerRetainedMsg));
        }
    }
#else
    BrokerRetainedMsg* cur;
    BrokerRetainedMsg* prev = NULL;

    /* A delivery loop may hold node pointers; defer to its post-loop reap. */
    if (broker->retained_delivering > 0) {
        return;
    }
    cur = broker->retained;
    while (cur != NULL) {
        BrokerRetainedMsg* next = cur->next;
        if (cur->expiry_sec > 0 &&
            now >= cur->store_time &&
            (now - cur->store_time) > cur->expiry_sec) {
            WBLOG_DBG(broker, "broker: retained expired topic=%s",
                BrokerLog_Sanitize(cur->topic));
            BrokerRetained_PersistExpired(broker, cur->topic);
            if (prev != NULL) {
                prev->next = next;
            }
            else {
                broker->retained = next;
            }
            if (cur->topic != NULL) {
                BROKER_FORCE_ZERO(cur->topic, XSTRLEN(cur->topic) + 1);
                WOLFMQTT_FREE(cur->topic);
            }
            if (cur->payload != NULL) {
                BROKER_FORCE_ZERO(cur->payload, cur->payload_len);
                WOLFMQTT_FREE(cur->payload);
            }
            BrokerRetained_FreeProps(cur);
            WOLFMQTT_FREE(cur);
            if (broker->retained_count > 0) {
                broker->retained_count--;
            }
        }
        else {
            prev = cur;
        }
        cur = next;
    }
#endif
}

#ifdef WOLFMQTT_STATIC_MEMORY
static void BrokerRetained_Delete(MqttBroker* broker, const char* topic);
#endif
#ifdef WOLFMQTT_V5
static int BrokerProps_EncodeForward(const MqttProp* props, byte* buf,
    int skip_expiry);
static int BrokerWill_DecodeProps(const byte* buf, word16 len,
    MqttProp* nodes, int max_nodes);
#ifdef WOLFMQTT_STATIC_MEMORY
static int BrokerWill_CountProps(const MqttProp* props);
#endif
#endif

static int BrokerRetained_Store(MqttBroker* broker, const char* topic,
    const byte* payload, word32 payload_len, MqttQoS qos, word32 expiry_sec
#ifdef WOLFMQTT_V5
    , const MqttProp* props
#endif
    )
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    byte is_new = 0;
    byte* new_payload = NULL;
    BrokerRetainedMsg* cur;
#endif
    BrokerRetainedMsg* msg = NULL;
    int rc = MQTT_CODE_SUCCESS;
#ifdef WOLFMQTT_V5
    int props_len = 0;
#ifndef WOLFMQTT_STATIC_MEMORY
    byte* new_props = NULL;
#endif
#endif

    if (broker == NULL || topic == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

#ifdef WOLFMQTT_V5
    /* MQTT 5.0 section 1.2: the Properties are part of the retained
     * Application Message and go out with it on every later delivery. */
    props_len = BrokerProps_EncodeForward(props, NULL, 1);
    if (props_len < 0 || props_len > 0xFFFF) {
        return (props_len < 0) ? props_len :
            MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
  #ifdef WOLFMQTT_STATIC_MEMORY
    if (props_len > BROKER_MAX_WILL_PROPS_LEN ||
            BrokerWill_CountProps(props) > BROKER_WILL_PROPS_STACK_ENTRIES) {
        /* Retaining is best-effort; keeping the message without its
         * Properties would forward a different one later. This message
         * still replaces the one before it [MQTT-3.3.1-5], so that one must
         * not be served in its place. */
        WBLOG_ERR(broker, "broker: retained properties too large (max %d) "
            "topic=%s", BROKER_MAX_WILL_PROPS_LEN, BrokerLog_Sanitize(topic));
        BrokerRetained_Delete(broker, topic);
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
  #endif
#endif

    /* Drop expired entries first so they do not hold the cap against a new
     * retained message. */
    BrokerRetained_ReapExpired(broker, WOLFMQTT_BROKER_GET_TIME_S());
#ifndef WOLFMQTT_STATIC_MEMORY
    cur = broker->retained;
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
    /* Look for existing retained msg on this topic */
    for (i = 0; i < BROKER_MAX_RETAINED; i++) {
        if (broker->retained[i].in_use &&
            XSTRCMP(broker->retained[i].topic, topic) == 0) {
            msg = &broker->retained[i];
            break;
        }
    }
    /* If not found, find a free slot */
    if (msg == NULL) {
        for (i = 0; i < BROKER_MAX_RETAINED; i++) {
            if (!broker->retained[i].in_use) {
                msg = &broker->retained[i];
                break;
            }
        }
    }
    if (msg == NULL) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        int tlen = (int)XSTRLEN(topic);
        if (tlen >= BROKER_MAX_TOPIC_LEN) {
            rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        else if (payload_len > BROKER_MAX_PAYLOAD_LEN) {
            /* This message still replaces the one before it
             * [MQTT-3.3.1-5], so that one must not be served in its place. */
            WBLOG_ERR(broker, "broker: retained payload too large (max %d) "
                "topic=%s", BROKER_MAX_PAYLOAD_LEN, BrokerLog_Sanitize(topic));
            BrokerRetained_Delete(broker, topic);
            rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMSET(msg, 0, sizeof(*msg));
            msg->in_use = 1;
            XMEMCPY(msg->topic, topic, (size_t)tlen);
            msg->topic[tlen] = '\0';
            if (payload_len > 0 && payload != NULL) {
                XMEMCPY(msg->payload, payload, payload_len);
            }
            msg->payload_len = payload_len;
        #ifdef WOLFMQTT_V5
            if (props_len > 0) {
                (void)BrokerProps_EncodeForward(props, msg->props, 1);
            }
            msg->props_len = (word16)props_len;
        #endif
        }
    }
#else
    while (cur) {
        if (cur->topic != NULL && XSTRCMP(cur->topic, topic) == 0) {
            msg = cur;
            /* Re-publishing this topic cancels a deferred delete, otherwise a
             * later delivery would reap the freshly stored message. */
            msg->pending_delete = 0;
            break;
        }
        cur = cur->next;
    }
    if (msg == NULL) {
        /* Allocate new node + topic */
        int tlen = (int)XSTRLEN(topic);
        /* Cap the dynamic retained list so a client publishing RETAIN=1 to
         * many distinct topics cannot grow it without bound and exhaust the
         * heap; the static path is already bounded by BROKER_MAX_RETAINED. */
        if (broker->retained_count >= BROKER_MAX_RETAINED) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            msg = (BrokerRetainedMsg*)WOLFMQTT_MALLOC(
                sizeof(BrokerRetainedMsg));
            if (msg == NULL) {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMSET(msg, 0, sizeof(*msg));
            msg->topic = (char*)WOLFMQTT_MALLOC((size_t)tlen + 1);
            if (msg->topic == NULL) {
                WOLFMQTT_FREE(msg);
                msg = NULL;
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMCPY(msg->topic, topic, (size_t)tlen);
            msg->topic[tlen] = '\0';
            is_new = 1;
        }
    }
    /* Stage new payload in a temp; only touch the stored message after
     * all allocations succeed, so an OOM cannot destroy the prior one. */
    if (rc == MQTT_CODE_SUCCESS && payload_len > 0 && payload != NULL) {
        new_payload = (byte*)WOLFMQTT_MALLOC(payload_len);
        if (new_payload == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        else {
            XMEMCPY(new_payload, payload, payload_len);
        }
    }
#ifdef WOLFMQTT_V5
    if (rc == MQTT_CODE_SUCCESS && props_len > 0) {
        new_props = (byte*)WOLFMQTT_MALLOC((size_t)props_len);
        if (new_props == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        else {
            (void)BrokerProps_EncodeForward(props, new_props, 1);
        }
    }
    if (rc != MQTT_CODE_SUCCESS && new_payload != NULL) {
        BROKER_FORCE_ZERO(new_payload, payload_len);
        WOLFMQTT_FREE(new_payload);
        new_payload = NULL;
    }
#endif
    if (rc == MQTT_CODE_SUCCESS) {
        if (!is_new && msg->payload != NULL) {
            WOLFMQTT_FREE(msg->payload);
        }
        msg->payload = new_payload;
        msg->payload_len = payload_len;
    #ifdef WOLFMQTT_V5
        if (!is_new && msg->props != NULL) {
            BROKER_FORCE_ZERO(msg->props, msg->props_len);
            WOLFMQTT_FREE(msg->props);
        }
        msg->props = new_props;
        msg->props_len = (word16)props_len;
    #endif
        if (is_new) {
            msg->next = broker->retained;
            broker->retained = msg;
            broker->retained_count++;
        }
    }
    else if (is_new && msg != NULL) {
        if (msg->topic) {
            BROKER_FORCE_ZERO(msg->topic, XSTRLEN(msg->topic) + 1);
            WOLFMQTT_FREE(msg->topic);
        }
        WOLFMQTT_FREE(msg);
    }
#endif

    if (rc == MQTT_CODE_SUCCESS) {
        msg->store_time = WOLFMQTT_BROKER_GET_TIME_S();
        msg->expiry_sec = expiry_sec;
        msg->qos = qos;
        WBLOG_DBG(broker, "broker: retained store topic=%s len=%u qos=%d "
            "expiry=%u",
            BrokerLog_Sanitize(topic), (unsigned)payload_len, (int)qos,
            (unsigned)expiry_sec);
#ifdef WOLFMQTT_BROKER_PERSIST
        (void)BrokerPersist_PutRetained(broker, msg);
#endif
    }
    return rc;
}

static void BrokerRetained_Delete(MqttBroker* broker, const char* topic)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerRetainedMsg* cur;
    BrokerRetainedMsg* prev = NULL;
#endif
    int found = 0;

    if (broker == NULL || topic == NULL) {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_RETAINED; i++) {
        if (broker->retained[i].in_use &&
            XSTRCMP(broker->retained[i].topic, topic) == 0) {
            WBLOG_DBG(broker, "broker: retained delete topic=%s",
                BrokerLog_Sanitize(topic));
            BROKER_FORCE_ZERO(&broker->retained[i], sizeof(BrokerRetainedMsg));
            found = 1;
            break;
        }
    }
#else
    cur = broker->retained;
    while (cur) {
        BrokerRetainedMsg* next = cur->next;
        if (cur->topic != NULL && XSTRCMP(cur->topic, topic) == 0) {
            WBLOG_DBG(broker, "broker: retained delete topic=%s",
                BrokerLog_Sanitize(topic));
            if (broker->retained_delivering > 0) {
                /* A delivery loop is iterating this list (possibly re-entered
                 * via a WebSocket fan-out). Freeing now would invalidate that
                 * loop's saved next pointer; flag for deferred reap
                 * by the delivery loop instead. */
                cur->pending_delete = 1;
                found = 1;
                break;
            }
            if (prev) {
                prev->next = next;
            }
            else {
                broker->retained = next;
            }
            BROKER_FORCE_ZERO(cur->topic, XSTRLEN(cur->topic) + 1);
            WOLFMQTT_FREE(cur->topic);
            if (cur->payload) {
                BROKER_FORCE_ZERO(cur->payload, cur->payload_len);
                WOLFMQTT_FREE(cur->payload);
            }
            BrokerRetained_FreeProps(cur);
            WOLFMQTT_FREE(cur);
            if (broker->retained_count > 0) {
                broker->retained_count--;
            }
            found = 1;
            break;
        }
        prev = cur;
        cur = next;
    }
#endif

#ifdef WOLFMQTT_BROKER_PERSIST
    if (found) {
        (void)BrokerPersist_DelRetained(broker, topic);
    }
#else
    (void)found;
#endif
}

static void BrokerRetained_FreeAll(MqttBroker* broker)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerRetainedMsg *cur = broker->retained;
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_RETAINED; i++) {
        BROKER_FORCE_ZERO(&broker->retained[i], sizeof(BrokerRetainedMsg));
    }
#else
    while (cur) {
        BrokerRetainedMsg* next = cur->next;
        if (cur->topic) {
            BROKER_FORCE_ZERO(cur->topic, XSTRLEN(cur->topic) + 1);
            WOLFMQTT_FREE(cur->topic);
        }
        if (cur->payload) {
            BROKER_FORCE_ZERO(cur->payload, cur->payload_len);
            WOLFMQTT_FREE(cur->payload);
        }
        BrokerRetained_FreeProps(cur);
        WOLFMQTT_FREE(cur);
        cur = next;
    }
    broker->retained = NULL;
    broker->retained_count = 0;
#endif
}
#endif /* WOLFMQTT_BROKER_RETAINED */


/* -------------------------------------------------------------------------- */
/* LWT (Last Will and Testament) helpers                                       */
/* -------------------------------------------------------------------------- */
#if defined(WOLFMQTT_V5) && \
    (defined(WOLFMQTT_BROKER_WILL) || defined(WOLFMQTT_BROKER_RETAINED))
/* Will Properties carried onto the Will PUBLISH. The Will Delay Interval only
 * schedules it (MQTT 5.0 section 3.1.3.2). */
static int BrokerWill_IsPublishProp(const MqttProp* prop)
{
    return (prop->type == MQTT_PROP_PAYLOAD_FORMAT_IND ||
            prop->type == MQTT_PROP_MSG_EXPIRY_INTERVAL ||
            prop->type == MQTT_PROP_CONTENT_TYPE ||
            prop->type == MQTT_PROP_RESP_TOPIC ||
            prop->type == MQTT_PROP_CORRELATION_DATA ||
            prop->type == MQTT_PROP_USER_PROP);
}

/* Encode the properties a PUBLISH forwards to subscribers (MQTT 5.0 section
 * 3.3.2.3), keeping their order [MQTT-3.1.3-10], into buf, or only size them
 * when buf is NULL; skip_expiry leaves out the Message Expiry Interval.
 * Returns the encoded length or a negative error. */
static int BrokerProps_EncodeForward(const MqttProp* props, byte* buf,
    int skip_expiry)
{
    MqttProp one;
    int len = 0;
    int rc = 0;

    for (; props != NULL && rc >= 0; props = props->next) {
        if (BrokerWill_IsPublishProp(props) && !(skip_expiry &&
                props->type == MQTT_PROP_MSG_EXPIRY_INTERVAL)) {
            one = *props;
            one.next = NULL;
            rc = MqttEncode_Props(MQTT_PACKET_TYPE_PUBLISH, &one,
                (buf != NULL) ? &buf[len] : NULL);
            if (rc >= 0) {
                len += rc;
            }
        }
    }
    if (rc >= 0 && len > 0xFFFF) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    return (rc < 0) ? rc : len;
}

#ifdef WOLFMQTT_BROKER_WILL
/* The publishable Will Properties, see BrokerProps_EncodeForward. */
static int BrokerWill_EncodeProps(const MqttProp* props, byte* buf)
{
    return BrokerProps_EncodeForward(props, buf, 0);
}
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
/* Number of publishable Will Properties in props. */
static int BrokerWill_CountProps(const MqttProp* props)
{
    int count = 0;

    for (; props != NULL; props = props->next) {
        if (BrokerWill_IsPublishProp(props)) {
            count++;
        }
    }
    return count;
}
#endif

/* Take one 2-byte-length-prefixed field (MQTT 5.0 section 1.5.4/1.5.6) from
 * buf at *pos. */
static int BrokerWill_TakeField(const byte* buf, word16 len, word16* pos,
    const byte** data, word16* data_len)
{
    if (len - *pos < 2) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    *data_len = (word16)(((word16)buf[*pos] << 8) | buf[*pos + 1]);
    *pos = (word16)(*pos + 2);
    if (len - *pos < *data_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    *data = &buf[*pos];
    *pos = (word16)(*pos + *data_len);
    return 0;
}

/* Rebuild Will Properties written by BrokerWill_EncodeProps as a list in
 * nodes, without the shared property pool, so a Will can always be published
 * with them. String and binary values point into buf, which must outlive the
 * list. With nodes NULL the properties are only counted. Returns the count
 * or a negative error. */
static int BrokerWill_DecodeProps(const byte* buf, word16 len,
    MqttProp* nodes, int max_nodes)
{
    MqttProp* prop = NULL;
    const byte* data;
    word16 data_len;
    word16 pos = 0;
    byte id;
    int count = 0;
    int rc = 0;

    while (rc == 0 && pos < len) {
        id = buf[pos++];
        if (nodes != NULL) {
            if (count >= max_nodes) {
                rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                break;
            }
            prop = &nodes[count];
            XMEMSET(prop, 0, sizeof(*prop));
            prop->type = (MqttPropertyType)id;
            if (count > 0) {
                nodes[count - 1].next = prop;
            }
        }
        switch (id) {
            case MQTT_PROP_PAYLOAD_FORMAT_IND:
                if (len - pos < 1) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
                if (prop != NULL) {
                    prop->data_byte = buf[pos];
                }
                pos++;
                break;
            case MQTT_PROP_MSG_EXPIRY_INTERVAL:
                if (len - pos < 4) {
                    rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                    break;
                }
                if (prop != NULL) {
                    prop->data_int = ((word32)buf[pos] << 24) |
                        ((word32)buf[pos + 1] << 16) |
                        ((word32)buf[pos + 2] << 8) | (word32)buf[pos + 3];
                }
                pos = (word16)(pos + 4);
                break;
            case MQTT_PROP_CONTENT_TYPE:
            case MQTT_PROP_RESP_TOPIC:
                rc = BrokerWill_TakeField(buf, len, &pos, &data, &data_len);
                if (rc == 0 && prop != NULL) {
                    /* The encoder only reads through these pointers. */
                    prop->data_str.str = (char*)data;
                    prop->data_str.len = data_len;
                }
                break;
            case MQTT_PROP_CORRELATION_DATA:
                rc = BrokerWill_TakeField(buf, len, &pos, &data, &data_len);
                if (rc == 0 && prop != NULL) {
                    prop->data_bin.data = (byte*)data;
                    prop->data_bin.len = data_len;
                }
                break;
            case MQTT_PROP_USER_PROP:
                rc = BrokerWill_TakeField(buf, len, &pos, &data, &data_len);
                if (rc == 0 && prop != NULL) {
                    prop->data_str.str = (char*)data;
                    prop->data_str.len = data_len;
                }
                if (rc == 0) {
                    rc = BrokerWill_TakeField(buf, len, &pos, &data,
                        &data_len);
                }
                if (rc == 0 && prop != NULL) {
                    prop->data_str2.str = (char*)data;
                    prop->data_str2.len = data_len;
                }
                break;
            default:
                /* Only publishable Will Properties are ever stored. */
                rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                break;
        }
        if (rc == 0) {
            count++;
        }
    }
    return (rc < 0) ? rc : count;
}
#endif /* WOLFMQTT_V5 && (WILL || RETAINED) */

#ifdef WOLFMQTT_BROKER_WILL
#ifdef WOLFMQTT_V5
/* Keep the publishable Will Properties until the Will is published. */
static int BrokerClient_StoreWillProps(BrokerClient* bc,
    const MqttProp* props)
{
    int len;
    int rc = MQTT_CODE_SUCCESS;

    len = BrokerWill_EncodeProps(props, NULL);
    if (len < 0) {
        rc = len;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    else if (len > BROKER_MAX_WILL_PROPS_LEN) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
#else
    else if (len > 0) {
        bc->will_props = (byte*)WOLFMQTT_MALLOC((size_t)len);
        if (bc->will_props == NULL) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MEMORY);
        }
    }
#endif
    if (rc == MQTT_CODE_SUCCESS && len > 0) {
        rc = BrokerWill_EncodeProps(props, bc->will_props);
        if (rc == len) {
            bc->will_props_len = (word16)len;
            rc = MQTT_CODE_SUCCESS;
        }
        else if (rc >= 0) {
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
        }
    }
    return rc;
}
#endif /* WOLFMQTT_V5 */

static void BrokerClient_ClearWill(BrokerClient* bc)
{
    if (bc == NULL) {
        return;
    }
    bc->has_will = 0;
    bc->will_qos = MQTT_QOS_0;
    bc->will_retain = 0;
    bc->will_delay_sec = 0;
#ifdef WOLFMQTT_V5
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(bc->will_props, sizeof(bc->will_props));
#else
    if (bc->will_props != NULL) {
        BROKER_FORCE_ZERO(bc->will_props, bc->will_props_len);
        WOLFMQTT_FREE(bc->will_props);
        bc->will_props = NULL;
    }
    BrokerClient_FreeWillRsv(bc);
#endif
    bc->will_props_len = 0;
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(bc->will_topic, sizeof(bc->will_topic));
    BROKER_FORCE_ZERO(bc->will_payload, sizeof(bc->will_payload));
    bc->will_payload_len = 0;
#else
    if (bc->will_topic) {
        BROKER_FORCE_ZERO(bc->will_topic, XSTRLEN(bc->will_topic) + 1);
        WOLFMQTT_FREE(bc->will_topic);
        bc->will_topic = NULL;
    }
    if (bc->will_payload) {
        BROKER_FORCE_ZERO(bc->will_payload, bc->will_payload_len);
        WOLFMQTT_FREE(bc->will_payload);
        bc->will_payload = NULL;
    }
    bc->will_payload_len = 0;
#endif
}

/* -------------------------------------------------------------------------- */
/* Pending will management (v5 Will Delay Interval)                            */
/* -------------------------------------------------------------------------- */

#ifndef WOLFMQTT_STATIC_MEMORY
/* Scrub and free a pending Will's stored properties. */
static void BrokerPendingWill_FreeProps(BrokerPendingWill* pw)
{
#ifdef WOLFMQTT_V5
    if (pw->props != NULL) {
        BROKER_FORCE_ZERO(pw->props, pw->props_len);
        WOLFMQTT_FREE(pw->props);
        pw->props = NULL;
    }
    pw->props_len = 0;
#else
    (void)pw;
#endif
}
#endif

#ifdef WOLFMQTT_V5
/* Pending-Will slots already claimed by other ClientIDs: Wills waiting in the
 * pool plus connected clients whose delayed Will will need a slot when their
 * connection ends (with Session Expiry 0 it is published at once instead).
 * This ClientID's own entries are not counted, since its
 * reconnect cancels them. */
static int BrokerPendingWill_Reserved(MqttBroker* broker,
    const BrokerClient* bc)
{
    int n = 0;
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;

    for (i = 0; i < BROKER_MAX_PENDING_WILLS; i++) {
        if (broker->pending_wills[i].in_use &&
                XSTRCMP(broker->pending_wills[i].client_id,
                    bc->client_id) != 0) {
            n++;
        }
    }
    for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
        const BrokerClient* c = &broker->clients[i];
        if (c->in_use && c != bc && c->has_will && c->will_delay_sec > 0 &&
                c->session_expiry_sec != 0 &&
                XSTRCMP(c->client_id, bc->client_id) != 0) {
            n++;
        }
    }
#else
    const BrokerPendingWill* pw;
    const BrokerClient* c;

    for (pw = broker->pending_wills; pw != NULL; pw = pw->next) {
        if (pw->client_id == NULL || bc->client_id == NULL ||
                XSTRCMP(pw->client_id, bc->client_id) != 0) {
            n++;
        }
    }
    for (c = broker->clients; c != NULL; c = c->next) {
        if (c != bc && c->has_will && c->will_delay_sec > 0 &&
                c->session_expiry_sec != 0 &&
                (c->client_id == NULL || bc->client_id == NULL ||
                 XSTRCMP(c->client_id, bc->client_id) != 0)) {
            n++;
        }
    }
#endif
    return n;
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* Allocate the pending-Will record (and its ClientId copy) a delayed Will
 * needs when the connection ends [MQTT-3.1.2-8]. Reserved at CONNECT, so an
 * allocation failure at disconnect cannot publish the Will before its Will
 * Delay Interval; BrokerPendingWill_Add moves the Will into it. */
static int BrokerPendingWill_Reserve(BrokerClient* bc)
{
    BrokerPendingWill* pw = NULL;
    size_t id_len;
    int rc = MQTT_CODE_SUCCESS;

    if (bc->will_rsv == NULL) {
        if (bc->client_id == NULL) {
            rc = MQTT_CODE_ERROR_BAD_ARG;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            pw = (BrokerPendingWill*)WOLFMQTT_MALLOC(sizeof(BrokerPendingWill));
            if (pw == NULL) {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMSET(pw, 0, sizeof(*pw));
            id_len = XSTRLEN(bc->client_id);
            pw->client_id = (char*)WOLFMQTT_MALLOC(id_len + 1);
            if (pw->client_id == NULL) {
                WOLFMQTT_FREE(pw);
                rc = MQTT_CODE_ERROR_MEMORY;
            }
            else {
                XMEMCPY(pw->client_id, bc->client_id, id_len + 1);
                bc->will_rsv = pw;
            }
        }
    }
    return rc;
}
#endif
#endif /* WOLFMQTT_V5 */

/* Add a pending will to be published after delay expires */
static int BrokerPendingWill_Add(MqttBroker* broker, BrokerClient* bc)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerPendingWill* wcur;
    int wcount = 0;
    int moved = 0;
#endif

    BrokerPendingWill* pw = NULL;
    WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
    int rc = MQTT_CODE_SUCCESS;

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_PENDING_WILLS; i++) {
        if (!broker->pending_wills[i].in_use) {
            pw = &broker->pending_wills[i];
            break;
        }
    }
    if (pw == NULL) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    if (rc == MQTT_CODE_SUCCESS) {
        int id_len = (int)XSTRLEN(bc->client_id);
        int t_len = (int)XSTRLEN(bc->will_topic);
        if (id_len >= BROKER_MAX_CLIENT_ID_LEN) {
            rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        else if (t_len >= BROKER_MAX_TOPIC_LEN) {
            rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        else if (bc->will_payload_len > BROKER_MAX_WILL_PAYLOAD_LEN) {
            rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            XMEMSET(pw, 0, sizeof(*pw));
            pw->in_use = 1;
            XMEMCPY(pw->client_id, bc->client_id, id_len);
            pw->client_id[id_len] = '\0';
            XMEMCPY(pw->topic, bc->will_topic, t_len);
            pw->topic[t_len] = '\0';
            if (bc->will_payload_len > 0) {
                XMEMCPY(pw->payload, bc->will_payload,
                    bc->will_payload_len);
                pw->payload_len = bc->will_payload_len;
            }
        #ifdef WOLFMQTT_V5
            if (bc->will_props_len > 0) {
                XMEMCPY(pw->props, bc->will_props, bc->will_props_len);
                pw->props_len = bc->will_props_len;
            }
        #endif
        }
    }
#else
#ifdef WOLFMQTT_V5
    /* A record reserved at CONNECT (and counted by the CONNECT quota check):
     * move the Will into it, allocating nothing. */
    if (bc->will_rsv != NULL) {
        pw = bc->will_rsv;
        bc->will_rsv = NULL;
        pw->topic = bc->will_topic;
        bc->will_topic = NULL;
        pw->payload = bc->will_payload;
        pw->payload_len = bc->will_payload_len;
        bc->will_payload = NULL;
        bc->will_payload_len = 0;
        pw->props = bc->will_props;
        pw->props_len = bc->will_props_len;
        bc->will_props = NULL;
        bc->will_props_len = 0;
        moved = 1;
    }
#endif
    /* Bound the dynamic list: repeated abnormal closes with unique client IDs
     * must not grow pending_wills without limit. When full, fail so the caller
     * publishes the Will immediately instead of retaining it. */
    if (!moved) {
        for (wcur = broker->pending_wills; wcur != NULL; wcur = wcur->next) {
            wcount++;
        }
        if (wcount >= BROKER_MAX_PENDING_WILLS) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
    if (rc == MQTT_CODE_SUCCESS && !moved) {
        pw = (BrokerPendingWill*)WOLFMQTT_MALLOC(sizeof(BrokerPendingWill));
        if (pw == NULL) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
    }
    if (rc == MQTT_CODE_SUCCESS && !moved) {
        int id_len = (int)XSTRLEN(bc->client_id);
        int t_len = (int)XSTRLEN(bc->will_topic);
        XMEMSET(pw, 0, sizeof(*pw));
        pw->client_id = (char*)WOLFMQTT_MALLOC((size_t)id_len + 1);
        if (pw->client_id != NULL) {
            XMEMCPY(pw->client_id, bc->client_id, (size_t)id_len + 1);
        }
        else {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        if (rc == MQTT_CODE_SUCCESS) {
            pw->topic = (char*)WOLFMQTT_MALLOC((size_t)t_len + 1);
            if (pw->topic != NULL) {
                XMEMCPY(pw->topic, bc->will_topic, (size_t)t_len + 1);
            }
            else {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
        if (rc == MQTT_CODE_SUCCESS && bc->will_payload_len > 0) {
            pw->payload = (byte*)WOLFMQTT_MALLOC(bc->will_payload_len);
            if (pw->payload != NULL) {
                XMEMCPY(pw->payload, bc->will_payload, bc->will_payload_len);
                pw->payload_len = bc->will_payload_len;
            }
            else {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
    #ifdef WOLFMQTT_V5
        if (rc == MQTT_CODE_SUCCESS && bc->will_props_len > 0) {
            pw->props = (byte*)WOLFMQTT_MALLOC(bc->will_props_len);
            if (pw->props != NULL) {
                XMEMCPY(pw->props, bc->will_props, bc->will_props_len);
                pw->props_len = bc->will_props_len;
            }
            else {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
        }
    #endif
    }
    if (rc == MQTT_CODE_SUCCESS) {
        pw->next = broker->pending_wills;
        broker->pending_wills = pw;
    }
    else if (pw != NULL) {
        if (pw->topic) {
            BROKER_FORCE_ZERO(pw->topic, XSTRLEN(pw->topic) + 1);
            WOLFMQTT_FREE(pw->topic);
        }
        if (pw->client_id) {
            WOLFMQTT_FREE(pw->client_id);
        }
        if (pw->payload) {
            BROKER_FORCE_ZERO(pw->payload, pw->payload_len);
            WOLFMQTT_FREE(pw->payload);
        }
        BrokerPendingWill_FreeProps(pw);
        WOLFMQTT_FREE(pw);
    }
#endif

    if (rc == MQTT_CODE_SUCCESS) {
        word32 delay_sec = bc->will_delay_sec;
        WOLFMQTT_BROKER_TIME_T max_time = (WOLFMQTT_BROKER_TIME_T)~(WOLFMQTT_BROKER_TIME_T)0;
        pw->qos = bc->will_qos;
        pw->retain = bc->will_retain;
    #ifdef WOLFMQTT_V5
        /* [MQTT-3.1.3.2.2] Publish the Will at the earlier of the Will Delay or
         * Session end. Any finite Session Expiry shorter than the Will Delay
         * wins - including 0 (or absent), which ends the Session at disconnect
         * and so publishes immediately. Only 0xFFFFFFFF (never expires) leaves
         * the full Will Delay authoritative. */
        if (bc->session_expiry_sec != 0xFFFFFFFFu &&
                bc->session_expiry_sec < delay_sec) {
            delay_sec = bc->session_expiry_sec;
        }
    #endif
        /* [MQTT-3.1.2-8] The clock counts whole seconds and the connection
         * ended somewhere within the current one, so a non-zero delay waits
         * one extra tick: the Will is then never published early. */
        if (delay_sec > 0 && delay_sec < 0xFFFFFFFFu) {
            delay_sec++;
        }
        /* Saturate rather than wrap: on a 32-bit WOLFMQTT_BROKER_TIME_T a
         * huge Will Delay could push now+delay below now and make the sweep
         * fire the Will immediately. */
        if ((WOLFMQTT_BROKER_TIME_T)delay_sec > max_time - now) {
            pw->publish_time = max_time;
        }
        else {
            pw->publish_time = now + (WOLFMQTT_BROKER_TIME_T)delay_sec;
        }
        WBLOG_DBG(broker, "broker: will deferred sock=%d client_id=%s delay=%u",
            (int)bc->sock, BrokerLog_Sanitize(bc->client_id),
            (unsigned)delay_sec);
    }
    return rc;
}

/* Cancel a pending will for the given client_id (client reconnected) */
static void BrokerPendingWill_Cancel(MqttBroker* broker,
    const char* client_id)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerPendingWill* pw;
    BrokerPendingWill* prev = NULL;
#endif

    if (broker == NULL || client_id == NULL) {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_PENDING_WILLS; i++) {
        if (broker->pending_wills[i].in_use &&
            XSTRCMP(broker->pending_wills[i].client_id, client_id) == 0) {
            WBLOG_DBG(broker, "broker: will cancelled client_id=%s",
                BrokerLog_Sanitize(client_id));
            BROKER_FORCE_ZERO(&broker->pending_wills[i],
                sizeof(BrokerPendingWill));
            return;
        }
    }
#else
    pw = broker->pending_wills;
    while (pw) {
        BrokerPendingWill* next = pw->next;
        if (pw->client_id != NULL &&
            XSTRCMP(pw->client_id, client_id) == 0) {
            WBLOG_DBG(broker, "broker: will cancelled client_id=%s",
                BrokerLog_Sanitize(client_id));
            if (prev) {
                prev->next = next;
            }
            else {
                broker->pending_wills = next;
            }
            WOLFMQTT_FREE(pw->client_id);
            if (pw->topic) {
                BROKER_FORCE_ZERO(pw->topic, XSTRLEN(pw->topic) + 1);
                WOLFMQTT_FREE(pw->topic);
            }
            if (pw->payload) {
                BROKER_FORCE_ZERO(pw->payload, pw->payload_len);
                WOLFMQTT_FREE(pw->payload);
            }
            BrokerPendingWill_FreeProps(pw);
            WOLFMQTT_FREE(pw);
            return;
        }
        prev = pw;
        pw = next;
    }
#endif
}

static void BrokerPendingWill_FreeAll(MqttBroker* broker)
{
#ifndef WOLFMQTT_STATIC_MEMORY
    BrokerPendingWill* pw;
#endif

    if (broker == NULL) {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(broker->pending_wills, sizeof(broker->pending_wills));
#else
    pw = broker->pending_wills;
    while (pw) {
        BrokerPendingWill* next = pw->next;
        if (pw->client_id) WOLFMQTT_FREE(pw->client_id);
        if (pw->topic) {
            BROKER_FORCE_ZERO(pw->topic, XSTRLEN(pw->topic) + 1);
            WOLFMQTT_FREE(pw->topic);
        }
        if (pw->payload) {
            BROKER_FORCE_ZERO(pw->payload, pw->payload_len);
            WOLFMQTT_FREE(pw->payload);
        }
        BrokerPendingWill_FreeProps(pw);
        WOLFMQTT_FREE(pw);
        pw = next;
    }
    broker->pending_wills = NULL;
#endif
}

#ifdef WOLFMQTT_V5
static MqttProp* BrokerProps_Find(MqttProp* head, MqttPropertyType type);
#endif
static void BrokerClient_PublishWillImmediate(MqttBroker* broker,
    const char* pub_id, const char* topic, const byte* payload,
    word16 payload_len, MqttQoS qos, byte retain
#ifdef WOLFMQTT_V5
    , const byte* props_buf, word16 props_len
#endif
    );

/* Process pending wills - publish any that have expired their delay */
static int BrokerPendingWill_Process(MqttBroker* broker)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerPendingWill* pw;
    BrokerPendingWill* prev = NULL;
#endif
    int activity = 0;
    WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();

    if (broker == NULL) {
        return 0;
    }

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_PENDING_WILLS; i++) {
        BrokerPendingWill* pw = &broker->pending_wills[i];
        if (!pw->in_use) {
            continue;
        }
        if (now >= pw->publish_time) {
            WBLOG_DBG(broker, "broker: LWT deferred publish client_id=%s topic=%s "
                "len=%u", BrokerLog_Sanitize(pw->client_id),
                BrokerLog_Sanitize(pw->topic),
                (unsigned)pw->payload_len);
            BrokerClient_PublishWillImmediate(broker, pw->client_id,
                pw->topic, pw->payload, pw->payload_len, pw->qos,
                pw->retain
            #ifdef WOLFMQTT_V5
                , pw->props, pw->props_len
            #endif
                );
            BROKER_FORCE_ZERO(pw, sizeof(BrokerPendingWill));
            activity = 1;
        }
    }
#else
    pw = broker->pending_wills;
    while (pw) {
        BrokerPendingWill* next = pw->next;
        if (now >= pw->publish_time) {
            WBLOG_DBG(broker, "broker: LWT deferred publish client_id=%s topic=%s "
                "len=%u", BrokerLog_Sanitize(pw->client_id),
                BrokerLog_Sanitize(pw->topic),
                (unsigned)pw->payload_len);
            BrokerClient_PublishWillImmediate(broker, pw->client_id,
                pw->topic, pw->payload, pw->payload_len, pw->qos,
                pw->retain
            #ifdef WOLFMQTT_V5
                , pw->props, pw->props_len
            #endif
                );
            if (prev) {
                prev->next = next;
            }
            else if (broker->pending_wills == pw) {
                broker->pending_wills = next;
            }
            else {
                /* The fan-out above re-entered BrokerPendingWill_Add (a WS
                 * close), prepending a node, so pw is no longer the head.
                 * Unlink pw via its real predecessor instead of clobbering the
                 * new head with the stale saved next. */
                BrokerPendingWill* p = broker->pending_wills;
                while (p != NULL && p->next != pw) {
                    p = p->next;
                }
                if (p != NULL) {
                    p->next = next;
                }
            }
            if (pw->client_id) WOLFMQTT_FREE(pw->client_id);
            if (pw->topic) {
                BROKER_FORCE_ZERO(pw->topic, XSTRLEN(pw->topic) + 1);
                WOLFMQTT_FREE(pw->topic);
            }
            if (pw->payload) {
                BROKER_FORCE_ZERO(pw->payload, pw->payload_len);
                WOLFMQTT_FREE(pw->payload);
            }
            BrokerPendingWill_FreeProps(pw);
            WOLFMQTT_FREE(pw);
            activity = 1;
        }
        else {
            prev = pw;
        }
        pw = next;
    }
#endif

    return activity;
}

/* A reconnect with Clean Start 1 ends client_id's old Session, so a Will
 * still waiting on its Will Delay Interval is published now (MQTT 5.0
 * section 3.1.3.2.2) instead of being discarded. */
static void BrokerPendingWill_PublishNow(MqttBroker* broker,
    const char* client_id)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerPendingWill* pw;
#endif
    int found = 0;

    if (broker == NULL || client_id == NULL) {
        return;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_PENDING_WILLS; i++) {
        if (broker->pending_wills[i].in_use &&
                XSTRCMP(broker->pending_wills[i].client_id, client_id) == 0) {
            broker->pending_wills[i].publish_time = 0;
            found = 1;
        }
    }
#else
    for (pw = broker->pending_wills; pw != NULL; pw = pw->next) {
        if (pw->client_id != NULL && XSTRCMP(pw->client_id, client_id) == 0) {
            pw->publish_time = 0;
            found = 1;
        }
    }
#endif
    if (found) {
        (void)BrokerPendingWill_Process(broker);
    }
}
#endif /* WOLFMQTT_BROKER_WILL */

#ifdef WOLFMQTT_V5
static int BrokerSend_Disconnect(BrokerClient* bc, byte reason_code);
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
static void BrokerStaticClient_QuotaClose(MqttBroker* broker,
    BrokerClient* bc)
{
    if (broker == NULL || bc == NULL) {
        return;
    }
#ifdef WOLFMQTT_V5
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        (void)BrokerSend_Disconnect(bc, MQTT_REASON_QUOTA_EXCEEDED);
    }
#endif
    /* A connected persistent client whose queue is full is no longer making
     * delivery progress. Close only that subscriber; other deliveries and the
     * publisher acknowledgment remain independent. */
    BrokerStaticClient_Close(broker, bc);
}
#endif

#ifdef WOLFMQTT_BROKER_RETAINED
#ifdef WOLFMQTT_V5
/* Rebuild a retained message's Properties for a delivery at now: the stored
 * forwardable ones (MQTT 5.0 section 1.2) and the Message Expiry Interval
 * reduced by the time it was held [MQTT-3.3.2-6]. nodes has room for
 * max_nodes entries, one more than the stored properties need. Returns the
 * list, or NULL when there is none. */
static MqttProp* BrokerRetained_BuildProps(const BrokerRetainedMsg* rm,
    WOLFMQTT_BROKER_TIME_T now, MqttProp* nodes, int max_nodes)
{
    MqttProp* head = NULL;
    MqttProp* expiry;
    int n = 0;

    if (rm->props_len > 0 && max_nodes > 1) {
        n = BrokerWill_DecodeProps(rm->props, rm->props_len, nodes,
            max_nodes - 1);
        if (n < 0) {
            n = 0; /* encoded by the broker itself; not expected */
        }
        if (n > 0) {
            head = nodes;
        }
    }
    if (rm->expiry_sec > 0 && n < max_nodes) {
        expiry = &nodes[n];
        XMEMSET(expiry, 0, sizeof(*expiry));
        expiry->type = MQTT_PROP_MSG_EXPIRY_INTERVAL;
        expiry->data_int = rm->expiry_sec - ((now >= rm->store_time) ?
            (word32)(now - rm->store_time) : 0);
        if (n > 0) {
            nodes[n - 1].next = expiry;
        }
        else {
            head = expiry;
        }
    }
    return head;
}
#endif

static int BrokerRetained_DeliverToClient(MqttBroker* broker,
    BrokerClient* bc, const char* filter, MqttQoS sub_qos)
{
    WOLFMQTT_BROKER_TIME_T now;
    int deliver_rc = MQTT_CODE_SUCCESS;
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerRetainedMsg* rm;
    BrokerRetainedMsg* rm_prev = NULL;
#endif
#ifdef WOLFMQTT_V5
    MqttProp stack_props[BROKER_WILL_PROPS_STACK_ENTRIES + 1];
    MqttProp* props;
#ifndef WOLFMQTT_STATIC_MEMORY
    MqttProp* heap_props;
    int node_count;
#endif
#endif

    if (broker == NULL || bc == NULL || filter == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    now = WOLFMQTT_BROKER_GET_TIME_S();

#ifndef WOLFMQTT_STATIC_MEMORY
    /* Mark a delivery in progress so a re-entrant BrokerRetained_Delete (via a
     * WebSocket fan-out close) defers its free instead of invalidating the
     * loop's saved next pointer. */
    broker->retained_delivering++;
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_RETAINED; i++) {
        BrokerRetainedMsg* rm = &broker->retained[i];
        if (!rm->in_use || rm->topic[0] == '\0') {
            continue;
        }
        /* Skip expired messages (now >= store_time guards clock rollback) */
        if (rm->expiry_sec > 0 &&
            now >= rm->store_time &&
            (now - rm->store_time) > rm->expiry_sec) {
            WBLOG_DBG(broker, "broker: retained expired topic=%s",
                BrokerLog_Sanitize(rm->topic));
            BrokerRetained_PersistExpired(broker, rm->topic);
            BROKER_FORCE_ZERO(rm, sizeof(BrokerRetainedMsg));
            continue;
        }
        if (BrokerTopicMatch(filter, rm->topic)) {
            MqttPublish out_pub;
            MqttQoS eff_qos = (rm->qos < sub_qos) ? rm->qos : sub_qos;
            int enc_rc, wr_rc;

            if (eff_qos >= MQTT_QOS_1) {
                BrokerStaticOrphanSession* orphan =
                    BrokerStaticOrphan_Find(broker, bc->client_id);
                if (orphan != NULL) {
                    int enqueue_rc;
#ifdef WOLFMQTT_V5
                    props = BrokerRetained_BuildProps(rm, now, stack_props,
                        BROKER_WILL_PROPS_STACK_ENTRIES + 1);
#endif
                    BrokerStaticOrphan_RemoveExpiredQueued(orphan, now);
                    if (orphan->out_q_count >=
                            BROKER_MAX_STATIC_OFFLINE_MSGS_PER_SUB) {
                        WBLOG_ERR(broker,
                            "broker: static retained queue full sock=%d",
                            (int)bc->sock);
#ifdef WOLFMQTT_V5
                        if (bc->protocol_level >=
                                MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                            (void)BrokerSend_Disconnect(bc,
                                MQTT_REASON_QUOTA_EXCEEDED);
                        }
#endif
                        BrokerStaticClient_Close(broker, bc);
                        deliver_rc = MQTT_CODE_ERROR_MEMORY;
                        break;
                    }
                    enqueue_rc = BrokerStaticOrphan_Enqueue(broker,
                        orphan, rm->topic,
                        (rm->payload_len > 0) ? rm->payload : NULL,
                        rm->payload_len, eff_qos, 1, 0
#ifdef WOLFMQTT_V5
                        , props
#endif
                        );
                    if (enqueue_rc == MQTT_CODE_SUCCESS) {
                        continue;
                    }
                    WBLOG_ERR(broker,
                        "broker: static retained delivery dropped sock=%d "
                        "rc=%d",
                        (int)bc->sock, enqueue_rc);
                    deliver_rc = enqueue_rc;
                    break;
                }
            }

            XMEMSET(&out_pub, 0, sizeof(out_pub));
            out_pub.topic_name = rm->topic;
            out_pub.qos = eff_qos;
            out_pub.retain = 1;
            out_pub.duplicate = 0;
            out_pub.buffer = (rm->payload_len > 0) ? rm->payload : NULL;
            out_pub.total_len = rm->payload_len;
#ifdef WOLFMQTT_V5
            out_pub.protocol_level = bc->protocol_level;
            out_pub.props = BrokerRetained_BuildProps(rm, now, stack_props,
                BROKER_WILL_PROPS_STACK_ENTRIES + 1);
#endif
            enc_rc = BrokerStaticLive_Admit(broker, bc, rm->topic,
                (rm->payload_len > 0) ? rm->payload : NULL, rm->payload_len,
                eff_qos, 1
#ifdef WOLFMQTT_V5
                , out_pub.props
#endif
                , &out_pub.packet_id);
            if (enc_rc == BROKER_STATIC_LIVE_QUEUED) {
                continue;
            }
            if (enc_rc != BROKER_STATIC_LIVE_SEND) {
                /* No publisher was acknowledged for this copy, so skipping
                 * it loses nothing the Session owns; failing would leave the
                 * SUBSCRIBE without its SUBACK [MQTT-3.8.4-1]. */
                WBLOG_ERR(broker, "broker: static retained delivery "
                    "skipped sock=%d rc=%d (live queue cannot hold it)",
                    (int)bc->sock, enc_rc);
                continue;
            }
            enc_rc = MqttEncode_Publish(bc->tx_buf,
                BROKER_CLIENT_TX_SZ(bc), &out_pub, 0);
            /* A payload clamped to tx_buf leaves Remaining Length declaring
             * bytes the frame does not carry [MQTT 3.1.1 section 2.2.3]. */
            if (enc_rc > 0 && out_pub.buffer_pos != out_pub.total_len) {
                BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
                enc_rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            if (enc_rc > 0) {
                WBLOG_DBG(broker, "broker: retained deliver sock=%d topic=%s "
                    "len=%u qos=%d", (int)bc->sock,
                    BrokerLog_Sanitize(rm->topic),
                    (unsigned)rm->payload_len, (int)eff_qos);
                wr_rc = BrokerClient_WriteDirect(bc, enc_rc);
                /* Scrub after a completed write and after a hard failure - both
                 * leave bc->tx_buf idle. Skip only the in-progress case: in
                 * non-blocking / TLS-async mode MqttPacket_Write returns
                 * MQTT_CODE_CONTINUE with the send still referencing bc->tx_buf,
                 * so zeroing then would corrupt it (that residue is cleared by
                 * the next full write or by BrokerClient_Free). */
                if (wr_rc != MQTT_CODE_CONTINUE) {
                    /* Scrub the retained (possibly retained-will) payload from
                     * the subscriber tx_buf, mirroring the will fan-out. */
                    BROKER_FORCE_ZERO(bc->tx_buf, enc_rc);
                }
                if (wr_rc != MQTT_CODE_CONTINUE && wr_rc != enc_rc &&
                        eff_qos >= MQTT_QOS_1) {
                    /* The write failed outright, so the delivery is over and
                     * no acknowledgement can release the identifier. This
                     * path leaves the subscriber connected, so holding the
                     * slot would leak it [MQTT-2.3.1-3]. */
                    BrokerStaticOutId_Release(bc, out_pub.packet_id, eff_qos);
                }
            }
            else {
                /* The PUBLISH never reached the wire, so no PUBACK or
                 * PUBCOMP will ever release the identifier. Give the slot back
                 * now [MQTT-2.3.1-3]. */
                BrokerStaticOutId_Release(bc, out_pub.packet_id, eff_qos);
            }
        }
    }
#else
    rm = broker->retained;
    while (rm) {
        BrokerRetainedMsg* rm_next = rm->next;
        /* Reap deferred-delete and expired nodes. Freeing is only safe at the
         * outermost delivery depth; a nested re-entrant (WS fan-out) delivery
         * may hold rm in an enclosing loop's saved rm_next, so at deeper depths
         * mark the node and defer to the retained_delivering==0 post-loop reap. */
        if (rm->pending_delete ||
            (rm->expiry_sec > 0 &&
            now >= rm->store_time &&
            (now - rm->store_time) > rm->expiry_sec)) {
            /* A pending_delete node already had its record retired by
             * BrokerRetained_Delete; expiry has to retire its own. Done ahead
             * of the deferral below so the flag keeps that one meaning. */
            if (!rm->pending_delete) {
                BrokerRetained_PersistExpired(broker, rm->topic);
            }
            if (broker->retained_delivering > 1) {
                rm->pending_delete = 1;
                rm_prev = rm;
                rm = rm_next;
                continue;
            }
            WBLOG_DBG(broker, "broker: retained expired topic=%s",
                BrokerLog_Sanitize(rm->topic));
            if (rm_prev) {
                rm_prev->next = rm_next;
            }
            else {
                broker->retained = rm_next;
            }
            if (rm->topic) {
                BROKER_FORCE_ZERO(rm->topic, XSTRLEN(rm->topic) + 1);
                WOLFMQTT_FREE(rm->topic);
            }
            if (rm->payload) {
                BROKER_FORCE_ZERO(rm->payload, rm->payload_len);
                WOLFMQTT_FREE(rm->payload);
            }
            BrokerRetained_FreeProps(rm);
            WOLFMQTT_FREE(rm);
            if (broker->retained_count > 0) {
                broker->retained_count--;
            }
            rm = rm_next;
            continue;
        }
        if (rm->topic != NULL && BrokerTopicMatch(filter, rm->topic)) {
            MqttQoS eff_qos = (rm->qos < sub_qos) ? rm->qos : sub_qos;
            /* Queue every retained delivery so a deferred QoS 0 write cannot
             * be overwritten by the next matching retained message. */
            if (bc->out_q_count >= BROKER_MAX_QUEUED_MSGS_PER_SUB) {
                WBLOG_ERR(broker,
                    "broker: retained out_q full (%d) -> disconnect sock=%d",
                    bc->out_q_count, (int)bc->sock);
            #ifdef WOLFMQTT_V5
                (void)BrokerSend_Disconnect(bc, MQTT_REASON_QUOTA_EXCEEDED);
            #endif
                if (bc->sock != BROKER_SOCKET_INVALID) {
                    broker->net.close(broker->net.ctx, bc->sock);
                    bc->sock = BROKER_SOCKET_INVALID;
                }
                BrokerClient_MarkWsClose(bc);
                bc->connected = 0;
                deliver_rc = MQTT_CODE_ERROR_MEMORY;
                break;
            }
            else {
                BrokerOutPub* e;
            #ifdef WOLFMQTT_V5
                /* Stored Properties beyond the stack array get heap nodes */
                heap_props = NULL;
                props = NULL;
                node_count = (rm->props_len > 0) ?
                    BrokerWill_DecodeProps(rm->props, rm->props_len, NULL, 0)
                    : 0;
                if (node_count > BROKER_WILL_PROPS_STACK_ENTRIES) {
                    heap_props = (MqttProp*)WOLFMQTT_MALLOC(sizeof(MqttProp) *
                        ((size_t)node_count + 1));
                    if (heap_props != NULL) {
                        props = BrokerRetained_BuildProps(rm, now, heap_props,
                            node_count + 1);
                    }
                }
                else {
                    props = BrokerRetained_BuildProps(rm, now, stack_props,
                        BROKER_WILL_PROPS_STACK_ENTRIES + 1);
                }
                if (node_count > BROKER_WILL_PROPS_STACK_ENTRIES &&
                        heap_props == NULL) {
                    WBLOG_ERR(broker,
                        "broker: retained props alloc failed sock=%d",
                        (int)bc->sock);
                    deliver_rc = MQTT_CODE_ERROR_MEMORY;
                    break;
                }
            #endif
                e = BrokerOutPub_Alloc(rm->topic,
                    (rm->payload_len > 0) ? rm->payload : NULL,
                    rm->payload_len
                #ifdef WOLFMQTT_V5
                    , props
                #endif
                    );
            #ifdef WOLFMQTT_V5
                if (heap_props != NULL) {
                    WOLFMQTT_FREE(heap_props); /* Alloc kept a clone */
                }
            #endif
                if (e == NULL) {
                    WBLOG_ERR(broker,
                        "broker: retained alloc failed sock=%d topic=%s",
                        (int)bc->sock, BrokerLog_Sanitize(rm->topic));
                    deliver_rc = MQTT_CODE_ERROR_MEMORY;
                    break;
                }
                else {
                    e->qos = eff_qos;
                    if (eff_qos >= MQTT_QOS_1) {
                        e->packet_id = BrokerNextPacketIdForQueue(broker,
                            bc->out_q_head);
                        if (e->packet_id == 0) {
                            WBLOG_ERR(broker,
                                "broker: retained packet IDs exhausted "
                                "sock=%d", (int)bc->sock);
                            BrokerOutPub_Free(e);
                            /* A broker resource limit, not a fault in the
                             * client's SUBSCRIBE, so it must not be reported
                             * as a Malformed Packet. */
                            deliver_rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
                            break;
                        }
                    }
                    e->retain = 1;
                    e->state = BROKER_OUTQ_QUEUED;
                #ifdef WOLFMQTT_V5
                    e->protocol_level = bc->protocol_level;
                #endif
                    BrokerClient_EnqueueOutPub(bc, e);
                    WBLOG_DBG(broker,
                        "broker: retained enq sock=%d topic=%s qos=%d",
                        (int)bc->sock, BrokerLog_Sanitize(rm->topic),
                        (int)eff_qos);
                    /* BrokerHandle_Subscribe still has to encode and send the
                     * SUBACK through this client's shared tx_buf. The normal
                     * per-client step drains this queue after that direct
                     * response completes. */
                }
            }
        }
        rm_prev = rm;
        rm = rm_next;
    }
#endif

#ifndef WOLFMQTT_STATIC_MEMORY
    if (broker->retained_delivering > 0) {
        broker->retained_delivering--;
    }
    /* When the outermost delivery finishes, reap nodes a re-entrant delete
     * marked after this loop had already passed them, so they stop counting
     * against BROKER_MAX_RETAINED. Safe now: no delivery loop holds pointers. */
    if (broker->retained_delivering == 0) {
        BrokerRetainedMsg* p = broker->retained;
        BrokerRetainedMsg* pprev = NULL;
        while (p != NULL) {
            BrokerRetainedMsg* pnext = p->next;
            if (p->pending_delete) {
                if (pprev) {
                    pprev->next = pnext;
                }
                else {
                    broker->retained = pnext;
                }
                if (p->topic) {
                    BROKER_FORCE_ZERO(p->topic, XSTRLEN(p->topic) + 1);
                    WOLFMQTT_FREE(p->topic);
                }
                if (p->payload) {
                    BROKER_FORCE_ZERO(p->payload, p->payload_len);
                    WOLFMQTT_FREE(p->payload);
                }
                BrokerRetained_FreeProps(p);
                WOLFMQTT_FREE(p);
                if (broker->retained_count > 0) {
                    broker->retained_count--;
                }
            }
            else {
                pprev = p;
            }
            p = pnext;
        }
    }
#endif

    return deliver_rc;
}
#endif /* WOLFMQTT_BROKER_RETAINED */

#ifdef WOLFMQTT_BROKER_WILL
static void BrokerClient_PublishWill(MqttBroker* broker, BrokerClient* bc)
{
    if (broker == NULL || bc == NULL || !bc->has_will) {
        return;
    }
    if (!BROKER_STR_VALID(bc->will_topic)) {
        return;
    }

    /* v5 Will Delay Interval: defer publication. A Session Expiry of 0 ends
     * the Session now, which makes the Will due now as well (MQTT 5.0 section
     * 3.1.3.2.2), so it is published without taking a pending-Will slot. */
    if (bc->will_delay_sec > 0 && bc->session_expiry_sec != 0) {
        if (BrokerPendingWill_Add(broker, bc) == MQTT_CODE_SUCCESS) {
            BrokerClient_ClearWill(bc);
            return; /* will deferred, not published now */
        }
        /* Out of pending-will slots: fall back to immediate publication, but
         * surface it - a silent fallback lets slot exhaustion erase the Will
         * Delay grace window invisibly to the operator. */
        WBLOG_ERR(broker,
            "broker: pending-will pool full, publishing LWT immediately "
            "(delay=%u lost) sock=%d", (unsigned)bc->will_delay_sec,
            (int)bc->sock);
    }

    WBLOG_DBG(broker, "broker: LWT publish sock=%d topic=%s len=%u",
        (int)bc->sock, BrokerLog_Sanitize(bc->will_topic),
        (unsigned)bc->will_payload_len);

    /* Claimed before fan-out, whose writes can service this client's close
     * callback and re-enter here; that nested call then returns above. */
    bc->has_will = 0;

    BrokerClient_PublishWillImmediate(broker, bc->client_id,
        bc->will_topic, bc->will_payload, bc->will_payload_len, bc->will_qos,
        bc->will_retain
    #ifdef WOLFMQTT_V5
        , bc->will_props, bc->will_props_len
    #endif
        );
    BrokerClient_ClearWill(bc);
}

/* A persistent subscription whose client is offline. */
static int BrokerSub_IsOffline(const BrokerSub* sub)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    return (sub->in_use &&
            (sub->client == NULL || !sub->client->connected) &&
            BROKER_STR_VALID(sub->client_id));
#else
    return (sub->client == NULL && sub->client_id != NULL);
#endif
}

/* An offline Session gets one queued copy at the highest QoS of all of its
 * subscriptions matching topic [MQTT-3.3.4-2]; a copy per subscription could
 * let its bounded queue evict the highest-QoS one. Subscriptions No Local
 * excludes for pub_id do not count [MQTT-3.8.3-3]. Returns 1 when sub is the
 * Session's first matching subscription, setting *eff_qos to that QoS capped
 * at qos, or 0 when an earlier subscription already covers the Session. */
static int BrokerSubs_OfflineFirstMatch(MqttBroker* broker,
    const BrokerSub* sub, const char* pub_id, const char* topic, MqttQoS qos,
    MqttQoS* eff_qos)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#endif
    const BrokerSub* s;
    MqttQoS max_qos = MQTT_QOS_0;
    int first = -1;

#ifndef WOLFMQTT_V5
    (void)pub_id; /* no subscription options before v5 */
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        s = &broker->subs[i];
#else
    for (s = broker->subs; s != NULL; s = s->next) {
#endif
        if (!BrokerSub_IsOffline(s) || !BROKER_STR_VALID(s->filter) ||
                XSTRCMP(s->client_id, sub->client_id) != 0 ||
                !BrokerTopicMatch(s->filter, topic) ||
                BrokerSub_NoLocalSkipId(s, pub_id)) {
            continue;
        }
        if (first < 0) {
            first = (s == sub) ? 1 : 0;
            if (first == 0) {
                /* An earlier subscription queues this Session's copy. */
                break;
            }
        }
        if (s->qos > max_qos) {
            max_qos = s->qos;
        }
    }
    *eff_qos = (qos < max_qos) ? qos : max_qos;
    return (first == 1);
}

/* Publish a will message immediately (shared by direct and deferred paths).
 * pub_id is the ClientID the Will was published for, so subscriptions it
 * owns with No Local are skipped [MQTT-3.8.3-3]. */
static void BrokerClient_PublishWillImmediate(MqttBroker* broker,
    const char* pub_id, const char* topic, const byte* payload,
    word16 payload_len, MqttQoS qos, byte retain
#ifdef WOLFMQTT_V5
    , const byte* props_buf, word16 props_len
#endif
    )
{
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    BrokerSub* sub;
    BrokerFanoutTarget stack_targets[BROKER_FANOUT_STACK_TARGETS];
    BrokerFanoutList targets;
    word32 clients_gen_snapshot;
    int t;
#endif
#ifdef WOLFMQTT_V5
    MqttProp stack_props[BROKER_WILL_PROPS_STACK_ENTRIES];
    MqttProp* nodes = stack_props;
    MqttProp* props = NULL;
    MqttProp* expiry_prop;
    word32 expiry = 0;
    int node_count = BROKER_WILL_PROPS_STACK_ENTRIES;
    int prop_rc;
#endif

#ifndef WOLFMQTT_V5
    (void)pub_id; /* no subscription options before v5 */
#endif
    if (broker == NULL || topic == NULL) {
        return;
    }

#ifdef WOLFMQTT_V5
    /* The Will Properties travel with the Will on every delivery path
     * (MQTT 5.0 section 3.1.3.2). */
    if (props_buf != NULL && props_len > 0) {
        prop_rc = BrokerWill_DecodeProps(props_buf, props_len, NULL, 0);
    #ifndef WOLFMQTT_STATIC_MEMORY
        if (prop_rc > BROKER_WILL_PROPS_STACK_ENTRIES) {
            nodes = (MqttProp*)WOLFMQTT_MALLOC(sizeof(MqttProp) *
                (size_t)prop_rc);
            if (nodes == NULL) {
                nodes = stack_props;
                prop_rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MEMORY);
            }
            else {
                node_count = prop_rc;
            }
        }
    #endif
        if (prop_rc > 0) {
            prop_rc = BrokerWill_DecodeProps(props_buf, props_len, nodes,
                node_count);
        }
        if (prop_rc > 0) {
            props = nodes;
        }
        else if (prop_rc < 0) {
            /* Not reachable for properties this broker encoded, except on
             * heap exhaustion in a dynamic build. */
            WBLOG_ERR(broker,
                "broker: will properties rebuild failed rc=%d, publishing "
                "without them topic=%s", prop_rc, BrokerLog_Sanitize(topic));
        }
        expiry_prop = BrokerProps_Find(props, MQTT_PROP_MSG_EXPIRY_INTERVAL);
        if (expiry_prop != NULL) {
            expiry = expiry_prop->data_int;
        }
    }
    #ifndef WOLFMQTT_BROKER_RETAINED
    (void)expiry; /* only the retained store uses it */
    #endif
#endif

    /* Handle retain flag on will message */
    if (retain) {
        if (payload_len == 0) {
            BrokerRetained_Delete(broker, topic);
        }
        else {
            int ret_rc = BrokerRetained_Store(broker, topic, payload,
                payload_len, qos,
            #ifdef WOLFMQTT_V5
                expiry, props
            #else
                0
            #endif
                );
            if (ret_rc != MQTT_CODE_SUCCESS) {
                WBLOG_ERR(broker, "Retained store failed: %s",
                    MqttClient_ReturnCodeToString(ret_rc));
            }
        }
    }

    /* Fan out to matching subscribers */
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        BrokerSub* sub = &broker->subs[i];
        if (!sub->in_use) continue;
        if (BrokerSub_NoLocalSkipId(sub, pub_id)) continue;
        if (sub->client != NULL && sub->client->protocol_level != 0 &&
            sub->client->connected &&
            BROKER_STR_VALID(sub->filter) &&
            BrokerTopicMatch(sub->filter, topic)) {
            MqttQoS eff_qos = (qos < sub->qos) ? qos : sub->qos;
            if (eff_qos >= MQTT_QOS_1) {
                BrokerStaticOrphanSession* orphan =
                    BrokerStaticOrphan_Find(broker,
                        sub->client->client_id);
                if (orphan != NULL) {
                    int enqueue_rc;
                    BrokerStaticOrphan_RemoveExpiredQueued(orphan,
                        WOLFMQTT_BROKER_GET_TIME_S());
                    if (orphan->out_q_count >=
                            BROKER_MAX_STATIC_OFFLINE_MSGS_PER_SUB) {
                        WBLOG_ERR(broker,
                            "broker: static will queue full sock=%d",
                            (int)sub->client->sock);
                    #ifdef WOLFMQTT_V5
                        if (sub->client->protocol_level >=
                                MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                            (void)BrokerSend_Disconnect(sub->client,
                                MQTT_REASON_QUOTA_EXCEEDED);
                        }
                    #endif
                        BrokerStaticClient_Close(broker, sub->client);
                        continue;
                    }
                    enqueue_rc = BrokerStaticOrphan_Enqueue(broker,
                        orphan, topic, payload, payload_len, eff_qos,
                        BrokerSub_FwdRetain(sub, retain), 0
                    #ifdef WOLFMQTT_V5
                        , props
                    #endif
                        );
                    if (enqueue_rc != MQTT_CODE_SUCCESS) {
                        WBLOG_ERR(broker,
                            "broker: static will queue failed sock=%d rc=%d",
                            (int)sub->client->sock, enqueue_rc);
                    }
                    continue;
                }
            }
            {
                MqttPublish out_pub;
                int enc_rc, wr_rc;
                BrokerClient* wc = sub->client;
                XMEMSET(&out_pub, 0, sizeof(out_pub));
                out_pub.topic_name = (char*)topic;
                out_pub.qos = eff_qos;
                out_pub.retain = BrokerSub_FwdRetain(sub, retain);
                out_pub.duplicate = 0;
                out_pub.buffer = (payload_len > 0) ? (byte*)payload : NULL;
                out_pub.total_len = payload_len;
                enc_rc = BrokerStaticLive_Admit(broker, wc, topic, payload,
                    payload_len, eff_qos, out_pub.retain
                #ifdef WOLFMQTT_V5
                    , props
                #endif
                    , &out_pub.packet_id);
                if (enc_rc == BROKER_STATIC_LIVE_QUEUED) {
                    continue;
                }
                if (enc_rc == BROKER_STATIC_LIVE_FULL) {
                    WBLOG_ERR(broker, "broker: static will queue full "
                        "sock=%d", (int)wc->sock);
                    BrokerStaticClient_QuotaClose(broker, wc);
                    continue;
                }
                if (enc_rc != BROKER_STATIC_LIVE_SEND) {
                    /* Too large for a queue entry while the in-flight
                     * window is busy. Sending it now would exceed that
                     * window [MQTT-3.3.4-9] or overtake queued deliveries
                     * [MQTT-4.6.0-6], so drop this copy as the Session
                     * queue does; the subscriber is not misbehaving. */
                    WBLOG_ERR(broker, "broker: static will delivery dropped "
                        "sock=%d rc=%d (too large for live queue)",
                        (int)wc->sock, enc_rc);
                    continue;
                }
#ifdef WOLFMQTT_V5
                out_pub.protocol_level = wc->protocol_level;
                if (wc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    out_pub.props = props;
                }
#endif
                enc_rc = MqttEncode_Publish(wc->tx_buf,
                    BROKER_CLIENT_TX_SZ(wc), &out_pub, 0);
                /* A payload clamped to tx_buf leaves Remaining Length
                 * declaring bytes the frame does not carry [MQTT 3.1.1
                 * section 2.2.3]. */
                if (enc_rc > 0 && out_pub.buffer_pos != out_pub.total_len) {
                    BROKER_FORCE_ZERO(wc->tx_buf, enc_rc);
                    enc_rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                }
                if (enc_rc > 0) {
                    wr_rc = BrokerClient_WriteDirect(wc, enc_rc);
                    /* Scrub tx_buf unless still in-progress (CONTINUE). */
                    if (wr_rc != MQTT_CODE_CONTINUE) {
                        BROKER_FORCE_ZERO(wc->tx_buf, enc_rc);
                    }
                    if (wr_rc != MQTT_CODE_CONTINUE && wr_rc != enc_rc &&
                            eff_qos >= MQTT_QOS_1) {
                        /* Write failed and the subscriber stays connected, so
                         * nothing else will release the identifier. */
                        BrokerStaticOutId_Release(wc, out_pub.packet_id,
                            eff_qos);
                    }
                }
                else {
                    /* The PUBLISH never reached the wire, so no PUBACK or
                     * PUBCOMP will ever release the identifier. Give the slot
                     * back now [MQTT-2.3.1-3]. */
                    BrokerStaticOutId_Release(wc, out_pub.packet_id, eff_qos);
                }
            }
        }
        else if ((sub->client == NULL || !sub->client->connected) &&
                BROKER_STR_VALID(sub->client_id) &&
                BROKER_STR_VALID(sub->filter) &&
                BrokerTopicMatch(sub->filter, topic)) {
            MqttQoS eff_qos;
            if (BrokerSubs_OfflineFirstMatch(broker, sub, pub_id, topic, qos,
                    &eff_qos) && eff_qos >= MQTT_QOS_1) {
                BrokerStaticOrphanSession* orphan =
                    BrokerStaticOrphan_Find(broker, sub->client_id);
                if (orphan != NULL) {
                    int enqueue_rc = BrokerStaticOrphan_Enqueue(broker,
                        orphan, topic, payload, payload_len, eff_qos,
                        BrokerSub_FwdRetain(sub, retain), 0
                    #ifdef WOLFMQTT_V5
                        , props
                    #endif
                        );
                    if (enqueue_rc != MQTT_CODE_SUCCESS) {
                        WBLOG_ERR(broker,
                            "broker: static offline will queue failed "
                            "client_id=%s rc=%d",
                            BrokerLog_Sanitize(sub->client_id), enqueue_rc);
                    }
                }
            }
        }
    }
#else
    /* Two phases. The collect pass performs no writes, so broker->subs cannot
     * be mutated part way through it; delivery then works only from the
     * collected BrokerClient pointers and never dereferences a BrokerSub again.
     * Walking and writing in one pass is not safe: a write can drive an
     * lws_service spin whose re-entrant LWS_CALLBACK_CLOSED frees the closing
     * subscriber's BrokerSub nodes, including the node this loop would advance
     * to next, and abandoning the walk there would silently drop every
     * still-connected subscriber after it. */
    BrokerFanout_Init(&targets, stack_targets, BROKER_FANOUT_STACK_TARGETS);
    for (sub = broker->subs; sub != NULL; sub = sub->next) {
        if (BrokerSub_NoLocalSkipId(sub, pub_id)) {
            continue;
        }
        if (sub->client != NULL && sub->client->protocol_level != 0 &&
            sub->client->connected &&
            BROKER_STR_VALID(sub->filter) &&
            BrokerTopicMatch(sub->filter, topic)) {
            BrokerFanout_Add(&targets, sub->client,
                (qos < sub->qos) ? qos : sub->qos,
                BrokerSub_FwdRetain(sub, retain));
        }
        /* Offline persistent Session: queue QoS 1/2 for delivery on
         * reconnect, as the PUBLISH fan-out does. */
        else if (sub->client == NULL && sub->client_id != NULL &&
                BROKER_STR_VALID(sub->filter) &&
                BrokerTopicMatch(sub->filter, topic)) {
            MqttQoS eff_qos;
            if (BrokerSubs_OfflineFirstMatch(broker, sub, pub_id, topic, qos,
                    &eff_qos) && eff_qos > MQTT_QOS_0) {
                BrokerOrphanSession* o = BrokerOrphan_Find(broker,
                    sub->client_id);
                if (o != NULL && BrokerOrphan_Enqueue(broker, o, topic,
                        payload, payload_len, eff_qos,
                        BrokerSub_FwdRetain(sub, retain)
                    #ifdef WOLFMQTT_V5
                        , props
                    #endif
                        ) < 0) {
                    WBLOG_ERR(broker,
                        "broker: offline will queue failed client_id=%s",
                        BrokerLog_Sanitize(sub->client_id));
                }
            }
        }
    }
    if (targets.truncated) {
        WBLOG_ERR(broker,
            "broker: will fan-out list alloc failed after %d destination(s), "
            "remaining subscribers not served topic=%s",
            targets.count, BrokerLog_Sanitize(topic));
    }

    clients_gen_snapshot = broker->clients_gen;
    for (t = 0; t < targets.count; t++) {
        BrokerClient* wc = targets.items[t].client;
        MqttQoS eff_qos = targets.items[t].qos;

        /* An earlier delivery in this fan-out can have closed this peer, and a
         * peer that is not the one being written to is freed outright rather
         * than deferred. Only rescan when the client list actually changed. */
        if (broker->clients_gen != clients_gen_snapshot &&
                !BrokerClients_StillLinked(broker, wc)) {
            continue;
        }
        /* A peer closed earlier in this broker step, or disconnected by a
         * quota close earlier in this fan-out, is not delivered to, as in
         * the PUBLISH fan-out. */
        if (!wc->connected) {
            continue;
        }
        /* A write started on a connection being taken over could leave its
         * Session Taken Over DISCONNECT unsent. QoS 0 to it is dropped and
         * QoS 1/2 is only queued, for the Session if it is resumed. */
        if (wc->takeover_closing && eff_qos == MQTT_QOS_0) {
            continue;
        }

        if (eff_qos >= MQTT_QOS_1 || wc->connack_pending_len != 0 ||
                wc->out_q_pending_len != 0 ||
                wc->direct_pending_len != 0) {
            /* Route QoS 1/2 through out_q so it survives reconnect. A full
             * queue must not silently drop an accepted Will: disconnect the
             * slow subscriber with Quota Exceeded, matching the live PUBLISH
             * fan-out policy. Gate on connected (not sock) so a WebSocket
             * client - which uses ws_ctx with sock == INVALID - is still
             * torn down, and a client with several matching subscriptions is
             * not disconnected twice. Clearing connected lets the reaper
             * close the transport (BrokerClient_Remove -> ws disconnect). */
            if (wc->out_q_count >= BROKER_MAX_QUEUED_MSGS_PER_SUB) {
                if (wc->connected) {
                    WBLOG_ERR(broker,
                        "broker: will out_q full (%d) -> disconnect sock=%d",
                        wc->out_q_count, (int)wc->sock);
                #ifdef WOLFMQTT_V5
                    (void)BrokerSend_Disconnect(wc,
                        MQTT_REASON_QUOTA_EXCEEDED);
                #endif
                    if (wc->sock != BROKER_SOCKET_INVALID) {
                        broker->net.close(broker->net.ctx, wc->sock);
                        wc->sock = BROKER_SOCKET_INVALID;
                    }
                    BrokerClient_MarkWsClose(wc);
                    wc->connected = 0;
                }
            }
            else {
                BrokerOutPub* e = BrokerOutPub_Alloc(topic,
                    (payload_len > 0) ? payload : NULL, payload_len
                #ifdef WOLFMQTT_V5
                    , props
                #endif
                    );
                if (e == NULL) {
                    WBLOG_ERR(broker,
                        "broker: will alloc failed sock=%d", (int)wc->sock);
                }
                else {
                    e->qos = eff_qos;
                    if (eff_qos >= MQTT_QOS_1) {
                        e->packet_id = BrokerNextPacketIdForQueue(broker,
                            wc->out_q_head);
                        if (e->packet_id == 0) {
                            WBLOG_ERR(broker,
                                "broker: will packet IDs exhausted sock=%d",
                                (int)wc->sock);
                            BrokerOutPub_Free(e);
                            e = NULL;
                        }
                    }
                    if (e != NULL) {
                        e->retain = targets.items[t].retain;
                        e->state = BROKER_OUTQ_QUEUED;
                #ifdef WOLFMQTT_V5
                        e->protocol_level = wc->protocol_level;
                #endif
                        BrokerClient_EnqueueOutPub(wc, e);
                        if (!wc->takeover_closing) {
                            BrokerClient_DrainOutQueue(wc);
                        }
                    }
                }
            }
        }
        else {
            MqttPublish out_pub;
            int enc_rc, wr_rc;

            XMEMSET(&out_pub, 0, sizeof(out_pub));
            out_pub.topic_name = (char*)topic;
            out_pub.qos = eff_qos;
            out_pub.retain = targets.items[t].retain;
            out_pub.duplicate = 0;
            out_pub.buffer = (payload_len > 0) ? (byte*)payload : NULL;
            out_pub.total_len = payload_len;
        #ifdef WOLFMQTT_V5
            out_pub.protocol_level = wc->protocol_level;
            if (wc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                out_pub.props = props;
            }
        #endif
            enc_rc = MqttEncode_Publish(wc->tx_buf,
                BROKER_CLIENT_TX_SZ(wc), &out_pub, 0);
            /* A payload clamped to tx_buf leaves Remaining Length declaring
             * bytes the frame does not carry [MQTT 3.1.1 section 2.2.3]. */
            if (enc_rc > 0 && out_pub.buffer_pos != out_pub.total_len) {
                BROKER_FORCE_ZERO(wc->tx_buf, enc_rc);
                enc_rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
            }
            if (enc_rc > 0) {
                wr_rc = BrokerClient_WriteDirect(wc, enc_rc);
                /* Scrub tx_buf unless still in-progress (CONTINUE). */
                if (wr_rc != MQTT_CODE_CONTINUE) {
                    BROKER_FORCE_ZERO(wc->tx_buf, enc_rc);
                }
            }
        }
    }
    BrokerFanout_Free(&targets);
#endif
#ifdef WOLFMQTT_V5
    if (nodes != stack_props) {
        BROKER_FORCE_ZERO(nodes, sizeof(MqttProp) * (size_t)node_count);
        WOLFMQTT_FREE(nodes);
    }
#endif
}
#endif /* WOLFMQTT_BROKER_WILL */

/* -------------------------------------------------------------------------- */
/* Topic matching                                                              */
/* -------------------------------------------------------------------------- */
#ifdef WOLFMQTT_BROKER_WILDCARDS
/* Match a Topic Name against a validated Topic Filter one level at a time
 * (MQTT 3.1.1 section 4.7.1). '#' matches its parent level and any number of
 * child levels; '+' matches exactly one level, which may be empty. */
WOLFMQTT_LOCAL int BrokerTopicMatch(const char* filter, const char* topic)
{
    const char* f = filter;
    const char* t = topic;

    if (filter == NULL || topic == NULL) {
        return 0;
    }

    /* [MQTT-4.7.2] Wildcard filters must not match $-prefixed topics */
    if (*t == '$' && (*f == '+' || *f == '#')) {
        return 0;
    }

    for (;;) {
        /* f and t are at the start of a level */
        if (f[0] == '#') {
            return (f[1] == '\0');
        }
        if (f[0] == '+' && (f[1] == '/' || f[1] == '\0')) {
            f++;
            while (*t != '\0' && *t != '/') {
                t++;
            }
        }
        else {
            while (*f != '\0' && *f != '/' && *t != '\0' && *t != '/') {
                if (*f != *t) {
                    return 0;
                }
                f++;
                t++;
            }
            if ((*f != '\0' && *f != '/') || (*t != '\0' && *t != '/')) {
                return 0; /* levels differ in length */
            }
        }

        /* f and t are at the end of a level */
        if (*f == '\0') {
            return (*t == '\0');
        }
        if (*t == '\0') {
            /* [MQTT-4.7.1.2] 'topic/#' also matches 'topic' itself */
            return (f[0] == '/' && f[1] == '#' && f[2] == '\0');
        }
        f++;
        t++;
    }
}
#else
/* Exact match only when wildcards are disabled */
WOLFMQTT_LOCAL int BrokerTopicMatch(const char* filter, const char* topic)
{
    if (filter == NULL || topic == NULL) {
        return 0;
    }
    return (XSTRCMP(filter, topic) == 0);
}
#endif /* WOLFMQTT_BROKER_WILDCARDS */

/* -------------------------------------------------------------------------- */
/* Packet send helpers                                                         */
/* -------------------------------------------------------------------------- */
static int BrokerSend_PingResp(BrokerClient* bc)
{
    if (bc == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    WBLOG_DBG(bc->broker, "broker: PINGREQ -> PINGRESP sock=%d", (int)bc->sock);
    bc->tx_buf[0] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_PING_RESP);
    bc->tx_buf[1] = 0;
    return BrokerClient_WriteResp(bc, 2);
}

/* Can bc's transmit buffer hold an acknowledgement with this Remaining
 * Length? The fixed header is the type byte plus a Variable Byte Integer of
 * only as many bytes as remain_len needs (MQTT 5.0 section 2.1.4). */
static int BrokerAck_Fits(const BrokerClient* bc, int remain_len)
{
    int vbi_len;

    (void)bc; /* unused when the size is fixed (static memory) */
    if (remain_len < 0) {
        return 0;
    }
    vbi_len = MqttEncode_Vbi(NULL, (word32)remain_len);
    if (vbi_len < 0) {
        return 0;
    }
    return (1 + vbi_len + remain_len <= (int)BROKER_CLIENT_TX_SZ(bc));
}

/* Send a SUBACK with return_code_count codes followed by extra_count copies
 * of extra_code, for filters past the MAX_MQTT_TOPICS this broker keeps. */
static int BrokerSend_SubAckEx(BrokerClient* bc, word16 packet_id,
    const byte* return_codes, int return_code_count, int extra_count,
    byte extra_code)
{
    int remain_len;
    int pos = 0;
    int i;
    int i_chk;

    if (bc == NULL || return_codes == NULL || return_code_count <= 0 ||
            extra_count < 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (extra_count > 0 &&
            !MqttPacket_SubAckReturnCodeValid(extra_code, bc->protocol_level)) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }

    /* [MQTT-3.9.3-2] Refuse to serialize a reserved SUBACK return code.
     * The normal broker subscribe path produces only spec-allowed
     * values, but this helper is the final boundary - a future caller
     * passing a reserved value should fail loudly here rather than emit
     * a malformed SUBACK on the wire. */
    for (i_chk = 0; i_chk < return_code_count; i_chk++) {
        if (!MqttPacket_SubAckReturnCodeValid(return_codes[i_chk],
                                              bc->protocol_level)) {
            WBLOG_ERR(bc->broker,
                "broker: SUBACK reserved return code 0x%02X sock=%d "
                "[MQTT-3.9.3-2]",
                return_codes[i_chk], (int)bc->sock);
            return MQTT_CODE_ERROR_MALFORMED_DATA;
        }
    }

    WBLOG_INFO(bc->broker, "broker: SUBACK sock=%d packet_id=%u topics=%d",
        (int)bc->sock, packet_id, return_code_count + extra_count);
    remain_len = MQTT_DATA_LEN_SIZE + return_code_count + extra_count;
#ifdef WOLFMQTT_V5
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        remain_len += 1; /* property length (0) */
    }
#endif

    if (!BrokerAck_Fits(bc, remain_len)) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }

    bc->tx_buf[pos++] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
    pos += MqttEncode_Vbi(&bc->tx_buf[pos], remain_len);
    pos += MqttEncode_Num(&bc->tx_buf[pos], packet_id);
#ifdef WOLFMQTT_V5
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        bc->tx_buf[pos++] = 0; /* property length */
    }
#endif
    for (i = 0; i < return_code_count; i++) {
        bc->tx_buf[pos++] = return_codes[i];
    }
    for (i = 0; i < extra_count; i++) {
        bc->tx_buf[pos++] = extra_code;
    }

    return BrokerClient_WriteResp(bc, pos);
}

int BrokerSend_SubAck(BrokerClient* bc, word16 packet_id,
    const byte* return_codes, int return_code_count)
{
    return BrokerSend_SubAckEx(bc, packet_id, return_codes,
        return_code_count, 0, 0);
}

#ifdef WOLFMQTT_V5
/* Find a property by type in a property list */
static MqttProp* BrokerProps_Find(MqttProp* head, MqttPropertyType type)
{
    MqttProp* prop = head;
    while (prop != NULL) {
        if (prop->type == type) {
            return prop;
        }
        prop = prop->next;
    }
    return NULL;
}

static int BrokerSend_Disconnect(BrokerClient* bc, byte reason_code)
{
    int rc;
    MqttDisconnect disc;

    if (bc == NULL ||
        bc->protocol_level < MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        return 0;
    }
    /* MQTT 5.0 section 2.1.1: a new frame cannot continue another packet. */
    if (bc->client.write.pos != 0
#ifndef WOLFMQTT_STATIC_MEMORY
            || bc->out_q_pending_len != 0 || bc->direct_pending_len != 0 ||
            bc->connack_pending_len != 0
#endif
            ) {
        return MQTT_CODE_ERROR_SYSTEM;
    }

    XMEMSET(&disc, 0, sizeof(disc));
    disc.protocol_level = bc->protocol_level;
    disc.reason_code = reason_code;

    rc = MqttEncode_Disconnect(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc), &disc);
    if (rc > 0) {
        WBLOG_DBG(bc->broker, "broker: DISCONNECT send sock=%d reason=0x%02x",
            (int)bc->sock, reason_code);
        rc = BrokerClient_WriteDirect(bc, rc);
        if (rc > 0 || rc == MQTT_CODE_CONTINUE) {
            bc->disconnect_sent = 1;
        }
    }
    return rc;
}
#endif

/* -------------------------------------------------------------------------- */
/* Packet handlers                                                             */
/* -------------------------------------------------------------------------- */

/* Wipe the plaintext CONNECT in bc->rx_buf (the decoded username, password
 * and v5 authentication data point into it) and the bc->username /
 * bc->password copies. Nothing reads them once CONNECT is handled. */
static void BrokerClient_ScrubConnect(BrokerClient* bc, int rx_len)
{
    BROKER_FORCE_ZERO(bc->rx_buf, (word32)rx_len);
#ifdef WOLFMQTT_BROKER_AUTH
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(bc->username, BROKER_MAX_USERNAME_LEN);
    BROKER_FORCE_ZERO(bc->password, BROKER_MAX_PASSWORD_LEN);
#else
    if (bc->username != NULL) {
        BROKER_FORCE_ZERO(bc->username, XSTRLEN(bc->username) + 1);
    }
    if (bc->password != NULL) {
        BROKER_FORCE_ZERO(bc->password, (size_t)bc->password_len + 1);
    }
#endif
    bc->password_len = 0;
#endif
}

/* Returns: > 0 when an accepted CONNACK was fully written.
 *          0 when the CONNECT was refused for any reason (authentication,
 *            protocol level, ClientId, quota); the refusal CONNACK has been
 *            sent, or is still pending when bc->connack_pending_len != 0.
 *          MQTT_CODE_CONTINUE (dynamic memory builds) when an accepted
 *            CONNACK is only partly written and bc->connack_pending_len is
 *            set; the client is kept.
 *          Any other value < 0 is an error. */
static int BrokerHandle_Connect(BrokerClient* bc, int rx_len,
    MqttBroker* broker)
{
    int rc;
    MqttConnect mc;
    MqttConnectAck ack;
    MqttMessage lwt;
    word16 id_len = 0;
#ifdef WOLFMQTT_STATIC_MEMORY
    BrokerStaticOrphanSession* orphan = NULL;
    int had_static_session = 0;
#endif
    int ack_len = 0;
    /* [MQTT-3.2.2-2] Session Present is set when an accepted
     * CleanSession=0 connection resumes stored Session state for the
     * client_id. A resumed Session can carry subscriptions, queued and
     * in-flight outbound QoS 1/2 messages, and inbound QoS 2 identifiers
     * awaiting PUBREL, whether taken over from a still-connected client or
     * reclaimed from an orphaned or restored Session. Each takeover and
     * reclaim path below sets session_present when it carries any of that
     * state over; a new kind of Session state must do the same. */
    int session_present = 0;
#ifdef WOLFMQTT_V5
    int auto_assigned = 0;
#endif
#if defined(WOLFMQTT_BROKER_WILL) && defined(WOLFMQTT_STATIC_MEMORY) && \
    (defined(WOLFMQTT_V5) || WOLFMQTT_MAX_QOS >= 1)
    int will_props_len = 0;
#endif

    XMEMSET(&mc, 0, sizeof(mc));
    XMEMSET(&ack, 0, sizeof(ack));
    XMEMSET(&lwt, 0, sizeof(lwt));
    mc.lwt_msg = &lwt;

#ifdef WOLFMQTT_STATIC_MEMORY
    BrokerStaticOrphan_Sweep(broker, WOLFMQTT_BROKER_GET_TIME_S());
#endif

    WBLOG_INFO(broker, "broker: CONNECT recv sock=%d len=%d", (int)bc->sock, rx_len);
    rc = MqttDecode_Connect(bc->rx_buf, rx_len, &mc);
    /* The decoder records the Protocol Level once the Protocol Name checks
     * out, before the rest of the packet, whose layout depends on that
     * level. A CONNECT for a level this build does not support may then fail
     * to decode, yet [MQTT-3.1.2-2] still calls for CONNACK 0x01: let it
     * reach the unsupported-level refusal below. Level 0 means the decoder
     * stopped before reading it. */
    if (rc < 0 && (mc.protocol_level == 0 ||
            mc.protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_4
        #ifdef WOLFMQTT_V5
            || mc.protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_5
        #endif
            )) {
        WBLOG_ERR(broker, "broker: CONNECT decode failed rc=%d", rc);
    #ifdef WOLFMQTT_V5
        if (mc.props) { (void)MqttProps_Free(mc.props); }
        if (lwt.props) { (void)MqttProps_Free(lwt.props); }
    #endif
        return rc;
    }

#ifdef WOLFMQTT_V5
    /* Initialize early so every `goto send_connack` below produces a CONNACK
     * matching the client's protocol level (v5 CONNACK has a Properties
     * length and uses v5 reason codes). */
    ack.protocol_level = mc.protocol_level;
#endif

    /* [MQTT-3.1.2-2] Reject unsupported Protocol Level. Per spec, the server
     * MUST respond with CONNACK 0x01 (unacceptable protocol level) and then
     * disconnect. v3.1.1 (level 4) is always supported; v5 (level 5) only
     * when WOLFMQTT_V5 is compiled in. Other values reach this branch and
     * are refused before any session/will/auth processing. */
    if (mc.protocol_level != MQTT_CONNECT_PROTOCOL_LEVEL_4
#ifdef WOLFMQTT_V5
        && mc.protocol_level != MQTT_CONNECT_PROTOCOL_LEVEL_5
#endif
        ) {
        WBLOG_ERR(broker,
            "broker: unsupported protocol level %u sock=%d [MQTT-3.1.2-2]",
            (unsigned)mc.protocol_level, (int)bc->sock);
        ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_PROTO;
#ifdef WOLFMQTT_V5
        /* The client claimed an unknown protocol; we don't know what wire
         * format they expect for the CONNACK. Fall back to the v3.1.1
         * shape (no properties), which is what [MQTT-3.1.2-2] specifies
         * verbatim and is the simplest format any reasonable client can
         * parse. */
        ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif
        goto send_connack;
    }

    /* Store client ID */
#ifdef WOLFMQTT_STATIC_MEMORY
    bc->client_id[0] = '\0';
#endif
    if (mc.client_id) {
        if (MqttDecode_Num((byte*)mc.client_id - MQTT_DATA_LEN_SIZE,
                &id_len, MQTT_DATA_LEN_SIZE) == MQTT_DATA_LEN_SIZE) {
        #ifdef WOLFMQTT_STATIC_MEMORY
            if (id_len >= BROKER_MAX_CLIENT_ID_LEN) {
                WBLOG_ERR(broker,
                    "broker: client_id too long (%u >= %d) sock=%d",
                    (unsigned)id_len, BROKER_MAX_CLIENT_ID_LEN,
                    (int)bc->sock);
            #ifdef WOLFMQTT_V5
                if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    ack.return_code = MQTT_REASON_CLIENT_ID_NOT_VALID;
                }
                else
            #endif
                {
                    ack.return_code =
                        MQTT_CONNECT_ACK_CODE_REFUSED_ID;
                }
                goto send_connack;
            }
        #endif
            if (id_len > 0) {
                BROKER_STORE_STR(bc->client_id, mc.client_id, id_len,
                    BROKER_MAX_CLIENT_ID_LEN);
                if (!BROKER_STR_VALID(bc->client_id)) {
                    WBLOG_ERR(broker,
                        "broker: client_id store failed sock=%d",
                        (int)bc->sock);
                #ifdef WOLFMQTT_V5
                    if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                        ack.return_code = MQTT_REASON_SERVER_UNAVAILABLE;
                    }
                    else
                #endif
                    {
                        ack.return_code =
                            MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
                    }
                    goto send_connack;
                }
            }
        }
    }

    /* Reserve the "auto-" prefix for server-assigned IDs. Without this an
     * attacker could observe their own assigned auto-XXXXXXXX, then reconnect
     * with an explicit client_id matching a predicted future value and
     * hijack a victim's session via the duplicate-takeover path below. */
    if (id_len >= 5 && BROKER_STR_VALID(bc->client_id) &&
        XSTRNCMP(bc->client_id, "auto-", 5) == 0) {
        WBLOG_ERR(broker,
            "broker: client_id with reserved 'auto-' prefix sock=%d",
            (int)bc->sock);
    #ifdef WOLFMQTT_V5
        if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            ack.return_code = MQTT_REASON_CLIENT_ID_NOT_VALID;
        }
        else
    #endif
        {
            ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_ID;
        }
        goto send_connack;
    }

    /* [MQTT-3.1.3-8] v3.1.1: zero-length ClientId requires CleanSession=1.
     * The server MUST respond with CONNACK 0x02 (Identifier rejected) and
     * close the connection. v5 dropped this restriction in favor of Clean
     * Start + Session Expiry Interval, so it is enforced for v3.1.1 only. */
    if (id_len == 0 && !mc.clean_session
#ifdef WOLFMQTT_V5
        && mc.protocol_level < MQTT_CONNECT_PROTOCOL_LEVEL_5
#endif
        ) {
        WBLOG_ERR(broker,
            "broker: empty ClientId with clean_session=0 sock=%d "
            "[MQTT-3.1.3-8]", (int)bc->sock);
        ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_ID;
        goto send_connack;
    }

    bc->protocol_level = mc.protocol_level;
    bc->keep_alive_sec = mc.keep_alive_sec;
    bc->last_rx = WOLFMQTT_BROKER_GET_TIME_S();

    /* Default Session Expiry, overridden below by an explicit v5 property:
     *  - v5: 0 regardless of Clean Start [MQTT-3.1.2.11.2].
     *  - v3.1.1 clean_session=0: 0xFFFFFFFF (MQTT 3.1.1 sec 3.1.2.4).
     *  - v3.1.1 clean_session=1: 0. */
#ifdef WOLFMQTT_V5
    if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        bc->session_expiry_sec = 0;
    }
    else
#endif
    if (!mc.clean_session) {
        bc->session_expiry_sec = 0xFFFFFFFFu;
    }
    else {
        bc->session_expiry_sec = 0;
    }

#ifdef WOLFMQTT_STATIC_MEMORY
    bc->static_client_receive_max = 0xFFFF;
#endif
#ifdef WOLFMQTT_V5
    /* Protocol-error rejections must run even under static memory. */
    if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            mc.props != NULL) {
        MqttProp* rm_prop = BrokerProps_Find(mc.props,
                MQTT_PROP_RECEIVE_MAX);
        MqttProp* am_prop = BrokerProps_Find(mc.props,
                MQTT_PROP_AUTH_METHOD);
        /* [MQTT-3.1.2.11.3] Receive Maximum 0 is a Protocol Error. */
        if (rm_prop != NULL && rm_prop->data_short == 0) {
            WBLOG_ERR(broker,
                "broker: Receive Maximum 0 is a Protocol Error sock=%d "
                "[MQTT-3.1.2.11.3]", (int)bc->sock);
            ack.return_code = MQTT_REASON_PROTOCOL_ERR;
            goto send_connack;
        }
        /* No Enhanced Authentication support; refuse an Auth Method. */
        if (am_prop != NULL) {
            WBLOG_ERR(broker,
                "broker: Authentication Method unsupported sock=%d",
                (int)bc->sock);
            ack.return_code = MQTT_REASON_BAD_AUTH_METHOD;
            goto send_connack;
        }
    }
#endif
#ifdef WOLFMQTT_V5
    /* Capture Receive Maximum and Session Expiry for this session. */
    if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            mc.props != NULL) {
        MqttProp* rm_prop = BrokerProps_Find(mc.props,
                MQTT_PROP_RECEIVE_MAX);
        MqttProp* se_prop = BrokerProps_Find(mc.props,
                MQTT_PROP_SESSION_EXPIRY_INTERVAL);
        if (rm_prop != NULL) {
#ifdef WOLFMQTT_STATIC_MEMORY
            bc->static_client_receive_max = rm_prop->data_short;
#else
            bc->client_receive_max = rm_prop->data_short;
            WBLOG_DBG(broker,
                "broker: client Receive Maximum sock=%d value=%u",
                (int)bc->sock, (unsigned)bc->client_receive_max);
#endif
        }
        /* [MQTT-3.1.2.11.2] v5 Session Expiry Interval. Absent means the
         * default set above stands (always 0 for v5). */
        if (se_prop != NULL) {
            bc->session_expiry_sec = se_prop->data_int;
            WBLOG_DBG(broker,
                "broker: client Session Expiry sock=%d value=%u",
                (int)bc->sock, (unsigned)bc->session_expiry_sec);
        }
    }
#endif

    /* [MQTT-3.1.3-6] If we accepted a zero-length ClientId, assign a unique
     * server-generated one before the duplicate-check / session-resume block
     * below so the assigned ID flows through normal handling. v5 also echoes
     * it back to the client via the Assigned Client Identifier property
     * (emitted in the v5 CONNACK construction below); v3.1.1 has no such
     * field, so the assignment is server-internal. */
    if (id_len == 0 && !BROKER_STR_VALID(bc->client_id)) {
        /* "auto-" + 8 hex chars + NUL. The counter advances on every empty-ID
         * CONNECT that reaches this point - including connects that are later
         * refused (e.g., auth failure below) - so it is not a count of
         * accepted clients. */
        static const char hex_digits[] = "0123456789abcdef";
        char auto_id[14];
        const word16 auto_len = 13;
        word32 id_value = broker->next_auto_id++;
        int i;
        if (broker->next_auto_id == 0) {
            /* Skip 0 on wrap for stylistic consistency with next_packet_id;
             * unlike packet IDs, 0 has no protocol significance here. */
            broker->next_auto_id = 1;
        }
        XMEMCPY(auto_id, "auto-", 5);
        for (i = 7; i >= 0; i--) {
            auto_id[5 + i] = hex_digits[id_value & 0xF];
            id_value >>= 4;
        }
        auto_id[auto_len] = '\0';
        BROKER_STORE_STR(bc->client_id, auto_id, auto_len,
            BROKER_MAX_CLIENT_ID_LEN);
        if (!BROKER_STR_VALID(bc->client_id)) {
            /* Storage failed (e.g., WOLFMQTT_MALLOC returned NULL in the
             * dynamic-memory path). Refuse rather than proceeding with an
             * untracked client. */
            WBLOG_ERR(broker,
                "broker: auto-id store failed sock=%d", (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_SERVER_UNAVAILABLE;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
    #ifdef WOLFMQTT_V5
        auto_assigned = 1;
    #endif
    }

    WBLOG_INFO(broker, "broker: CONNECT proto=%u clean=%d will=%d client_id=%s",
        mc.protocol_level, mc.clean_session, mc.enable_lwt,
        BrokerLog_Sanitize(
            BROKER_STR_VALID(bc->client_id) ? bc->client_id : "(null)"));

    /* Client ID uniqueness and clean session handling */
    bc->clean_session = mc.clean_session;

    /* Validate credentials BEFORE any session-state mutation. Storing the
     * username/password and running the credential gate here ensures an
     * unauthenticated peer that guesses a client_id cannot disconnect the
     * victim, fire its LWT, or hijack/destroy its persisted subscriptions:
     * the duplicate-takeover and orphan-reassociation logic below only runs
     * once auth has passed. */
#ifdef WOLFMQTT_BROKER_AUTH
#ifdef WOLFMQTT_STATIC_MEMORY
    bc->username[0] = '\0';
    bc->password[0] = '\0';
#endif
    bc->password_len = 0;
    if (mc.username) {
        word16 ulen = 0;
        if (MqttDecode_Num((byte*)mc.username - MQTT_DATA_LEN_SIZE,
                &ulen, MQTT_DATA_LEN_SIZE) == MQTT_DATA_LEN_SIZE) {
        #ifdef WOLFMQTT_STATIC_MEMORY
            if (ulen >= BROKER_MAX_USERNAME_LEN) {
                WBLOG_ERR(broker,
                    "broker: username too long (%u >= %d) sock=%d",
                    (unsigned)ulen, BROKER_MAX_USERNAME_LEN,
                    (int)bc->sock);
            #ifdef WOLFMQTT_V5
                if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    ack.return_code = MQTT_REASON_BAD_USER_OR_PASS;
                }
                else
            #endif
                {
                    ack.return_code =
                        MQTT_CONNECT_ACK_CODE_REFUSED_BAD_USER_PWD;
                }
                goto send_connack;
            }
        #endif
            BROKER_STORE_STR_SENSITIVE(bc->username, mc.username, ulen,
                BROKER_MAX_USERNAME_LEN);
        }
    }
    if (mc.password) {
        /* [MQTT-3.1.3.5] Password is Binary Data, so its length comes from
         * the wire (MqttDecode_Connect reports it in password_len), not from
         * XSTRLEN over a pointer into a rx_buf that is not NUL terminated. */
        word16 plen = mc.password_len;
    #ifdef WOLFMQTT_STATIC_MEMORY
        if (plen >= BROKER_MAX_PASSWORD_LEN) {
            WBLOG_ERR(broker,
                "broker: password too long (%u >= %d) sock=%d",
                (unsigned)plen, BROKER_MAX_PASSWORD_LEN,
                (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_BAD_USER_OR_PASS;
            }
            else
        #endif
            {
                ack.return_code =
                    MQTT_CONNECT_ACK_CODE_REFUSED_BAD_USER_PWD;
            }
            goto send_connack;
        }
    #endif
        /* The binary-sensitive store records the actual length in
         * bc->password_len so wipe and compare paths don't fall back to
         * XSTRLEN truncation. */
        BROKER_STORE_BIN_SENSITIVE(bc->password, bc->password_len,
            mc.password, plen, BROKER_MAX_PASSWORD_LEN);
    }
    if (broker->auth_user || broker->auth_pass) {
        int auth_ok = 1;
        /* Defense in depth: MqttBroker_Start rejects a partial credential
         * config, but MqttBroker struct fields are public and a caller may
         * set them after start or ignore the start error. If only one of the
         * pair is configured, fail closed rather than authenticating on the
         * configured half and accepting any value for the missing one. */
        if (broker->auth_user == NULL || broker->auth_pass == NULL) {
            auth_ok = 0;
        }
        if (broker->auth_user && (
        #ifndef WOLFMQTT_STATIC_MEMORY
            bc->username == NULL ||
        #endif
            bc->username[0] == '\0' ||
            BrokerStrCompare(broker->auth_user, bc->username,
                BROKER_MAX_USERNAME_LEN) != 0)) {
            auth_ok = 0;
        }
        if (broker->auth_pass && (
        #ifndef WOLFMQTT_STATIC_MEMORY
            bc->password == NULL ||
        #endif
            bc->password_len == 0 ||
            BrokerBufCompare((const byte*)broker->auth_pass,
                BrokerStrLenBounded(broker->auth_pass, BROKER_MAX_PASSWORD_LEN),
                (const byte*)bc->password, (int)bc->password_len,
                BROKER_MAX_PASSWORD_LEN) != 0)) {
            auth_ok = 0;
        }
        if (!auth_ok) {
            WBLOG_ERR(broker, "broker: auth failed sock=%d user=%s",
                (int)bc->sock,
            #ifdef WOLFMQTT_STATIC_MEMORY
                BrokerLog_Sanitize(bc->username[0] ? bc->username : "(null)"));
            #else
                BrokerLog_Sanitize((bc->username && bc->username[0])
                    ? bc->username : "(null)"));
            #endif
        #ifndef WOLFMQTT_BROKER_NO_LOG
            BrokerLog_SanitizeClear();
        #endif
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_BAD_USER_OR_PASS;
            }
            else
        #endif
            {
                ack.return_code =
                    MQTT_CONNECT_ACK_CODE_REFUSED_BAD_USER_PWD;
            }
            goto send_connack;
        }
    }
#endif /* WOLFMQTT_BROKER_AUTH */

#ifndef WOLFMQTT_BROKER_WILL
    /* Refuse a Will-bearing CONNECT before any session takeover/reclaim so a
     * rejected connection does not first destroy the client's prior session. */
    if (mc.enable_lwt) {
        WBLOG_ERR(broker,
            "broker: Will not supported (WOLFMQTT_BROKER_WILL disabled) "
            "sock=%d", (int)bc->sock);
    #ifdef WOLFMQTT_V5
        if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            ack.return_code = MQTT_REASON_IMPL_SPECIFIC_ERR;
        }
        else
    #endif
        {
            ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
        }
        goto send_connack;
    }
#endif

#ifdef WOLFMQTT_BROKER_WILL
    /* Complete all refusal checks before takeover, Clean Start deletion, or
     * marking this connection established. */
    if (mc.enable_lwt && mc.lwt_msg != NULL) {
    #ifdef WOLFMQTT_STATIC_MEMORY
        if (mc.lwt_msg->topic_name_len >= BROKER_MAX_TOPIC_LEN) {
            WBLOG_ERR(broker,
                "broker: LWT topic too long (%u >= %d) sock=%d",
                (unsigned)mc.lwt_msg->topic_name_len,
                BROKER_MAX_TOPIC_LEN, (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_TOPIC_NAME_INVALID;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
    #endif
    #ifndef BROKER_ALLOW_CLIENT_DOLLAR_TOPICS
        /* MQTT 3.1.1 and 5.0 section 4.7.2: the Will Topic is a Topic Name
         * from the client, so the rule refusing client PUBLISHes to '$'
         * Topic Names applies to it too. */
        if (mc.lwt_msg->topic_name != NULL &&
                mc.lwt_msg->topic_name_len > 0 &&
                mc.lwt_msg->topic_name[0] == '$') {
            WBLOG_ERR(broker, "broker: LWT topic is a reserved $ topic "
                "sock=%d", (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_TOPIC_NAME_INVALID;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
    #endif
        if (mc.lwt_msg->total_len > BROKER_MAX_WILL_PAYLOAD_LEN) {
            WBLOG_ERR(broker,
                "broker: LWT payload too large (%u > %d) sock=%d",
                (unsigned)mc.lwt_msg->total_len,
                BROKER_MAX_WILL_PAYLOAD_LEN, (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_PACKET_TOO_LARGE;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_STATIC_MEMORY)
        /* Will Properties are v5 only. Refuse rather than drop any. */
        will_props_len = BrokerWill_EncodeProps(mc.lwt_msg->props, NULL);
        if (will_props_len > BROKER_MAX_WILL_PROPS_LEN ||
                BrokerWill_CountProps(mc.lwt_msg->props) >
                    BROKER_WILL_PROPS_STACK_ENTRIES) {
            WBLOG_ERR(broker,
                "broker: LWT properties too large (max %d) sock=%d",
                BROKER_MAX_WILL_PROPS_LEN, (int)bc->sock);
            ack.return_code = MQTT_REASON_PACKET_TOO_LARGE;
            goto send_connack;
        }
#endif
#if defined(WOLFMQTT_STATIC_MEMORY) && WOLFMQTT_MAX_QOS >= 1
        /* A Will at QoS 1/2 after the WOLFMQTT_MAX_QOS limit may be queued
         * for an offline Session, so payload and properties must fit one
         * offline slot together. */
        if (mc.lwt_msg->qos > MQTT_QOS_0 &&
                (word32)will_props_len + mc.lwt_msg->total_len >
                    BROKER_MAX_STATIC_OFFLINE_DATA_LEN) {
            WBLOG_ERR(broker,
                "broker: LWT payload and properties too large (max %d) "
                "sock=%d", BROKER_MAX_STATIC_OFFLINE_DATA_LEN,
                (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_PACKET_TOO_LARGE;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
#endif
#ifdef WOLFMQTT_V5
        /* [MQTT-3.2.2-11] A v5 Server that caps Maximum QoS below the requested
         * Will QoS must refuse the connection, not silently downgrade the Will
         * delivery QoS. v3.1.1 has no Maximum QoS advertisement, so it is still
         * downgraded when the Will is stored below. */
        if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
                mc.lwt_msg->qos > WOLFMQTT_MAX_QOS) {
            WBLOG_ERR(broker,
                "broker: LWT QoS %d exceeds max %d sock=%d",
                (int)mc.lwt_msg->qos, WOLFMQTT_MAX_QOS, (int)bc->sock);
            ack.return_code = MQTT_REASON_QOS_NOT_SUPPORTED;
            goto send_connack;
        }
#ifndef WOLFMQTT_BROKER_RETAINED
        /* A v5 Server that does not support retained messages must refuse a
         * CONNECT whose Will Retain is set, not accept it while advertising
         * Retain Available = 0 in the same CONNACK. */
        if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
                mc.lwt_msg->retain != 0) {
            WBLOG_ERR(broker,
                "broker: LWT retain unsupported sock=%d", (int)bc->sock);
            ack.return_code = MQTT_REASON_RETAIN_NOT_SUPPORTED;
            goto send_connack;
        }
#endif
#endif
    }
#endif

    /* Store the Will and build the CONNACK properties that acceptance depends
     * on before any existing Session is touched. A refusal from here on must
     * leave a connected client with the same ClientId, and every stored
     * Session, as they were. */
    BrokerClient_ClearWill(bc);
#ifdef WOLFMQTT_BROKER_WILL
    if (mc.enable_lwt && mc.lwt_msg != NULL) {
        int will_stored = 1;
        if (mc.lwt_msg->topic_name != NULL &&
            mc.lwt_msg->topic_name_len > 0) {
            BROKER_STORE_STR(bc->will_topic, mc.lwt_msg->topic_name,
                mc.lwt_msg->topic_name_len, BROKER_MAX_TOPIC_LEN);
#ifndef WOLFMQTT_STATIC_MEMORY
            if (bc->will_topic == NULL) {
                will_stored = 0;
            }
#endif
        }
        if (will_stored && mc.lwt_msg->total_len > 0 &&
                mc.lwt_msg->buffer != NULL) {
            word16 wp_len;
            wp_len = (word16)mc.lwt_msg->total_len;
#ifdef WOLFMQTT_STATIC_MEMORY
            XMEMCPY(bc->will_payload, mc.lwt_msg->buffer, wp_len);
#else
            bc->will_payload = (byte*)WOLFMQTT_MALLOC(wp_len);
            if (bc->will_payload != NULL) {
                XMEMCPY(bc->will_payload, mc.lwt_msg->buffer, wp_len);
            }
            else {
                wp_len = 0;
                will_stored = 0;
            }
#endif
            bc->will_payload_len = wp_len;
        }
#ifdef WOLFMQTT_V5
        if (will_stored && BrokerClient_StoreWillProps(bc,
                mc.lwt_msg->props) != MQTT_CODE_SUCCESS) {
            will_stored = 0;
        }
#endif
        if (!will_stored) {
            /* A Will missing its topic or payload would be dropped or
             * published altered, so refuse the connection instead. */
            WBLOG_ERR(broker, "broker: LWT alloc failed sock=%d",
                (int)bc->sock);
            BrokerClient_ClearWill(bc);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_SERVER_UNAVAILABLE;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
        /* Clamp will QoS to this build's Maximum QoS. A v5 Will over the cap
         * was already refused above, so this only downgrades v3.1.1, which has
         * no Maximum QoS advertisement to reject against. */
        bc->will_qos = (mc.lwt_msg->qos > WOLFMQTT_MAX_QOS) ?
            (MqttQoS)WOLFMQTT_MAX_QOS : mc.lwt_msg->qos;
        bc->will_retain = mc.lwt_msg->retain;
        bc->will_delay_sec = 0;
#ifdef WOLFMQTT_V5
        if (mc.lwt_msg->props != NULL) {
            MqttProp* prop = BrokerProps_Find(mc.lwt_msg->props,
                MQTT_PROP_WILL_DELAY_INTERVAL);
            if (prop != NULL) {
                /* [MQTT-3.1.2.11.5] Honor the negotiated value, but clamp to a
                 * sane maximum so a client advertising a huge delay cannot
                 * hold a pending-will slot indefinitely. */
                if (prop->data_int > BROKER_MAX_WILL_DELAY_SEC) {
                    bc->will_delay_sec = BROKER_MAX_WILL_DELAY_SEC;
                }
                else {
                    bc->will_delay_sec = prop->data_int;
                }
            }
        }
#endif
        bc->has_will = 1;
        WBLOG_DBG(broker, "broker: LWT stored sock=%d topic=%s qos=%d retain=%d "
            "len=%u delay=%u", (int)bc->sock, BrokerLog_Sanitize(bc->will_topic),
            bc->will_qos, bc->will_retain,
            (unsigned)bc->will_payload_len,
            (unsigned)bc->will_delay_sec);
    }
#endif /* WOLFMQTT_BROKER_WILL */

#ifdef WOLFMQTT_V5
    /* Release the decoded CONNECT and Will properties before building the
     * CONNACK: they share the fixed property pool, and a CONNECT carrying many
     * User Properties would otherwise exhaust it and drop the mandatory
     * Assigned Client Identifier added below. */
    if (mc.props != NULL) {
        (void)MqttProps_Free(mc.props);
        mc.props = NULL;
    }
    if (lwt.props != NULL) {
        (void)MqttProps_Free(lwt.props);
        lwt.props = NULL;
    }
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        MqttProp* prop;
        int adv_failed = 0;

        /* [MQTT-3.1.3-6] Echo any server-assigned ClientId to v5 clients.
         * Keyed off auto_assigned (set in the auto-id branch above) so this
         * stays true to its name even if a future code path populates
         * bc->client_id from another source (e.g., a TLS-cert identity). */
        if (auto_assigned) {
            prop = MqttProps_Add(&ack.props);
            if (prop != NULL) {
                prop->type = MQTT_PROP_ASSIGNED_CLIENT_ID;
                prop->data_str.str = bc->client_id;
                prop->data_str.len = (word16)XSTRLEN(bc->client_id);
            }
            else {
                /* [MQTT-3.1.3-6] An empty-ClientId client must be told its
                 * assigned id; refuse rather than accept an unusable connection
                 * when the property pool cannot hold it. */
                ack.return_code = MQTT_REASON_SERVER_UNAVAILABLE;
                goto send_connack;
            }
        }

        /* Advertise feature availability. An absent availability property
         * means the feature is supported (MQTT 5.0 sections 3.2.2.3.11,
         * 3.2.2.3.12 and 3.2.2.3.15), so failing to add one that reports an
         * unsupported feature must refuse the connection. */
        prop = MqttProps_Add(&ack.props);
        if (prop != NULL) {
            prop->type = MQTT_PROP_RETAIN_AVAIL;
    #ifdef WOLFMQTT_BROKER_RETAINED
            prop->data_byte = 1;
    #else
            prop->data_byte = 0;
    #endif
        }
    #ifndef WOLFMQTT_BROKER_RETAINED
        else {
            adv_failed = 1;
        }
    #endif
        prop = MqttProps_Add(&ack.props);
        if (prop != NULL) {
            prop->type = MQTT_PROP_WILDCARD_SUB_AVAIL;
    #ifdef WOLFMQTT_BROKER_WILDCARDS
            prop->data_byte = 1;
    #else
            prop->data_byte = 0;
    #endif
        }
    #ifndef WOLFMQTT_BROKER_WILDCARDS
        else {
            adv_failed = 1;
        }
    #endif
        /* Shared Subscriptions are not implemented. */
        prop = MqttProps_Add(&ack.props);
        if (prop != NULL) {
            prop->type = MQTT_PROP_SHARED_SUBSCRIPTION_AVAIL;
            prop->data_byte = 0;
        }
        else {
            adv_failed = 1;
        }
        /* Subscription Identifiers are not implemented, and their absence
         * would mean supported (MQTT 5.0 section 3.2.2.3.12). */
        prop = MqttProps_Add(&ack.props);
        if (prop != NULL) {
            prop->type = MQTT_PROP_SUBSCRIPTION_ID_AVAIL;
            prop->data_byte = 0;
        }
        else {
            adv_failed = 1;
        }
        /* [MQTT-3.2.2.3.4] Maximum QoS property MUST be 0 or 1. Absence
         * of the property signals server supports Maximum QoS 2. Emitting
         * Maximum QoS = 2 is a Protocol Error and strict v5 clients (e.g.
         * mosquitto) will disconnect on receipt. Emit the property only
         * when this build caps below QoS 2 via WOLFMQTT_MAX_QOS, and
         * refuse the connection when it cannot be added. */
    #if WOLFMQTT_MAX_QOS < 2
        prop = MqttProps_Add(&ack.props);
        if (prop != NULL) {
            prop->type = MQTT_PROP_MAX_QOS;
            prop->data_byte = (byte)WOLFMQTT_MAX_QOS;
        }
        else {
            adv_failed = 1;
        }
    #endif
        /* [MQTT-3.2.2.3.3] Receive Maximum. Advertise the broker's
         * per-client inbound QoS 1/2 cap so well-behaved publishers can
         * pace themselves. We accept up to BROKER_MAX_INBOUND_QOS2
         * concurrent QoS 2 PUBLISHes awaiting PUBREL ([MQTT-4.3.3]); use
         * the same number as the wire value. Absence would mean 65535, so
         * refuse the connection when it cannot be added. The property MUST
         * NOT be 0 - we skip the emission entirely in that (unreachable)
         * case so a future tunable down to 0 cannot send an illegal value.
         * The cap applies in both dynamic and static memory modes. */
        if (BROKER_MAX_INBOUND_QOS2 > 0) {
            prop = MqttProps_Add(&ack.props);
            if (prop != NULL) {
                prop->type = MQTT_PROP_RECEIVE_MAX;
                prop->data_short =
                    (BROKER_MAX_INBOUND_QOS2 > 0xFFFF) ?
                    (word16)0xFFFF :
                    (word16)BROKER_MAX_INBOUND_QOS2;
            }
            else {
                adv_failed = 1;
            }
        }
        if (adv_failed) {
            WBLOG_ERR(broker, "broker: CONNACK property alloc failed sock=%d",
                (int)bc->sock);
            ack.return_code = MQTT_REASON_SERVER_UNAVAILABLE;
            goto send_connack;
        }
    }
#endif

#if defined(WOLFMQTT_V5) && defined(WOLFMQTT_BROKER_WILL)
    /* [MQTT-3.1.2-8] A delayed Will may only be published after its delay
     * or Session end, so it needs a pending-Will slot when the connection
     * ends. Refuse the CONNECT (Quota exceeded, MQTT 5.0 section 3.2.2.2)
     * when none can be reserved, instead of publishing the Will early.
     * Checked before any Session storage is reserved or updated below, so
     * the refusal leaves every Session as it was. */
    if (bc->has_will && bc->will_delay_sec > 0 &&
            bc->session_expiry_sec != 0 &&
            BrokerPendingWill_Reserved(broker, bc) >=
                BROKER_MAX_PENDING_WILLS) {
        WBLOG_ERR(broker, "broker: pending-will quota exceeded sock=%d",
            (int)bc->sock);
        ack.return_code = MQTT_REASON_QUOTA_EXCEEDED;
        goto send_connack;
    }
#ifndef WOLFMQTT_STATIC_MEMORY
    /* Reserve its storage too, so deferring it at disconnect cannot fail. */
    if (bc->has_will && bc->will_delay_sec > 0 &&
            bc->session_expiry_sec != 0 &&
            BrokerPendingWill_Reserve(bc) != MQTT_CODE_SUCCESS) {
        WBLOG_ERR(broker, "broker: pending-will reserve failed sock=%d",
            (int)bc->sock);
        ack.return_code = MQTT_REASON_QUOTA_EXCEEDED;
        goto send_connack;
    }
#endif
#endif

#ifdef WOLFMQTT_STATIC_MEMORY
    /* Reserve bounded Session storage before accepting a persistent
     * connection. Refusing a new Session preserves every existing Session;
     * eviction here would let a new client destroy another client's state. */
    if (bc->session_expiry_sec != 0) {
        orphan = BrokerStaticOrphan_Take(broker, bc, &had_static_session);
        if (orphan == NULL) {
            WBLOG_ERR(broker,
                "broker: static persistent-session quota exceeded sock=%d",
                (int)bc->sock);
        #ifdef WOLFMQTT_V5
            if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                ack.return_code = MQTT_REASON_QUOTA_EXCEEDED;
            }
            else
        #endif
            {
                ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
            }
            goto send_connack;
        }
    }
    else {
        /* A zero interval ends the Session after this connection closes; it
         * does not prevent Clean Start=0 from resuming an existing Session
         * for this connection [MQTT-3.1.2-4]. */
        BrokerStaticOrphan_Sweep(broker, WOLFMQTT_BROKER_GET_TIME_S());
        orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
        had_static_session = (orphan != NULL);
    }
#else
    /* Bound persistent Sessions the same way: at BROKER_MAX_PERSIST_SESSIONS
     * a new one is refused here, rather than admitted and later made room for
     * by evicting another client's saved Session when this one goes offline.
     * Resuming or taking over this ClientId's own Session is not counted. */
    if (bc->session_expiry_sec != 0 && BROKER_STR_VALID(bc->client_id) &&
            BrokerSession_CountOthers(broker, bc->client_id) >=
                BROKER_MAX_PERSIST_SESSIONS) {
        WBLOG_ERR(broker,
            "broker: persistent-session quota exceeded sock=%d",
            (int)bc->sock);
    #ifdef WOLFMQTT_V5
        if (mc.protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            ack.return_code = MQTT_REASON_QUOTA_EXCEEDED;
        }
        else
    #endif
        {
            ack.return_code = MQTT_CONNECT_ACK_CODE_REFUSED_UNAVAIL;
        }
        goto send_connack;
    }
#endif

    bc->session_established = 1;

    if (rc > 0 && BROKER_STR_VALID(bc->client_id)) {
        BrokerClient* old;

        /* A pending Will for this client_id is cancelled when its Session is
         * resumed [MQTT-3.1.3-9], and published when Clean Start 1 ends that
         * Session (MQTT 5.0 section 3.1.3.2.2), as on takeover. */
        if (mc.clean_session) {
            BrokerPendingWill_PublishNow(broker, bc->client_id);
        }
        else {
            BrokerPendingWill_Cancel(broker, bc->client_id);
        }

        old = BrokerClient_FindByClientId(broker, bc->client_id, bc);
        if (old != NULL) {
            WBLOG_INFO(broker, "broker: duplicate client_id=%s, disconnecting "
                "old sock=%d", BrokerLog_Sanitize(bc->client_id),
                (int)old->sock);
#ifndef WOLFMQTT_STATIC_MEMORY
            old->takeover_closing = 1;
#endif
#ifdef ENABLE_MQTT_WEBSOCKET
            /* Guard old across its takeover fan-out: a re-entrant
             * LWS_CALLBACK_CLOSED for old's dropped socket must take the
             * deferred-remove path instead of freeing old mid-takeover, which
             * would UAF (BrokerSubs_RemoveClient) and double-free below. */
            if (old->ws_ctx != NULL) {
                ((BrokerWsCtx*)old->ws_ctx)->processing = 1;
            }
#endif
            /* Publish old client's will on takeover */
#ifdef WOLFMQTT_V5
            if (old->protocol_level < MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                BrokerClient_PublishWill(broker, old);
            }
            else {
#ifdef WOLFMQTT_BROKER_WILL
                /* MQTT 5.0 section 3.1.4: a resumed Session suppresses a
                 * delayed Will [MQTT-3.1.3-9]; an ending Session or a zero
                 * Will Delay publishes it now. Done before the DISCONNECT so
                 * a copy for the old connection itself (subscribed to its
                 * own Will topic) is not written after it [MQTT-3.14.4-1]. */
                if (old->will_delay_sec > 0 && !mc.clean_session &&
                        old->session_expiry_sec != 0) {
                    BrokerClient_ClearWill(old);
                }
                else {
                    old->will_delay_sec = 0;
                    BrokerClient_PublishWill(broker, old);
                }
#endif
                BrokerSend_Disconnect(old,
                    MQTT_REASON_SESSION_TAKEN_OVER);
            }
#else
            BrokerClient_PublishWill(broker, old);
#endif
#ifdef ENABLE_MQTT_WEBSOCKET
            if (old->ws_ctx != NULL) {
                ((BrokerWsCtx*)old->ws_ctx)->processing = 0;
            }
#endif
            /* Reassociate only if the old session survives the takeover.
             * [MQTT-3.1.2.11.2] a zero Session Expiry ends the old session when
             * its connection closes - which the takeover is doing - so its subs
             * and QoS2 state must not carry into the new client. Matches the
             * old_persists check the QoS2 takeover helper already applies. */
            if (!mc.clean_session && old->session_expiry_sec != 0) {
                /* The old connection's persistent Session is being resumed,
                 * even when it holds no subscriptions or queued messages:
                 * that is still Session state (MQTT 3.1.1 section 3.1.2.4,
                 * [MQTT-3.2.2-2]; MQTT 5.0 section 4.1, [MQTT-3.2.2-3]). */
                if (old->session_established) {
                    session_present = 1;
                }
                /* Reassociate old client's subs to new client */
                if (BrokerSubs_ReassociateClient(broker, bc->client_id, bc)
                    > 0) {
                    session_present = 1;
                }
#ifndef WOLFMQTT_STATIC_MEMORY
                /* [MQTT-4.4.0-1] Keep pending and in-flight deliveries in the
                 * resumed Session before freeing the old connection. */
                BrokerClient_DropPartialQos0(broker, old);
                if (old->out_q_head != NULL) {
                    bc->out_q_head = old->out_q_head;
                    bc->out_q_tail = old->out_q_tail;
                    bc->out_q_count = old->out_q_count;
                    bc->out_q_inflight = 0;
                    old->out_q_head = NULL;
                    old->out_q_tail = NULL;
                    old->out_q_count = 0;
                    old->out_q_inflight = 0;

                    BrokerClient_ResumeOutQueue(broker, bc);
                    session_present = 1;
                }
#endif
            #if WOLFMQTT_MAX_QOS >= 2
                /* Carry inbound QoS2 dedup state so a retransmit after the
                 * takeover is still recognized, but only from a surviving
                 * session (see helper). Transferred state is Session state, so
                 * report Session Present even when there are no subs. */
                if (BrokerInboundQos2_Takeover(bc, old)) {
                    session_present = 1;
                }
            #endif
#ifdef WOLFMQTT_STATIC_MEMORY
                orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
                if (orphan != NULL) {
                    BrokerStaticOrphan_ResetDelivery(orphan);
                }
#endif
            }
#ifdef WOLFMQTT_STATIC_MEMORY
            else if (old->session_expiry_sec == 0) {
                /* The takeover closes the old connection, so its zero-expiry
                 * Session ends now [MQTT-3.1.2.11.2]. Discard any carrier
                 * reserved before takeover and do not report Session Present. */
                orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
                if (orphan != NULL) {
                    BrokerStaticOrphan_DropFull(broker, orphan);
                    orphan = NULL;
                }
                had_static_session = 0;
            }
#endif
            BrokerSubs_RemoveClient(broker, old);
            BrokerClient_Remove(broker, old);
        }
        else if (!mc.clean_session) {
            /* No existing client, but check for orphaned subs from
             * a previous session (clean_session=0 reconnect) */
            if (BrokerSubs_ReassociateClient(broker, bc->client_id, bc)
                > 0) {
                session_present = 1;
            }
        }
        if (mc.clean_session) {
            /* Remove any remaining subs for this client_id */
            BrokerSubs_RemoveByClientId(broker, bc->client_id);
#ifdef WOLFMQTT_STATIC_MEMORY
            orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
            if (orphan != NULL) {
                BrokerStaticOrphan_Clear(orphan);
                had_static_session = 0;
            }
            if (bc->session_expiry_sec != 0) {
                orphan = BrokerStaticOrphan_Take(broker, bc, NULL);
            }
#else
            {
                BrokerOrphanSession* o =
                    BrokerOrphan_Find(broker, bc->client_id);
                if (o != NULL) {
                    BrokerOrphan_Remove(broker, o);
                }
            }
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
            /* Clean Start discards the prior Session even when it belonged to
             * a live client and therefore had no orphan carrier
             * [MQTT-3.1.2.4]. */
            (void)BrokerPersist_DelSubs(broker, bc->client_id);
            (void)BrokerPersist_DelSession(broker, bc->client_id);
            (void)BrokerPersist_DelOutQueue(broker, bc->client_id);
#endif
        }
#ifdef WOLFMQTT_STATIC_MEMORY
        else {
            orphan = BrokerStaticOrphan_Find(broker, bc->client_id);
            if (orphan == NULL && bc->session_expiry_sec != 0) {
                /* A zero-expiry live Session may have been discarded during
                 * takeover. Reserve a fresh carrier for the new Session. */
                orphan = BrokerStaticOrphan_Take(broker, bc, NULL);
            }
            if (orphan != NULL) {
                orphan->protocol_level = bc->protocol_level;
#if WOLFMQTT_MAX_QOS >= 2
                BrokerStaticOrphan_ReclaimInboundQos2(orphan, bc);
#endif
                if (had_static_session) {
                    session_present = 1;
                }
            }
        }
#else
        else {
            /* Persistent session reconnect: pick up any queued messages
             * left by the prior incarnation. The Session Expiry Interval
             * comes from this CONNECT [MQTT-3.1.2.11.2]. Drain is invoked
             * further down, after CONNACK is sent. */
            if (BrokerOrphan_Reclaim(broker, bc)) {
                session_present = 1;
            }
        }
#endif
    }

#ifdef WOLFMQTT_V5
    if (session_present &&
            bc->protocol_level < MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        BrokerSession_DropV5Options(broker, bc);
    }
#endif

    /* Credentials were already validated above, before any session-state
     * mutation. [MQTT-3.2.2-2]: when the accepted CleanSession=0 connection
     * finds stored session state, Session Present MUST be 1; otherwise it
     * MUST be 0. The flag is cleared again below for any path that overrides
     * return_code to a non-zero refusal - [MQTT-3.2.2-4] requires Session
     * Present=0 on a refused CONNACK. */
    ack.flags = session_present ? MQTT_CONNECT_ACK_FLAG_SESSION_PRESENT : 0;
    ack.return_code = MQTT_CONNECT_ACK_CODE_ACCEPTED;

send_connack:
    /* [MQTT-3.2.2-4] A refused CONNACK MUST have Session Present = 0. The
     * accepted path above already set Session Present from session_present;
     * this clear covers any goto-send_connack jump that overrode
     * return_code to a refusal after that point. */
    if (ack.return_code != MQTT_CONNECT_ACK_CODE_ACCEPTED) {
        ack.flags = 0;
        /* [MQTT-3.1.2-8] A Will is stored only for an accepted connection,
         * and one stored before a later refusal must not be published by any
         * close path. */
        BrokerClient_ClearWill(bc);
    #ifdef WOLFMQTT_V5
        /* The CONNACK properties built before a later refusal describe an
         * accepted connection, including any Assigned Client Identifier
         * (MQTT 5.0 section 3.2.2.3.7), so a refusal carries none. */
        if (ack.props != NULL) {
            (void)MqttProps_Free(ack.props);
            ack.props = NULL;
        }
    #endif
    }
    rc = MqttEncode_ConnectAck(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc), &ack);
    if (rc > 0) {
        ack_len = rc;
        WBLOG_INFO(broker, "broker: CONNACK send sock=%d code=%d", (int)bc->sock,
            ack.return_code);
        rc = MqttPacket_Write(&bc->client, bc->tx_buf, rc);
        if (rc != MQTT_CODE_CONTINUE) {
            /* A v5 CONNACK can carry the Assigned Client Identifier. */
            BROKER_FORCE_ZERO(bc->tx_buf, (word32)ack_len);
        }
    }

#ifdef WOLFMQTT_V5
    if (ack.props) {
        (void)MqttProps_Free(ack.props);
    }
    if (mc.props) {
        (void)MqttProps_Free(mc.props);
    }
    if (lwt.props) {
        (void)MqttProps_Free(lwt.props);
    }
#endif

    /* Return 0 for any refused CONNECT so the caller can disconnect */
    if (ack.return_code != MQTT_CONNECT_ACK_CODE_ACCEPTED) {
#ifndef WOLFMQTT_STATIC_MEMORY
        if (rc == MQTT_CODE_CONTINUE) {
            /* MQTT 3.1.1 section 3.1.4 has the Server send a CONNACK carrying
             * the non-zero return code and then close the Network Connection.
             * Closing now would deliver only the bytes already written, so the
             * client could never read why it was refused. Keep the socket open
             * until BrokerClient_ResumeConnAck finishes the write; it then
             * performs the close. The credentials are not needed for that,
             * so wipe them now instead of when the client is freed. */
            bc->connack_pending_len = ack_len;
            bc->connack_refused = 1;
            BrokerClient_ScrubConnect(bc, rx_len);
        }
#endif
        return 0;
    }

#ifndef WOLFMQTT_STATIC_MEMORY
    if (rc == MQTT_CODE_CONTINUE) {
        /* Accepted, but the CONNACK is only partly on the wire. Keep the
         * connection; BrokerClient_Process finishes the write before any
         * further packet is serviced. */
        bc->connack_pending_len = ack_len;
    }
#endif

#ifdef WOLFMQTT_BROKER_PERSIST
    /* Successful CONNECT with a retained session -> shadow-write the
     * session record. Already-persisted sessions get overwritten with
     * their current protocol_level / client_id, which is harmless. The
     * persist layer no-ops when no hooks are installed. */
    if (BROKER_STR_VALID(bc->client_id)) {
        if (bc->session_expiry_sec != 0) {
            int persist_rc = 0;

            if (!session_present) {
                /* A fresh Session must not inherit dependent records from a
                 * skipped or expired prior owner [MQTT-3.1.2-4]. Keep the old
                 * owner quarantined unless the cascade completes. */
                persist_rc = BrokerPersist_DelOutQueue(broker,
                    bc->client_id);
                if (persist_rc >= 0) {
                    persist_rc = BrokerPersist_DelSubs(broker,
                        bc->client_id);
                }
            }
            if (persist_rc == 0) {
                persist_rc = BrokerPersist_PutSession(broker, bc);
            }
            if (persist_rc != 0) {
                WBLOG_ERR(broker,
                    "broker: persist fresh session failed client_id=%s rc=%d",
                    BrokerLog_Sanitize(bc->client_id), persist_rc);
            }
        }
        else {
            /* The accepted connection has no Session after disconnect.
             * Remove stale shadow records from an earlier incarnation. */
            (void)BrokerPersist_DelSubs(broker, bc->client_id);
            (void)BrokerPersist_DelSession(broker, bc->client_id);
            (void)BrokerPersist_DelOutQueue(broker, bc->client_id);
        }
    }
#endif

#ifndef WOLFMQTT_STATIC_MEMORY
    /* If the reconnect inherited a non-empty queue from an orphan
     * session, drain it now so the subscriber sees the queued
     * messages on the heels of CONNACK. (BrokerOrphan_Reclaim already
     * moved entries into bc->out_q above; drain dispatches up to the
     * inflight cap as usual.) */
    if (bc->out_q_count > 0) {
        BrokerClient_DrainOutQueue(bc);
    }
#endif

    /* CONNECT accepted. Authentication is complete, and neither the plaintext
     * CONNECT still in bc->rx_buf (mc.username/mc.password were in-place
     * pointers into it) nor the dedicated bc->username / bc->password copies
     * are read again for the life of this connection - the broker has no
     * re-auth path. Scrub them all now so credentials reside in memory only
     * for the duration of CONNECT processing rather than the whole session.
     * Refused/failed CONNECTs return earlier and are wiped when the caller
     * frees the client, or above if their CONNACK is deferred. Mirrors the
     * client-side CLIENT_FORCE_ZERO hardening in mqtt_client.c. */
    BrokerClient_ScrubConnect(bc, rx_len);

    return rc;
}

/* A decoder reports a length field that runs past a fully received packet
 * as OUT_OF_BUFFER; that is a Malformed Packet (MQTT 5.0 section 4.13.1).
 * A packet cut short by the receive buffer, or one over the per-packet
 * topic limit (at_topic_limit), is not, so those keep OUT_OF_BUFFER. */
static int BrokerDecodeRc(const BrokerClient* bc, int rx_len, int rc,
    int at_topic_limit)
{
    if (rc == MQTT_CODE_ERROR_OUT_OF_BUFFER && !at_topic_limit &&
            bc->client.packet.header_len + bc->client.packet.remain_len <=
                rx_len) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    return rc;
}

/* MAX_MQTT_TOPICS bounds the filters one SUBSCRIBE or UNSUBSCRIBE decodes,
 * but the spec sets no limit ([MQTT-3.8.4-4], [MQTT-3.10.4-6]). When the
 * decoder stops there, check the rest of the fully received packet the way
 * the decoder does (length, filter syntax, options byte) and return how many
 * filters follow the last decoded one at p, or a negative code if the packet
 * is malformed or was cut short by the receive buffer. For a v5 SUBSCRIBE,
 * *unsup reports a filter using a feature advertised as unavailable. */
static int BrokerFilters_CountExtra(BrokerClient* bc, int rx_len, byte* p,
    int with_options, byte* unsup)
{
    byte* end;
    const char* f;
    word16 flen = 0;
    byte options;
    int extra = 0;
    int n;
    int header_len = bc->client.packet.header_len;
    int remain_len = bc->client.packet.remain_len;

#ifndef WOLFMQTT_V5
    (void)unsup;
#endif
    if (header_len <= 0 || remain_len <= 0 ||
            header_len + remain_len > rx_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    end = &bc->rx_buf[header_len + remain_len];
    if (p < bc->rx_buf || p > end) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    while (p < end) {
        /* Same string checks as the decoder: length within the packet,
         * well-formed UTF-8, no U+0000 [MQTT-1.5.3-1], [MQTT-1.5.3-2]. */
        n = MqttDecode_String(p, &f, &flen, (word32)(end - p));
        if (n < 0) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        p += n;
        if (with_options && p >= end) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
    #ifdef WOLFMQTT_V5
        if (!MqttPacket_TopicFilterValid_ex(f, flen, bc->protocol_level)) {
    #else
        if (!MqttPacket_TopicFilterValid(f, flen)) {
    #endif
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        }
        if (with_options) {
            options = *p++;
        #ifdef WOLFMQTT_V5
            if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                /* MQTT 5.0 section 3.8.3.1 */
                if ((options & 0xC0) != 0 || (options & 0x03) > MQTT_QOS_2 ||
                        ((options >> 4) & 0x03) == 0x03) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
                if (unsup != NULL && *unsup == 0) {
                    if (flen >= 7 && XMEMCMP(f, "$share/", 7) == 0) {
                        *unsup = MQTT_REASON_SS_NOT_SUPPORTED;
                    }
                #ifndef WOLFMQTT_BROKER_WILDCARDS
                    else if (MqttPacket_TopicFilterIsWildcard(f, flen)) {
                        *unsup = MQTT_REASON_WILDCARD_SUB_NOT_SUP;
                    }
                #endif
                }
            }
            else
        #endif
            {
                /* MQTT 3.1.1 section 3.8.3.1 */
                if ((options & 0xFC) != 0 || (options & 0x03) > MQTT_QOS_2) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
                }
            }
        }
        extra++;
    }
    return extra;
}

/* The decoder stopped a SUBSCRIBE at MAX_MQTT_TOPICS filters. Check and count
 * the rest, and decode the v5 Properties again, which the failed decode
 * released. Returns the packet length, or a negative code. */
static int BrokerSubscribe_OverLimit(BrokerClient* bc, int rx_len,
    MqttSubscribe* sub, int* extra, byte* unsup)
{
    const char* last = sub->topics[MAX_MQTT_TOPICS - 1].topic_filter;
    word16 flen = 0;
    int rc;
#ifdef WOLFMQTT_V5
    byte* p;
    byte* end;
    word32 props_len = 0;
    int n;
#endif

    if (last == NULL || MqttDecode_Num((byte*)last - MQTT_DATA_LEN_SIZE,
            &flen, MQTT_DATA_LEN_SIZE) != MQTT_DATA_LEN_SIZE) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
    }
    rc = BrokerFilters_CountExtra(bc, rx_len, (byte*)last + flen + 1, 1,
        unsup);
    if (rc < 0) {
        return rc;
    }
    *extra = rc;
    rc = bc->client.packet.header_len + bc->client.packet.remain_len;
#ifdef WOLFMQTT_V5
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        /* Packet Identifier, then the Property Length and Properties */
        p = &bc->rx_buf[bc->client.packet.header_len + MQTT_DATA_LEN_SIZE];
        end = &bc->rx_buf[rc];
        n = MqttDecode_Vbi(p, &props_len, (word32)(end - p));
        if (n < 0) {
            return n;
        }
        p += n;
        if (props_len > 0) {
            n = MqttDecode_Props(MQTT_PACKET_TYPE_SUBSCRIBE, &sub->props, p,
                (word32)(end - p), props_len);
            if (n < 0) {
                return n;
            }
        }
    }
#endif
    return rc;
}

static int BrokerHandle_Subscribe(BrokerClient* bc, int rx_len,
    MqttBroker* broker)
{
    int rc;
    int i;
#ifdef WOLFMQTT_BROKER_PERSIST
    int subs_changed = 0;
#endif
    MqttSubscribe sub;
    MqttTopic topic_buf[MAX_MQTT_TOPICS];
    byte return_codes[MAX_MQTT_TOPICS];
    int extra = 0;
    byte extra_unsup = 0;

    XMEMSET(&sub, 0, sizeof(sub));
#ifdef WOLFMQTT_V5
    sub.protocol_level = bc->protocol_level;
#endif
    XMEMSET(topic_buf, 0, sizeof(topic_buf));
    XMEMSET(return_codes, 0, sizeof(return_codes));
    sub.topics = topic_buf;

    WBLOG_INFO(broker, "broker: SUBSCRIBE recv sock=%d len=%d", (int)bc->sock, rx_len);
    rc = MqttDecode_Subscribe(bc->rx_buf, rx_len, &sub);
    if (rc == MQTT_CODE_ERROR_OUT_OF_BUFFER &&
            sub.topic_count >= MAX_MQTT_TOPICS) {
        rc = BrokerSubscribe_OverLimit(bc, rx_len, &sub, &extra,
            &extra_unsup);
    }
    rc = BrokerDecodeRc(bc, rx_len, rc,
        sub.topic_count >= MAX_MQTT_TOPICS);
    if (rc < 0) {
        WBLOG_ERR(broker, "broker: SUBSCRIBE decode failed rc=%d", rc);
        return rc;
    }

#ifdef WOLFMQTT_V5
    /* Advertised as unavailable in CONNACK, so a Subscription Identifier
     * is a Protocol Error: DISCONNECT 0xA1 and close (MQTT 5.0 section
     * 3.2.2.3.12, [MQTT-4.13.1-1]). */
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            BrokerProps_Find(sub.props, MQTT_PROP_SUBSCRIPTION_ID) != NULL) {
        WBLOG_ERR(broker, "broker: SUBSCRIBE with Subscription Identifier "
            "sock=%d", (int)bc->sock);
        (void)MqttProps_Free(sub.props);
        sub.props = NULL;
        (void)BrokerSend_Disconnect(bc, MQTT_REASON_SUB_ID_NOT_SUP);
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }

    /* Shared Subscriptions (and, without wildcard support, wildcards) are
     * advertised as unavailable in CONNACK, so a filter using one is a
     * Protocol Error: DISCONNECT 0x9E / 0xA2 and close (MQTT 5.0 sections
     * 3.2.2.3.11, 3.2.2.3.13, [MQTT-4.13.1-1]). Checked before any filter
     * is registered. */
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        byte unsup = extra_unsup;

        for (i = 0; i < sub.topic_count && i < MAX_MQTT_TOPICS &&
                unsup == 0; i++) {
            const char* f = sub.topics[i].topic_filter;
            word16 flen = 0;

            if (f == NULL || MqttDecode_Num((byte*)f - MQTT_DATA_LEN_SIZE,
                    &flen, MQTT_DATA_LEN_SIZE) != MQTT_DATA_LEN_SIZE) {
                continue;
            }
            if (flen >= 7 && XMEMCMP(f, "$share/", 7) == 0) {
                unsup = MQTT_REASON_SS_NOT_SUPPORTED;
            }
        #ifndef WOLFMQTT_BROKER_WILDCARDS
            else if (MqttPacket_TopicFilterIsWildcard(f, flen)) {
                unsup = MQTT_REASON_WILDCARD_SUB_NOT_SUP;
            }
        #endif
        }
        if (unsup != 0) {
            WBLOG_ERR(broker, "broker: SUBSCRIBE uses unavailable feature "
                "reason=0x%02X sock=%d", unsup, (int)bc->sock);
            (void)MqttProps_Free(sub.props);
            sub.props = NULL;
            (void)BrokerSend_Disconnect(bc, unsup);
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
        }
    }
#endif

    /* [MQTT-3.8.4-4] A SUBACK must answer every filter. Refuse, before any
     * filter is registered, one this client's tx_buf cannot hold. */
    if (extra > 0 && !BrokerAck_Fits(bc, MQTT_DATA_LEN_SIZE +
        #ifdef WOLFMQTT_V5
            ((bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) ? 1 : 0) +
        #endif
            sub.topic_count + extra)) {
        WBLOG_ERR(broker, "broker: SUBACK for %d filters too large sock=%d",
            sub.topic_count + extra, (int)bc->sock);
    #ifdef WOLFMQTT_V5
        (void)MqttProps_Free(sub.props);
        sub.props = NULL;
    #endif
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }

    /* Register subscriptions and build return codes */
    for (i = 0; i < sub.topic_count && i < MAX_MQTT_TOPICS; i++) {
        const char* f = sub.topics[i].topic_filter;
        word16 flen = 0;
        MqttQoS topic_qos = sub.topics[i].qos;
        MqttQoS granted_qos;

        /* [MQTT-3.8.4-7] / [MQTT-3.9.3]: subscribe grant capped at the
         * build's Maximum QoS. Default is QoS 2. */
        if (topic_qos > WOLFMQTT_MAX_QOS) {
            topic_qos = (MqttQoS)WOLFMQTT_MAX_QOS;
        }
        granted_qos = topic_qos;

        if (f && MqttDecode_Num((byte*)f - MQTT_DATA_LEN_SIZE,
                &flen, MQTT_DATA_LEN_SIZE) == MQTT_DATA_LEN_SIZE) {
            int sub_rc = MQTT_CODE_SUCCESS;
            byte fail_code = MQTT_SUBSCRIBE_ACK_CODE_FAILURE;
        #ifndef WOLFMQTT_BROKER_WILDCARDS
            /* [MQTT-3.8.3-2] (v3.1.1 section 3.8.3): when the server does not
             * support wildcard subscriptions it MUST reject any
             * Subscription request whose filter contains a wildcard. v5
             * connections were already closed with DISCONNECT 0xA2 above.
             * The decoder already validated Topic Filter syntax via
             * MqttPacket_TopicFilterValid, so any '#' or '+' byte here is
             * necessarily a real wildcard. */
            if (MqttPacket_TopicFilterIsWildcard(f, flen)) {
                sub_rc = MQTT_CODE_ERROR_BAD_ARG;
            }
            if (sub_rc == MQTT_CODE_SUCCESS)
        #endif
            {
                byte options = 0;
            #ifdef WOLFMQTT_V5
                if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    options = (byte)(sub.topics[i].sub_options &
                        (MQTT_SUBSCRIBE_NO_LOCAL |
                         MQTT_SUBSCRIBE_RETAIN_AS_PUBLISHED));
                }
            #endif
                sub_rc = BrokerSubs_Add(broker, bc, f, flen, topic_qos,
                    options);
            #ifdef WOLFMQTT_BROKER_PERSIST
                if (sub_rc >= 0) {
                    subs_changed = 1;
                }
            #endif
            }
            if (sub_rc < 0) {
                granted_qos = (MqttQoS)fail_code;
            #ifdef WOLFMQTT_V5
                /* A capacity rejection (per-client cap or full table) maps to
                 * the v5 Quota Exceeded reason so the client sees why. */
                if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
                    sub_rc == MQTT_CODE_ERROR_MEMORY) {
                    granted_qos = (MqttQoS)MQTT_REASON_QUOTA_EXCEEDED;
                }
            #endif
            }
#ifdef WOLFMQTT_BROKER_RETAINED
            else {
                /* [MQTT-3.3.1-9..11] Retain Handling: 0 always, 1 only
                 * if new (sub_rc == 1), 2 never. */
                byte deliver_retained = 1;
                char filter_z[BROKER_MAX_FILTER_LEN];
                word16 copy_len = flen;
                int retained_rc = MQTT_CODE_SUCCESS;
            #ifdef WOLFMQTT_V5
                if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    byte rh = sub.topics[i].sub_options &
                        (MQTT_SUBSCRIBE_RETAIN_HANDLING_0 |
                         MQTT_SUBSCRIBE_RETAIN_HANDLING_1 |
                         MQTT_SUBSCRIBE_RETAIN_HANDLING_2);
                    if (rh == MQTT_SUBSCRIBE_RETAIN_HANDLING_2) {
                        deliver_retained = 0;
                    }
                    else if (rh == MQTT_SUBSCRIBE_RETAIN_HANDLING_1 &&
                            sub_rc != 1) {
                        deliver_retained = 0;
                    }
                }
            #endif
                if (deliver_retained) {
            #ifndef WOLFMQTT_STATIC_MEMORY
                /* Dynamic builds store filters longer than the stack buffer in
                 * full; use a heap copy so retained matching uses the same
                 * filter as future PUBLISH fan-out instead of a truncation.
                 * Static builds reject over-length filters at subscribe time. */
                if (flen >= BROKER_MAX_FILTER_LEN) {
                    char* filter_dyn = (char*)WOLFMQTT_MALLOC(flen + 1);
                    if (filter_dyn != NULL) {
                        XMEMCPY(filter_dyn, f, flen);
                        filter_dyn[flen] = '\0';
                        retained_rc = BrokerRetained_DeliverToClient(broker, bc,
                            filter_dyn, topic_qos);
                        WOLFMQTT_FREE(filter_dyn);
                    }
                    else {
                        retained_rc = MQTT_CODE_ERROR_MEMORY;
                    }
                }
                else
            #endif
                if (copy_len < BROKER_MAX_FILTER_LEN) {
                    XMEMCPY(filter_z, f, copy_len);
                    filter_z[copy_len] = '\0';
                    retained_rc = BrokerRetained_DeliverToClient(broker, bc,
                        filter_z, topic_qos);
                }
                if (retained_rc < 0) {
                    rc = retained_rc;
                    goto subscribe_cleanup;
                }
                }
            }
#endif
        }
        else {
            /* The filter length could not be recovered, so no subscription
             * was registered; report failure instead of the requested QoS so
             * the SUBACK cannot claim a subscription that was never added. */
            granted_qos = (MqttQoS)MQTT_SUBSCRIBE_ACK_CODE_FAILURE;
        }
        return_codes[i] = (byte)granted_qos;
    }

    /* Use i (capped at MAX_MQTT_TOPICS) instead of sub.topic_count to
     * avoid reading past the end of the return_codes array */
    /* Filters past MAX_MQTT_TOPICS are refused one by one [MQTT-3.8.4-5];
     * v5 reports Quota exceeded (MQTT 5.0 section 3.9.3). */
    rc = BrokerSend_SubAckEx(bc, sub.packet_id, return_codes, i, extra,
    #ifdef WOLFMQTT_V5
        (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) ?
            (byte)MQTT_REASON_QUOTA_EXCEEDED :
    #endif
            (byte)MQTT_SUBSCRIBE_ACK_CODE_FAILURE);

#ifdef WOLFMQTT_BROKER_RETAINED
subscribe_cleanup:
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
    /* Shadow-write the full subscription list for this client. Only
     * meaningful for clean_session=0 sessions; the persist layer no-ops
     * when no hooks are installed. Keyed on the in-memory list having
     * changed, not on the SUBACK write: a deferred or failed SUBACK, or a
     * retained delivery that failed after some filters were added, leaves
     * those subscriptions in the Session all the same. */
    if (subs_changed && bc->session_expiry_sec != 0 &&
            BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_PutSubs(broker, bc->client_id);
    }
#endif
#ifdef WOLFMQTT_V5
    if (sub.props) {
        (void)MqttProps_Free(sub.props);
    }
#endif
    return rc;
}

/* Remove the extra_count filters past MAX_MQTT_TOPICS starting at p (already
 * checked by BrokerFilters_CountExtra) and encode into bc->tx_buf an UNSUBACK
 * that also carries, in v5, a Reason Code for each of them (MQTT 5.0 section
 * 3.11.3). ack holds the codes for the decoded filters. Returns the length. */
static int BrokerSend_UnsubAckExtra(MqttBroker* broker, BrokerClient* bc,
    const MqttUnsubscribeAck* ack, byte* p, int extra_count
#ifdef WOLFMQTT_BROKER_PERSIST
    , int* subs_changed
#endif
    )
{
    int remain_len = MQTT_DATA_LEN_SIZE;
    int pos = 0;
    int i;
    int removed;
    word16 flen = 0;
    int codes = 0;

#ifdef WOLFMQTT_V5
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        codes = 1;
        remain_len += 1 + ack->reason_code_count + extra_count;
    }
#endif
    if (!BrokerAck_Fits(bc, remain_len)) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    bc->tx_buf[pos++] = MQTT_PACKET_TYPE_SET(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK);
    pos += MqttEncode_Vbi(&bc->tx_buf[pos], (word32)remain_len);
    pos += MqttEncode_Num(&bc->tx_buf[pos], ack->packet_id);
#ifdef WOLFMQTT_V5
    if (codes) {
        bc->tx_buf[pos++] = 0; /* Property Length */
        for (i = 0; i < ack->reason_code_count; i++) {
            bc->tx_buf[pos++] = ack->reason_codes[i];
        }
    }
#endif
    for (i = 0; i < extra_count; i++) {
        (void)MqttDecode_Num(p, &flen, MQTT_DATA_LEN_SIZE);
        p += MQTT_DATA_LEN_SIZE;
        removed = BrokerSubs_Remove(broker, bc, (const char*)p, flen);
        p += flen;
    #ifdef WOLFMQTT_BROKER_PERSIST
        if (removed) {
            *subs_changed = 1;
        }
    #endif
        if (codes) {
        #ifdef WOLFMQTT_V5
            bc->tx_buf[pos++] = removed ? MQTT_REASON_SUCCESS :
                MQTT_REASON_NO_SUB_EXIST;
        #endif
        }
        else {
            (void)removed;
        }
    }
    return pos;
}

static int BrokerHandle_Unsubscribe(BrokerClient* bc, int rx_len,
    MqttBroker* broker)
{
    int rc;
    int i;
#ifdef WOLFMQTT_BROKER_PERSIST
    int subs_changed = 0;
#endif
    MqttUnsubscribe unsub;
    MqttUnsubscribeAck ack;
    MqttTopic topic_buf[MAX_MQTT_TOPICS];
#ifdef WOLFMQTT_V5
    byte reasons[MAX_MQTT_TOPICS];
#endif
    int extra = 0;
    byte* extra_p = NULL;

    XMEMSET(&unsub, 0, sizeof(unsub));
#ifdef WOLFMQTT_V5
    unsub.protocol_level = bc->protocol_level;
#endif
    XMEMSET(topic_buf, 0, sizeof(topic_buf));
    unsub.topics = topic_buf;

    WBLOG_INFO(broker, "broker: UNSUBSCRIBE recv sock=%d len=%d", (int)bc->sock, rx_len);
    rc = MqttDecode_Unsubscribe(bc->rx_buf, rx_len, &unsub);
    if (rc == MQTT_CODE_ERROR_OUT_OF_BUFFER &&
            unsub.topic_count >= MAX_MQTT_TOPICS) {
        /* More filters than the decoder keeps: each is still removed below,
         * since a v3.1.1 UNSUBACK cannot report a refusal. */
        const char* last = unsub.topics[MAX_MQTT_TOPICS - 1].topic_filter;
        word16 last_len = 0;

        if (last != NULL && MqttDecode_Num((byte*)last - MQTT_DATA_LEN_SIZE,
                &last_len, MQTT_DATA_LEN_SIZE) == MQTT_DATA_LEN_SIZE) {
            extra_p = (byte*)last + last_len;
            rc = BrokerFilters_CountExtra(bc, rx_len, extra_p, 0, NULL);
            if (rc >= 0) {
                extra = rc;
                rc = bc->client.packet.header_len +
                    bc->client.packet.remain_len;
            }
        }
    }
    rc = BrokerDecodeRc(bc, rx_len, rc,
        unsub.topic_count >= MAX_MQTT_TOPICS);
    if (rc < 0) {
        WBLOG_ERR(broker, "broker: UNSUBSCRIBE decode failed rc=%d", rc);
        return rc;
    }

#ifdef WOLFMQTT_V5
    /* [MQTT-3.11.3-1] A v5 UNSUBACK carries a Reason Code per filter.
     * Refuse, before any filter is removed, one this client's tx_buf cannot
     * hold, so no filter is left half applied. */
    if (extra > 0 && bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            !BrokerAck_Fits(bc, MQTT_DATA_LEN_SIZE + 1 + unsub.topic_count +
                extra)) {
        WBLOG_ERR(broker, "broker: UNSUBACK for %d filters too large sock=%d",
            unsub.topic_count + extra, (int)bc->sock);
        if (unsub.props != NULL) {
            (void)MqttProps_Free(unsub.props);
            unsub.props = NULL;
        }
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
#endif

    /* Remove subscriptions and populate reason codes */
    for (i = 0; i < unsub.topic_count && i < MAX_MQTT_TOPICS; i++) {
        const char* f = unsub.topics[i].topic_filter;
        word16 flen = 0;
#ifdef WOLFMQTT_V5
        reasons[i] = MQTT_REASON_UNSPECIFIED_ERR;
#endif
        if (f && MqttDecode_Num((byte*)f - MQTT_DATA_LEN_SIZE,
                &flen, MQTT_DATA_LEN_SIZE) == MQTT_DATA_LEN_SIZE) {
            if (BrokerSubs_Remove(broker, bc, f, flen)) {
            #ifdef WOLFMQTT_V5
                reasons[i] = MQTT_REASON_SUCCESS;
            #endif
            #ifdef WOLFMQTT_BROKER_PERSIST
                subs_changed = 1;
            #endif
            }
        #ifdef WOLFMQTT_V5
            else {
                reasons[i] = MQTT_REASON_NO_SUB_EXIST;
            }
        #endif
        }
    }

    XMEMSET(&ack, 0, sizeof(ack));
    ack.packet_id = unsub.packet_id;
#ifdef WOLFMQTT_V5
    ack.protocol_level = bc->protocol_level;
    ack.props = NULL;
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
        ack.reason_codes = reasons;
        ack.reason_code_count = (word16)unsub.topic_count;
    }
    else {
        ack.reason_codes = NULL;
        ack.reason_code_count = 0;
    }
#endif
    if (extra > 0) {
        rc = BrokerSend_UnsubAckExtra(broker, bc, &ack, extra_p, extra
        #ifdef WOLFMQTT_BROKER_PERSIST
            , &subs_changed
        #endif
            );
    }
    else {
        rc = MqttEncode_UnsubscribeAck(bc->tx_buf,
                BROKER_CLIENT_TX_SZ(bc), &ack);
    }
    if (rc > 0) {
        WBLOG_INFO(broker, "broker: UNSUBACK send sock=%d packet_id=%u",
            (int)bc->sock, ack.packet_id);
        rc = BrokerClient_WriteResp(bc, rc);
    }

#ifdef WOLFMQTT_BROKER_PERSIST
    /* Re-snapshot subs (PutSubs converts count=0 into a DelSubs) whenever a
     * subscription was removed, whatever the UNSUBACK write returned. */
    if (subs_changed && bc->session_expiry_sec != 0 &&
            BROKER_STR_VALID(bc->client_id)) {
        (void)BrokerPersist_PutSubs(broker, bc->client_id);
    }
#endif

#ifdef WOLFMQTT_V5
    if (unsub.props) {
        (void)MqttProps_Free(unsub.props);
    }
#endif
    return rc;
}

static int BrokerHandle_Publish(BrokerClient* bc, int rx_len,
    MqttBroker* broker)
{
    int rc;
    MqttPublish pub;
    MqttPublishResp resp;
    byte* payload = NULL;
    char* topic = NULL;
    MqttQoS eff_qos;
    int fanout_failed = 0;
    int retained_failed = 0;
#if WOLFMQTT_MAX_QOS >= 2
    int qos2_duplicate = 0;
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
    BrokerStaticOrphanSession* queued_session;
    BrokerSub* sub;
    MqttPublish out_pub;
    char topic_buf[BROKER_MAX_TOPIC_LEN];
    int enqueue_rc;
    int i;
    int sub_rc;
    int wr;
#endif

#if defined(WOLFMQTT_V5) && !defined(BROKER_ALLOW_CLIENT_DOLLAR_TOPICS)
    MqttPublishResp dollar_resp;
#endif

    XMEMSET(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
    pub.protocol_level = bc->protocol_level;
#endif
    WBLOG_DBG(broker, "broker: PUBLISH recv sock=%d len=%d", (int)bc->sock, rx_len);
    rc = MqttDecode_Publish(bc->rx_buf, rx_len, &pub);
    rc = BrokerDecodeRc(bc, rx_len, rc, 0);
    if (rc < 0) {
        WBLOG_ERR(broker, "broker: PUBLISH decode failed rc=%d", rc);
        return rc;
    }

#ifdef WOLFMQTT_V5
    /* [MQTT-3.3.4-6] A PUBLISH sent from a client to the server MUST NOT carry
     * a Subscription Identifier; reject as a Protocol Error instead of
     * forwarding the foreign id to subscribers. */
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            pub.props != NULL &&
            BrokerProps_Find(pub.props, MQTT_PROP_SUBSCRIPTION_ID) != NULL) {
        WBLOG_ERR(broker, "broker: client PUBLISH carried SUBSCRIPTION_ID "
            "sock=%d", (int)bc->sock);
        (void)BrokerSend_Disconnect(bc, MQTT_REASON_PROTOCOL_ERR);
        rc = MQTT_CODE_ERROR_MALFORMED_DATA;
        goto publish_cleanup;
    }

    /* The broker does not implement Topic Aliases (it advertises a Topic Alias
     * Maximum of 0), so any inbound Topic Alias property is a Protocol Error -
     * whether it accompanies an empty Topic Name (an alias-only PUBLISH that
     * cannot be resolved to a topic) or a full one (which would otherwise be
     * forwarded, alias property included, to subscribers). Reject it rather
     * than silently dropping the message while acknowledging SUCCESS. */
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            pub.props != NULL &&
            BrokerProps_Find(pub.props, MQTT_PROP_TOPIC_ALIAS) != NULL) {
        WBLOG_ERR(broker, "broker: client PUBLISH used unsupported Topic Alias "
            "sock=%d", (int)bc->sock);
        (void)BrokerSend_Disconnect(bc, MQTT_REASON_TOPIC_ALIAS_INVALID);
        rc = MQTT_CODE_ERROR_MALFORMED_DATA;
        goto publish_cleanup;
    }
#endif

    /* The decoder only captured pub.buffer_len bytes of the payload; if that is
     * short of the declared pub.total_len the message exceeded the broker
     * receive buffer. Reject it rather than fanning out a packet whose
     * Remaining Length overstates the bytes we actually hold. */
    if (pub.total_len > 0 && pub.buffer_len < pub.total_len) {
        WBLOG_ERR(broker,
            "broker: PUBLISH payload exceeds buffer (have %u of %u) sock=%d",
            (unsigned)pub.buffer_len, (unsigned)pub.total_len, (int)bc->sock);
        rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        goto publish_cleanup;
    }

    /* [MQTT-3.3.2-2] PUBLISH topic name wildcard / [MQTT-4.7.3-1]
     * empty-topic checks now live in MqttDecode_Publish via
     * MqttPacket_TopicNameValid, which has already returned
     * MALFORMED_DATA before reaching this handler. The broker no longer
     * needs a per-handler scan. */

#if WOLFMQTT_MAX_QOS < 2
    /* [MQTT-3.2.2.3.4] / [MQTT-3.3.4]: this build advertised Maximum QoS
     * below 2. A client publishing at QoS > our cap is a Protocol Error;
     * v5 spec wants reason 0x9B QoS Not Supported. v3 has no reason code
     * field, so we just abnormally close. */
    if (pub.qos > WOLFMQTT_MAX_QOS) {
        WBLOG_ERR(broker,
            "broker: PUBLISH QoS %d exceeds WOLFMQTT_MAX_QOS=%d sock=%d",
            pub.qos, WOLFMQTT_MAX_QOS, (int)bc->sock);
    #ifdef WOLFMQTT_V5
        if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            (void)BrokerSend_Disconnect(bc, MQTT_REASON_QOS_NOT_SUPPORTED);
        }
    #endif
        rc = MQTT_CODE_ERROR_MALFORMED_DATA;
        goto publish_cleanup;
    }
#endif /* WOLFMQTT_MAX_QOS < 2 */

#ifndef BROKER_ALLOW_CLIENT_DOLLAR_TOPICS
    /* MQTT 3.1.1 and 5.0 section 4.7.2: Topic Names beginning with '$' are
     * reserved for the Server, which SHOULD stop Clients exchanging messages
     * on them. Checked before any QoS 2 state is recorded. Build with
     * BROKER_ALLOW_CLIENT_DOLLAR_TOPICS to forward them as before. */
    if (pub.topic_name != NULL && pub.topic_name_len > 0 &&
            pub.topic_name[0] == '$') {
        WBLOG_ERR(broker, "broker: client PUBLISH to reserved $ topic "
            "sock=%d", (int)bc->sock);
    #ifdef WOLFMQTT_V5
        if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            rc = MQTT_CODE_SUCCESS; /* QoS 0: dropped, nothing to answer */
            if (pub.qos > MQTT_QOS_0) {
                /* A failure ack: PUBREC >= 0x80 also ends a QoS 2 exchange
                 * (MQTT 5.0 section 4.3.3). */
                XMEMSET(&dollar_resp, 0, sizeof(dollar_resp));
                dollar_resp.packet_id = pub.packet_id;
                dollar_resp.protocol_level = bc->protocol_level;
                dollar_resp.reason_code = MQTT_REASON_TOPIC_NAME_INVALID;
                rc = MqttEncode_PublishResp(bc->tx_buf,
                    BROKER_CLIENT_TX_SZ(bc), (pub.qos == MQTT_QOS_1) ?
                    MQTT_PACKET_TYPE_PUBLISH_ACK :
                    MQTT_PACKET_TYPE_PUBLISH_REC, &dollar_resp);
                if (rc > 0) {
                    rc = BrokerClient_WriteResp(bc, rc);
                }
            }
            goto publish_cleanup;
        }
    #endif
        /* v3.1.1 has no failure acknowledgement: close (section 3.3.5) */
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
        goto publish_cleanup;
    }
#endif

#if WOLFMQTT_MAX_QOS >= 2
    /* [MQTT-4.3.3] QoS 2 duplicate detection. If we already PUBREC'd this
     * packet_id and are still waiting for PUBREL, treat the inbound PUBLISH
     * as a retransmission: send another PUBREC but DO NOT re-deliver the
     * application message to subscribers and DO NOT re-store the retained
     * payload. */
    if (pub.qos == MQTT_QOS_2) {
        if (BrokerInboundQos2_Contains(bc, pub.packet_id)) {
            WBLOG_DBG(broker,
                "broker: QoS2 duplicate PUBLISH sock=%d packet_id=%u "
                "[MQTT-4.3.3]", (int)bc->sock, pub.packet_id);
            qos2_duplicate = 1;
        }
        else {
            int add_rc = BrokerInboundQos2_Add(bc, pub.packet_id);
            if (add_rc != MQTT_CODE_SUCCESS) {
                /* Distinguish per-client cap reached (OUT_OF_BUFFER) from
                 * allocator failure (MEMORY) so v5 clients get an
                 * accurate DISCONNECT reason code, and propagate the
                 * underlying rc rather than masking it as MALFORMED_DATA
                 * - server-side resource exhaustion is not a wire-level
                 * protocol violation. The dispatch's BrokerRcIsFatal
                 * gate recognizes both codes and closes the connection. */
                WBLOG_ERR(broker,
                    "broker: QoS2 inbound add failed sock=%d packet_id=%u "
                    "rc=%d", (int)bc->sock, pub.packet_id, add_rc);
            #ifdef WOLFMQTT_V5
                if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    /* The cap is the Receive Maximum the CONNACK advertised,
                     * so exceeding it is 0x93 (MQTT 5.0 section 3.3.4). */
                    byte reason = (add_rc == MQTT_CODE_ERROR_OUT_OF_BUFFER)
                        ? MQTT_REASON_RX_MAX_EXCEEDED
                        : MQTT_REASON_SERVER_BUSY;
                    (void)BrokerSend_Disconnect(bc, reason);
                }
            #endif
                rc = add_rc;
                goto publish_cleanup;
            }
        }
    }
#endif /* WOLFMQTT_MAX_QOS >= 2 */

    /* Create null-terminated topic copy for matching/logging */
    if (pub.topic_name && pub.topic_name_len > 0) {
#ifdef WOLFMQTT_STATIC_MEMORY
        word16 tlen = pub.topic_name_len;
        if (tlen >= BROKER_MAX_TOPIC_LEN) {
            /* Reject rather than truncate: a truncated topic can match a
             * different subscriber filter than the wire topic (filter/auth
             * bypass) and collide retained-message keys. */
            WBLOG_ERR(broker,
                "broker: PUBLISH topic too long len=%u max=%d sock=%d",
                (unsigned)tlen, BROKER_MAX_TOPIC_LEN, (int)bc->sock);
            rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_MALFORMED_DATA);
            goto publish_cleanup;
        }
        XMEMCPY(topic_buf, pub.topic_name, tlen);
        topic_buf[tlen] = '\0';
        topic = topic_buf;
#else
        topic = (char*)WOLFMQTT_MALLOC(pub.topic_name_len + 1);
        if (topic == NULL) {
            /* Without the topic copy, retained-store and fan-out are skipped;
             * returning here prevents the QoS 1/2 ACK encoder below from
             * falsely reporting SUCCESS for a message that was never
             * delivered. */
            WBLOG_ERR(broker, "broker: PUBLISH topic alloc failed sock=%d",
                (int)bc->sock);
        #if WOLFMQTT_MAX_QOS >= 2
            /* Nothing was delivered, so the retransmission must not be
             * treated as a duplicate [MQTT-4.3.3-2]. */
            if (pub.qos == MQTT_QOS_2 && !qos2_duplicate) {
                BrokerInboundQos2_Remove(bc, pub.packet_id);
            }
        #endif
            rc = MQTT_CODE_ERROR_MEMORY;
            goto publish_cleanup;
        }
        XMEMCPY(topic, pub.topic_name, pub.topic_name_len);
        topic[pub.topic_name_len] = '\0';
#endif
    }
    /* Use payload pointer directly from decoded packet - rx_buf is not
     * modified during fan-out (each subscriber encodes into their own
     * tx_buf), so this pointer remains valid throughout. */
    payload = pub.buffer;

#ifdef WOLFMQTT_BROKER_RETAINED
    /* Handle retained messages - skipped for QoS 2 duplicates: the original
     * PUBLISH already updated the retained store. */
    if (
    #if WOLFMQTT_MAX_QOS >= 2
        !qos2_duplicate &&
    #endif
        topic != NULL && pub.retain) {
        if (pub.total_len == 0) {
            BrokerRetained_Delete(broker, topic);
        }
        else if (payload != NULL) {
            word32 expiry = 0;
#ifdef WOLFMQTT_V5
            if (pub.props != NULL) {
                MqttProp* prop = BrokerProps_Find(pub.props,
                    MQTT_PROP_MSG_EXPIRY_INTERVAL);
                if (prop != NULL) {
                    expiry = prop->data_int;
                }
            }
#endif
            {
                int ret_rc = BrokerRetained_Store(broker, topic, payload,
                    pub.total_len, pub.qos, expiry
                #ifdef WOLFMQTT_V5
                    , pub.props
                #endif
                    );
                if (ret_rc != MQTT_CODE_SUCCESS) {
                    /* A store failure (table full, oversized payload,
                     * transient alloc) does not reject the PUBLISH: it is
                     * still delivered live. A v5 publisher is told the
                     * retained copy was not kept (Quota exceeded below);
                     * v3.1.1 has no failure acknowledgement. */
                    WBLOG_ERR(broker, "Retained store failed: %s",
                        MqttClient_ReturnCodeToString(ret_rc));
                    retained_failed = 1;
                }
            }
        }
    }
#endif /* WOLFMQTT_BROKER_RETAINED */

    /* Fan-out is skipped for QoS 2 duplicates: subscribers already received the
     * application message from the original PUBLISH ([MQTT-4.3.3]). */
    if (
    #if WOLFMQTT_MAX_QOS >= 2
        !qos2_duplicate &&
    #endif
        topic != NULL && (payload != NULL || pub.total_len == 0)) {
#ifndef WOLFMQTT_STATIC_MEMORY
        BrokerSub* sub;
        BrokerFanoutTarget stack_targets[BROKER_FANOUT_STACK_TARGETS];
        BrokerFanoutList targets;
        word32 clients_gen_snapshot;
        int t;
#endif
        /* Fan out to matching subscribers */
#ifdef WOLFMQTT_STATIC_MEMORY
        for (i = 0; i < BROKER_MAX_SUBS; i++) {
            sub = &broker->subs[i];
            if (!sub->in_use) continue;
            if (BrokerSub_NoLocalSkip(sub, bc)) continue;
            if (sub->client != NULL &&
                sub->client->protocol_level != 0 &&
                sub->client->connected &&
                BROKER_STR_VALID(sub->filter) &&
                BrokerTopicMatch(sub->filter, topic)) {
                eff_qos = (pub.qos < sub->qos) ? pub.qos : sub->qos;
                queued_session = BrokerStaticOrphan_Find(broker,
                    sub->client->client_id);
                if (eff_qos > MQTT_QOS_0 && queued_session != NULL) {
                    BrokerStaticOrphan_RemoveExpiredQueued(queued_session,
                        WOLFMQTT_BROKER_GET_TIME_S());
                    if (queued_session->out_q_count >=
                            BROKER_MAX_STATIC_OFFLINE_MSGS_PER_SUB) {
                        BrokerClient* queued_client = sub->client;

                        WBLOG_ERR(broker,
                            "broker: static live queue full sock=%d",
                            (int)queued_client->sock);
                        BrokerStaticClient_QuotaClose(broker,
                            queued_client);
                        continue;
                    }
                    enqueue_rc = BrokerStaticOrphan_Enqueue(broker,
                        queued_session, topic, payload, pub.total_len,
                        eff_qos, BrokerSub_FwdRetain(sub, pub.retain), 0
                    #ifdef WOLFMQTT_V5
                        , pub.props
                    #endif
                        );
                    if (enqueue_rc == MQTT_CODE_SUCCESS) {
                        continue;
                    }
                    WBLOG_ERR(broker,
                        "broker: static live delivery dropped "
                        "sock=%d rc=%d", (int)sub->client->sock,
                        enqueue_rc);
                    continue;
                }
                /* A Session without a carrier writes directly while its
                 * in-flight window has room and otherwise waits in its
                 * bounded live queue. Sub-encoder failure is logged but not
                 * propagated. */
                XMEMSET(&out_pub, 0, sizeof(out_pub));
                out_pub.topic_name = topic;
                out_pub.qos = eff_qos;
                enqueue_rc = BrokerStaticLive_Admit(broker, sub->client,
                    topic, payload, pub.total_len, eff_qos,
                    BrokerSub_FwdRetain(sub, pub.retain)
                #ifdef WOLFMQTT_V5
                    , pub.props
                #endif
                    , &out_pub.packet_id);
                if (enqueue_rc == BROKER_STATIC_LIVE_QUEUED) {
                    continue;
                }
                if (enqueue_rc == BROKER_STATIC_LIVE_FULL) {
                    WBLOG_ERR(broker,
                        "broker: static live queue full sock=%d",
                        (int)sub->client->sock);
                    BrokerStaticClient_QuotaClose(broker, sub->client);
                    continue;
                }
                if (enqueue_rc != BROKER_STATIC_LIVE_SEND) {
                    /* Too large for a queue entry while the in-flight
                     * window is busy. Sending it now would exceed that
                     * window [MQTT-3.3.4-9] or overtake queued deliveries
                     * [MQTT-4.6.0-6], so drop this copy as the Session
                     * queue does; the subscriber is not misbehaving. */
                    WBLOG_ERR(broker,
                        "broker: static live delivery dropped sock=%d rc=%d "
                        "(too large for live queue)",
                        (int)sub->client->sock, enqueue_rc);
                    continue;
                }
                out_pub.retain = BrokerSub_FwdRetain(sub, pub.retain);
                out_pub.duplicate = 0;
                out_pub.buffer = payload;
                out_pub.total_len = pub.total_len;
                out_pub.buffer_len = pub.buffer_len;
                #ifdef WOLFMQTT_V5
                out_pub.protocol_level = sub->client->protocol_level;
                if (sub->client->protocol_level >=
                    MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                    out_pub.props = pub.props;
                }
                #endif
                sub_rc = MqttEncode_Publish(sub->client->tx_buf,
                    BROKER_CLIENT_TX_SZ(sub->client), &out_pub, 0);
                /* A payload clamped to tx_buf leaves Remaining Length
                 * declaring bytes the frame does not carry [MQTT 3.1.1
                 * section 2.2.3]. */
                if (sub_rc > 0 && out_pub.buffer_pos != out_pub.total_len) {
                    BROKER_FORCE_ZERO(sub->client->tx_buf, sub_rc);
                    sub_rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
                }
                if (sub_rc > 0) {
                    WBLOG_DBG(broker,
                        "broker: PUBLISH fwd sock=%d -> sock=%d "
                        "topic=%s qos=%d len=%u",
                        (int)bc->sock, (int)sub->client->sock,
                        BrokerLog_Sanitize(topic), eff_qos,
                        (unsigned)pub.total_len);
                    wr = BrokerClient_WriteDirect(sub->client, sub_rc);
                    if (wr != sub_rc) {
                        BrokerStaticClient_Close(broker, sub->client);
                    }
                    BROKER_FORCE_ZERO(sub->client->tx_buf, sub_rc);
                }
                else {
                    /* The PUBLISH never reached the wire, so no PUBACK or
                     * PUBCOMP will ever release the identifier. Give the slot
                     * back now [MQTT-2.3.1-3]. */
                    BrokerStaticOutId_Release(sub->client, out_pub.packet_id,
                        eff_qos);
                    WBLOG_ERR(broker,
                        "broker: PUBLISH fwd encode failed "
                        "sock=%d -> sock=%d rc=%d",
                        (int)bc->sock, (int)sub->client->sock, sub_rc);
                }
            }
            else if ((sub->client == NULL || !sub->client->connected) &&
                     BROKER_STR_VALID(sub->client_id) &&
                     BROKER_STR_VALID(sub->filter) &&
                     BrokerTopicMatch(sub->filter, topic)) {
                /* Persistent static-memory session: retain QoS 1/2 while the
                 * client is offline in the bounded orphan carrier. */
                eff_qos = (pub.qos < sub->qos) ? pub.qos : sub->qos;
                if (eff_qos > MQTT_QOS_0) {
                    queued_session = BrokerStaticOrphan_Find(broker,
                        sub->client_id);
                    if (queued_session == NULL) {
                        /* A disconnected Clean Session may still be awaiting
                         * teardown with its subscriptions attached. It has no
                         * durable carrier and must not affect the publisher. */
                        if (sub->client == NULL) {
                            WBLOG_ERR(broker,
                                "broker: static orphan missing client_id=%s",
                                BrokerLog_Sanitize(sub->client_id));
                        }
                        continue;
                    }
                    enqueue_rc = BrokerStaticOrphan_Enqueue(broker,
                        queued_session, topic, payload, pub.total_len,
                        eff_qos, BrokerSub_FwdRetain(sub, pub.retain), 0
                    #ifdef WOLFMQTT_V5
                        , pub.props
                    #endif
                        );
                    if (enqueue_rc != MQTT_CODE_SUCCESS) {
                        WBLOG_ERR(broker,
                            "broker: static offline delivery dropped "
                            "client_id=%s rc=%d",
                            BrokerLog_Sanitize(sub->client_id), enqueue_rc);
                    }
                }
            }
        }
#else
        /* Two phases. The collect pass performs no writes - the orphan queueing
         * below never touches the wire - so broker->subs cannot be mutated part
         * way through it, and delivery then works only from the collected
         * BrokerClient pointers. Walking and writing in one pass is not safe: a
         * write can drive an lws_service spin whose re-entrant
         * LWS_CALLBACK_CLOSED frees the closing subscriber's BrokerSub nodes,
         * including the node this loop would advance to next, and abandoning
         * the walk there would silently drop every still-connected subscriber
         * after it. */
        BrokerFanout_Init(&targets, stack_targets,
            BROKER_FANOUT_STACK_TARGETS);
        for (sub = broker->subs; sub != NULL; sub = sub->next) {
            if (BrokerSub_NoLocalSkip(sub, bc)) {
                continue;
            }
            if (sub->client != NULL &&
                sub->client->protocol_level != 0 &&
                sub->client->connected &&
                BROKER_STR_VALID(sub->filter) &&
                BrokerTopicMatch(sub->filter, topic)) {
                BrokerFanout_Add(&targets, sub->client,
                    (pub.qos < sub->qos) ? pub.qos : sub->qos,
                    BrokerSub_FwdRetain(sub, pub.retain));
            }
            /* Orphaned persistent session: subscriber is currently
             * disconnected. Queue QoS 1/2 messages on the orphan slot for
             * delivery on reconnect. Pure bookkeeping, so it stays in this
             * pass. */
            else if (sub->client == NULL && sub->client_id != NULL &&
                     BROKER_STR_VALID(sub->filter) &&
                     BrokerTopicMatch(sub->filter, topic)) {
                eff_qos = (pub.qos < sub->qos) ? pub.qos : sub->qos;
                if (eff_qos > MQTT_QOS_0) {
                    BrokerOrphanSession* o =
                        BrokerOrphan_Find(broker, sub->client_id);
                    if (o != NULL &&
                            BrokerOrphan_Enqueue(broker, o, topic, payload,
                                pub.total_len, eff_qos,
                                BrokerSub_FwdRetain(sub, pub.retain)
                            #ifdef WOLFMQTT_V5
                                , pub.props
                            #endif
                                ) < 0) {
                        /* The offline copy was not queued either. */
                        fanout_failed = 1;
                    }
                }
            }
        }
        if (targets.truncated) {
            WBLOG_ERR(broker,
                "broker: fan-out list alloc failed after %d destination(s), "
                "remaining subscribers not served sock=%d topic=%s",
                targets.count, (int)bc->sock, BrokerLog_Sanitize(topic));
            fanout_failed = 1;
        }

        clients_gen_snapshot = broker->clients_gen;
        for (t = 0; t < targets.count; t++) {
            BrokerClient* wc = targets.items[t].client;

            eff_qos = targets.items[t].qos;

            /* An earlier delivery in this fan-out can have closed this peer,
             * and a peer that is not the one being written to is freed
             * outright rather than deferred. Only rescan when the client list
             * actually changed. */
            if (broker->clients_gen != clients_gen_snapshot &&
                    !BrokerClients_StillLinked(broker, wc)) {
                continue;
            }
            /* A quota disconnect earlier in this fan-out clears connected;
             * skip its remaining subscriptions, as the single-pass match
             * guard used to. */
            if (!wc->connected) {
                continue;
            }

            /* Dynamic mode: enqueue a heap-owned copy on the
             * subscriber's out_q, then drain. The queue gives us
             * the inflight cap (#7 ordered delivery) and is the
             * substrate for the offline queue in PR2. Invariant:
             * MqttDecode_Publish above has populated pub.buffer
             * with at least pub.total_len contiguous bytes (full
             * PUBLISH is fully received and decoded before we
             * reach the fan-out); BrokerOutPub_Alloc deep-copies
             * pub.total_len from that buffer. */
            if (wc->out_q_count >= BROKER_MAX_QUEUED_MSGS_PER_SUB) {
                /* DoS guard: bound the connected subscriber's outbound
                 * queue depth. The inflight cap above only limits bytes on
                 * the wire; a subscriber that stops acking lets QUEUED
                 * entries accumulate one heap-copied PUBLISH at a time
                 * until the broker exhausts memory. Disconnect the slow /
                 * abusive subscriber rather than growing out_q or silently
                 * dropping accepted QoS 1/2 messages. A persistent session
                 * is reclaimable on reconnect via the (capped) offline
                 * queue. Mirrors the static partial-write teardown: tear
                 * the socket down and clear connected so the guard above
                 * skips this client's remaining subscriptions; the main
                 * loop reaps it on the next read error. */
                WBLOG_ERR(broker,
                    "broker: out_q full (%d) -> disconnect sock=%d "
                    "(from sock=%d)", wc->out_q_count,
                    (int)wc->sock, (int)bc->sock);
            #ifdef WOLFMQTT_V5
                (void)BrokerSend_Disconnect(wc, MQTT_REASON_QUOTA_EXCEEDED);
            #endif
                if (wc->sock != BROKER_SOCKET_INVALID) {
                    broker->net.close(broker->net.ctx, wc->sock);
                    wc->sock = BROKER_SOCKET_INVALID;
                }
                BrokerClient_MarkWsClose(wc);
                wc->connected = 0;
            }
            else if (!BrokerOutPub_FitsTx(topic, pub.total_len, eff_qos,
                    wc->protocol_level
                #ifdef WOLFMQTT_V5
                    , pub.props
                #endif
                    , BROKER_CLIENT_TX_SZ(wc))) {
                WBLOG_ERR(broker,
                    "broker: PUBLISH too large for subscriber "
                    "sock=%d -> sock=%d topic=%s",
                    (int)bc->sock, (int)wc->sock, BrokerLog_Sanitize(topic));
                /* QoS 0 delivery may be dropped; QoS 1/2 may not. */
                if (eff_qos >= MQTT_QOS_1) {
                    fanout_failed = 1;
                }
            }
            else {
                BrokerOutPub* e = BrokerOutPub_Alloc(topic, payload,
                                      pub.total_len
                #ifdef WOLFMQTT_V5
                                      , pub.props
                #endif
                                      );
                if (e == NULL) {
                    WBLOG_ERR(broker,
                        "broker: PUBLISH fwd alloc failed sock=%d "
                        "-> sock=%d", (int)bc->sock, (int)wc->sock);
                    /* QoS 0 delivery may be dropped; QoS 1/2 may not. */
                    if (eff_qos >= MQTT_QOS_1) {
                        fanout_failed = 1;
                    }
                }
                else {
                    e->qos = eff_qos;
                    if (eff_qos >= MQTT_QOS_1) {
                        e->packet_id = BrokerNextPacketIdForQueue(broker,
                            wc->out_q_head);
                        if (e->packet_id == 0) {
                            WBLOG_ERR(broker,
                                "broker: PUBLISH packet IDs exhausted "
                                "sock=%d", (int)wc->sock);
                            BrokerOutPub_Free(e);
                            e = NULL;
                        }
                    }
                    if (e != NULL) {
                        e->retain = targets.items[t].retain;
                        e->state = BROKER_OUTQ_QUEUED;
                #ifdef WOLFMQTT_V5
                        e->protocol_level = wc->protocol_level;
                #endif
                        BrokerClient_EnqueueOutPub(wc, e);
                        WBLOG_DBG(broker,
                            "broker: PUBLISH enq sock=%d -> sock=%d "
                            "topic=%s qos=%d len=%u",
                            (int)bc->sock, (int)wc->sock,
                            BrokerLog_Sanitize(topic), eff_qos,
                            (unsigned)pub.total_len);
                        /* A self-publish still needs PUBACK or PUBREC from
                         * this handler, so defer its delivery until that
                         * response has finished using tx_buf. */
                        if (wc != bc) {
                            BrokerClient_DrainOutQueue(wc);
                        }
                    }
                }
            }
        }
        BrokerFanout_Free(&targets);
#endif
    }

    if (pub.qos == MQTT_QOS_1 || pub.qos == MQTT_QOS_2) {
        XMEMSET(&resp, 0, sizeof(resp));
        resp.packet_id = pub.packet_id;
#ifdef WOLFMQTT_V5
        resp.protocol_level = bc->protocol_level;
        resp.reason_code = MQTT_REASON_SUCCESS;
        resp.props = NULL;
#endif
        /* A subscriber's QoS 1/2 copy could not be queued, so the PUBLISH
         * must not be acknowledged as accepted. */
    #ifdef WOLFMQTT_V5
        /* [MQTT-3.3.1-5] The retained copy could not be stored: report it
         * with Quota exceeded (MQTT 5.0 section 3.4.2.1). A failure PUBREC
         * ends the QoS 2 exchange (section 4.3.3), so no PUBREL follows. */
        if (retained_failed && !fanout_failed &&
                bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
            resp.reason_code = MQTT_REASON_QUOTA_EXCEEDED;
        #if WOLFMQTT_MAX_QOS >= 2
            if (pub.qos == MQTT_QOS_2) {
                BrokerInboundQos2_Remove(bc, pub.packet_id);
            }
        #endif
        }
    #else
        (void)retained_failed;
    #endif
        if (fanout_failed) {
        #ifdef WOLFMQTT_V5
            if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5) {
                resp.reason_code = MQTT_REASON_UNSPECIFIED_ERR;
            #if WOLFMQTT_MAX_QOS >= 2
                /* A failure PUBREC ends the QoS 2 exchange (MQTT 5.0
                 * section 4.3.3), so no PUBREL will follow. */
                if (pub.qos == MQTT_QOS_2) {
                    BrokerInboundQos2_Remove(bc, pub.packet_id);
                }
            #endif
            }
            else
        #endif
            {
                /* v3.1.1 has no failure acknowledgement; close instead.
                 * No PUBREC was sent, so ownership was never accepted
                 * (MQTT 3.1.1 section 4.3.3): release the QoS 2 Packet
                 * Identifier so the retransmission on a resumed Session
                 * [MQTT-4.4.0-1] is routed, as the v5 path does. A
                 * subscriber already served may then receive it twice. */
            #if WOLFMQTT_MAX_QOS >= 2
                if (pub.qos == MQTT_QOS_2 && !qos2_duplicate) {
                    BrokerInboundQos2_Remove(bc, pub.packet_id);
                }
            #endif
                rc = MQTT_CODE_ERROR_MEMORY;
                goto publish_cleanup;
            }
        }
        rc = MqttEncode_PublishResp(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc),
                (pub.qos == MQTT_QOS_1) ? MQTT_PACKET_TYPE_PUBLISH_ACK :
                MQTT_PACKET_TYPE_PUBLISH_REC, &resp);
        if (rc > 0) {
            WBLOG_DBG(broker, "broker: PUBRESP send sock=%d qos=%d packet_id=%u",
                (int)bc->sock, pub.qos, pub.packet_id);
            rc = BrokerClient_WriteResp(bc, rc);
        }
    }

publish_cleanup:
#ifdef WOLFMQTT_V5
    if (pub.props) {
        (void)MqttProps_Free(pub.props);
    }
#endif
    /* Wipe the temporary topic copy, as other temporary topic storage is */
#ifndef WOLFMQTT_STATIC_MEMORY
    if (topic) {
        /* By length: a topic with an embedded NUL ends early for XSTRLEN */
        BROKER_FORCE_ZERO(topic, (word32)pub.topic_name_len + 1);
        WOLFMQTT_FREE(topic);
    }
#else
    BROKER_FORCE_ZERO(topic_buf, sizeof(topic_buf));
#endif

    return rc;
}

#if WOLFMQTT_MAX_QOS >= 2
static int BrokerHandle_PublishRel(BrokerClient* bc, int rx_len)
{
    int rc;
    MqttPublishResp resp;
#ifdef WOLFMQTT_V5
    int was_tracked;
#endif

    XMEMSET(&resp, 0, sizeof(resp));
#ifdef WOLFMQTT_V5
    resp.protocol_level = bc->protocol_level;
#endif
    WBLOG_DBG(bc->broker, "broker: PUBLISH_REL recv sock=%d len=%d", (int)bc->sock, rx_len);
    rc = MqttDecode_PublishResp(bc->rx_buf, rx_len,
            MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    if (rc < 0) {
        WBLOG_ERR(bc->broker, "broker: PUBLISH_REL decode failed rc=%d", rc);
        return BrokerDecodeRc(bc, rx_len, rc, 0);
    }

#ifdef WOLFMQTT_V5
    was_tracked = BrokerInboundQos2_Contains(bc, resp.packet_id);
#endif
    /* [MQTT-4.3.3] QoS 2 step 3: discard the stored Packet Identifier so a
     * later PUBLISH with the same ID is treated as a fresh delivery. PUBREL
     * for an unknown ID is idempotent - we still PUBCOMP it. */
    BrokerInboundQos2_Remove(bc, resp.packet_id);

#ifdef WOLFMQTT_V5
    if (resp.props) {
        (void)MqttProps_Free(resp.props);
    }
    /* [MQTT-3.7.2.1] Report 0x92 when the broker had no record of this ID. */
    resp.reason_code = was_tracked ?
        MQTT_REASON_SUCCESS : MQTT_REASON_PACKET_ID_NOT_FOUND;
    resp.props = NULL;
#endif
    rc = MqttEncode_PublishResp(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc),
            MQTT_PACKET_TYPE_PUBLISH_COMP, &resp);
    if (rc > 0) {
        WBLOG_DBG(bc->broker, "broker: PUBCOMP send sock=%d packet_id=%u",
            (int)bc->sock, resp.packet_id);
        rc = BrokerClient_WriteResp(bc, rc);
    }
    return rc;
}

/* Handle PUBREC from subscriber: broker sent QoS 2 PUBLISH, subscriber
 * responds with PUBREC, broker sends PUBREL */
static int BrokerHandle_PublishRec(BrokerClient* bc, int rx_len)
{
    int rc;
    MqttPublishResp resp;
#ifdef WOLFMQTT_V5
    byte reason_code;
#endif
    int tracked;
#ifdef WOLFMQTT_STATIC_MEMORY
    int enc_len;
#endif

    XMEMSET(&resp, 0, sizeof(resp));
#ifdef WOLFMQTT_V5
    resp.protocol_level = bc->protocol_level;
#endif
    WBLOG_DBG(bc->broker, "broker: PUBLISH_REC recv sock=%d len=%d", (int)bc->sock, rx_len);
    rc = MqttDecode_PublishResp(bc->rx_buf, rx_len,
            MQTT_PACKET_TYPE_PUBLISH_REC, &resp);
    if (rc < 0) {
        WBLOG_ERR(bc->broker, "broker: PUBLISH_REC decode failed rc=%d", rc);
        return BrokerDecodeRc(bc, rx_len, rc, 0);
    }

#ifdef WOLFMQTT_V5
    reason_code = resp.reason_code;
    if (resp.props) {
        (void)MqttProps_Free(resp.props);
    }
    resp.props = NULL;
    if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
            reason_code >= 0x80) {
        /* A rejecting PUBREC ends this delivery; no PUBREL follows. */
    #ifdef WOLFMQTT_STATIC_MEMORY
        /* No PUBCOMP will ever arrive for this identifier, so give the slot
         * back now or the subscriber runs out of them [MQTT-2.3.1-4]. */
        BrokerStaticOutId_Release(bc, resp.packet_id, MQTT_QOS_2);
        BrokerStaticOrphan_OnPubReject(bc->broker, bc, resp.packet_id);
    #else
        BrokerClient_OnPubReject(bc, resp.packet_id);
    #endif
        return MQTT_CODE_SUCCESS;
    }
    resp.reason_code = MQTT_REASON_SUCCESS;
#endif
#ifndef WOLFMQTT_STATIC_MEMORY
    /* Advance the out_q entry from PUBLISH_SENT to PUBREL_SENT. The
     * PUBREL we send below is correlated to this entry; PUBCOMP from the
     * subscriber will then close it out. A spurious PUBREC (no matching
     * entry) still gets a PUBREL response for idempotency, just no
     * queue state change. A negative return means a QoS 1 target, a Protocol
     * Error [MQTT-4.13.1-1]: no PUBREL, and the fatal code closes the peer. */
    tracked = BrokerClient_OnPubRec(bc, resp.packet_id);
    if (tracked < 0) {
        return MQTT_CODE_ERROR_PACKET_TYPE;
    }
    if (tracked == 0) {
        BrokerOutPub* prev = NULL;
        /* A retransmitted PUBREC for an exchange already at PUBREL_SENT is
         * still a known identifier. */
        tracked = (BrokerClient_FindOutPub(bc, resp.packet_id,
            BROKER_OUTQ_PUBREL_SENT, &prev) != NULL);
    }
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
    tracked = BrokerStaticOrphan_OnPubRec(bc->broker, bc, resp.packet_id);
#endif
#ifdef WOLFMQTT_V5
    /* MQTT 5.0 section 3.6.2.1: answer a PUBREC whose Packet Identifier is
     * not in this Session State with 0x92, as BrokerHandle_PublishRel does
     * for an unknown PUBREL. */
    if (!tracked
    #ifdef WOLFMQTT_STATIC_MEMORY
            && !BrokerStaticOutId_InUse(bc, resp.packet_id)
    #endif
        ) {
        resp.reason_code = MQTT_REASON_PACKET_ID_NOT_FOUND;
    }
#endif
    rc = MqttEncode_PublishResp(bc->tx_buf, BROKER_CLIENT_TX_SZ(bc),
            MQTT_PACKET_TYPE_PUBLISH_REL, &resp);
    if (rc > 0) {
#ifdef WOLFMQTT_STATIC_MEMORY
        enc_len = rc;
#endif
        WBLOG_DBG(bc->broker, "broker: PUBREL send sock=%d packet_id=%u",
            (int)bc->sock, resp.packet_id);
        rc = BrokerClient_WriteResp(bc, rc);
#ifdef WOLFMQTT_STATIC_MEMORY
        if (tracked && rc == enc_len) {
            BrokerStaticOrphan_PubRelWritten(bc->broker, bc,
                resp.packet_id);
        }
        else if (tracked && bc->client.write.pos != 0) {
            BrokerStaticClient_Close(bc->broker, bc);
        }
#endif
    }
    return rc;
}
#endif /* WOLFMQTT_MAX_QOS >= 2 */

/* [MQTT-2.2.2-2] / [MQTT-3.8.1-1] etc.: a malformed packet MUST cause the
 * server to close the network connection. Mirrors the read-failure close
 * path: publish will, honor session persistence, then remove the client. */
static void BrokerClient_AbnormalClose(MqttBroker* broker, BrokerClient* bc)
{
#ifdef ENABLE_MQTT_WEBSOCKET
    /* A peer close dispatched inside this client's own write (the lws_service
     * spin in BrokerWsNetWrite) already published the Will and orphaned or
     * ended the Session, deferring only the free. Doing that again would
     * orphan the Session a second time, and the second BrokerOrphan_Take
     * discards the queued QoS 1/2 messages the first one saved. */
    if (bc->ws_ctx != NULL && ((BrokerWsCtx*)bc->ws_ctx)->pending_remove) {
        BrokerClient_Remove(broker, bc);
        return;
    }
#endif
    BrokerClient_PublishWill(broker, bc);
    if (bc->session_expiry_sec == 0) {
        BrokerSubs_EndClientSession(broker, bc);
    }
    else {
        BrokerSubs_OrphanClient(broker, bc);
    }
    BrokerClient_Remove(broker, bc);
}

/* Tear down a client whose CONNECT did not leave it live. A refused or
 * undecodable CONNECT established no Session, so its tracking is simply
 * dropped. A CONNECT accepted internally whose CONNACK could not be written
 * did resume or create Session state; preserve that according to the
 * negotiated expiry. No Will is published: a client refused at CONNECT never
 * had one stored, and an accepted-but-unacknowledged one is handled by the
 * abnormal-close path instead. */
static void BrokerClient_EndConnect(MqttBroker* broker, BrokerClient* bc)
{
    if (bc->session_established) {
        if (bc->session_expiry_sec == 0) {
            BrokerSubs_EndClientSession(broker, bc);
        }
        else {
            BrokerSubs_OrphanClient(broker, bc);
        }
    }
    else {
        BrokerSubs_RemoveClient(broker, bc);
    }
    BrokerClient_Remove(broker, bc);
}

/* Returns non-zero for return codes that require the broker to close the
 * client connection. Includes:
 *   - Wire-level decode errors (malformed packet, wrong packet type).
 *   - Packet ID violations: [MQTT-2.3.1-1] requires a non-zero Packet
 *     Identifier on QoS>0 PUBLISH and on every SUBSCRIBE/UNSUBSCRIBE;
 *     decoders return MQTT_CODE_ERROR_PACKET_ID for packet_id == 0, and
 *     [MQTT-4.13]/[MQTT-4.8.0-1] mandate connection close on malformed
 *     packets.
 *   - Server-side resource exhaustion (allocator failure, per-client cap
 *     reached) - the connection must be torn down so resources release.
 *   - v5 property protocol errors (too many properties, duplicate singleton)
 *     are malformed packets [MQTT-4.13.1]; the client must be disconnected.
 *   - A direct response that could not be written (BrokerClient_WriteResp).
 *     [MQTT-3.1.2-8] requires the Will when the connection drops without a
 *     DISCONNECT, and a server-detected I/O error is such a drop; the socket
 *     is dead either way, so continuing to serve the client is not an
 *     option. Handlers only report this for their own client's response
 *     write - fan-out failures are handled against the subscriber. */
static int BrokerRcIsFatal(int rc)
{
    return (rc == MQTT_CODE_ERROR_NETWORK ||
            rc == MQTT_CODE_ERROR_MALFORMED_DATA ||
            rc == MQTT_CODE_ERROR_PACKET_TYPE ||
            rc == MQTT_CODE_ERROR_PACKET_ID ||
            rc == MQTT_CODE_ERROR_PROPERTY ||
            rc == MQTT_CODE_ERROR_PROPERTY_MISMATCH ||
            rc == MQTT_CODE_ERROR_MEMORY ||
            rc == MQTT_CODE_ERROR_OUT_OF_BUFFER);
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* Finish a CONNACK whose write returned MQTT_CODE_CONTINUE. Returns CONTINUE
 * while it is still in flight and MQTT_CODE_SUCCESS once an accepted CONNACK
 * is fully written (deliveries queued meanwhile are then drained). Any other
 * value means the client has been removed and the caller must not touch it
 * again: either the write failed, or a refused CONNACK finished delivering its
 * return code and the Network Connection was closed as section 3.1.4
 * requires. */
static int BrokerClient_ResumeConnAck(MqttBroker* broker, BrokerClient* bc)
{
    int rc;
    int refused = (bc->connack_refused != 0);

    rc = MqttPacket_Write(&bc->client, bc->tx_buf, bc->connack_pending_len);
    if (rc == MQTT_CODE_CONTINUE) {
        return rc;
    }
    BROKER_FORCE_ZERO(bc->tx_buf, (word32)bc->connack_pending_len);
    if (rc != bc->connack_pending_len) {
        WBLOG_ERR(broker, "broker: CONNACK write failed sock=%d rc=%d",
            (int)bc->sock, rc);
        bc->connack_pending_len = 0;
        bc->connack_refused = 0;
        if (refused) {
            BrokerClient_EndConnect(broker, bc);
        }
        else {
            BrokerClient_AbnormalClose(broker, bc);
        }
        return (rc < 0) ? rc : MQTT_CODE_ERROR_NETWORK;
    }
    bc->connack_pending_len = 0;
    if (refused) {
        /* The refusal reached the client in full; now close the Network
         * Connection, which is what the immediate close was trying to do
         * before it truncated the return code. */
        bc->connack_refused = 0;
        WBLOG_INFO(broker, "broker: refused CONNACK delivered sock=%d",
            (int)bc->sock);
        BrokerClient_EndConnect(broker, bc);
        return MQTT_CODE_ERROR_NETWORK;
    }
    /* The CONNACK step is complete, so keep alive monitoring starts now
     * (MQTT 3.1.1 section 3.1.4). Re-baseline the deadline off this moment
     * rather than the CONNECT that arrived before the slow write. */
    bc->last_rx = WOLFMQTT_BROKER_GET_TIME_S();
    if (bc->out_q_count > 0) {
        BrokerClient_DrainOutQueue(bc);
    }
    return MQTT_CODE_SUCCESS;
}

/* Finish a direct response before another packet can reuse tx_buf. */
static int BrokerClient_ResumeDirect(MqttBroker* broker, BrokerClient* bc)
{
    int packet_len = bc->direct_pending_len;
    int rc;

    rc = BrokerClient_WriteDirect(bc, packet_len);
    if (rc == MQTT_CODE_CONTINUE) {
        return rc;
    }
    BROKER_FORCE_ZERO(bc->tx_buf, packet_len);
    if (rc != packet_len) {
        WBLOG_ERR(broker, "broker: response write failed sock=%d rc=%d",
            (int)bc->sock, rc);
        BrokerClient_AbnormalClose(broker, bc);
        return (rc < 0) ? rc : MQTT_CODE_ERROR_NETWORK;
    }
    return MQTT_CODE_SUCCESS;
}
#endif /* !WOLFMQTT_STATIC_MEMORY */

/* -------------------------------------------------------------------------- */
/* Per-client processing (called from Step)                                    */
/* -------------------------------------------------------------------------- */
#ifdef WOLFMQTT_V5
/* A handler already sent a reason-coded DISCONNECT. Returns 1 when part of
 * it is still staged for BrokerClient_ResumeDirect, after arranging for the
 * close to follow it; closing now would leave a truncated packet on the wire
 * (MQTT 5.0 section 2.1.1) and lose the reason (section 4.13.1). Static
 * clients have no staged write to wait for. */
static int BrokerClient_DeferCloseForDisconnect(BrokerClient* bc)
{
#ifndef WOLFMQTT_STATIC_MEMORY
    if (bc->disconnect_sent && bc->direct_pending_len != 0) {
        bc->close_after_direct = 1;
        return 1;
    }
#else
    (void)bc;
#endif
    return 0;
}
#endif

/* MQTT 5.0 section 4.13.1: after a Malformed Packet (malformed != 0) or a
 * Protocol Error in a packet other than CONNECT, a v5 Server SHOULD send
 * DISCONNECT with the Reason Code before closing the Network Connection.
 * BrokerSend_Disconnect sends nothing below v5, so this then only closes. */
static void BrokerClient_ErrorClose(MqttBroker* broker, BrokerClient* bc,
    int malformed)
{
#ifdef WOLFMQTT_V5
    byte reason = (byte)(malformed ? MQTT_REASON_MALFORMED_PACKET :
        MQTT_REASON_PROTOCOL_ERR);

    if (bc->disconnect_sent) {
        /* The handler already told the peer why; one DISCONNECT only. */
        if (!BrokerClient_DeferCloseForDisconnect(bc)) {
            BrokerClient_AbnormalClose(broker, bc);
        }
        return;
    }
  #ifndef WOLFMQTT_STATIC_MEMORY
    /* The rejected packet is no longer needed, but the client (and its
     * rx_buf) stays allocated while a deferred DISCONNECT is written, so
     * wipe it now rather than at BrokerClient_Free. */
    BROKER_FORCE_ZERO(bc->rx_buf, BROKER_CLIENT_RX_SZ(bc));
    if (BrokerSend_Disconnect(bc, reason) == MQTT_CODE_CONTINUE) {
        /* Finish writing the DISCONNECT on a later step before closing. */
        bc->close_after_direct = 1;
        return;
    }
  #elif defined(WOLFMQTT_NONBLOCK)
    /* Static clients cannot resume a deferred write, and closing part way
     * through one would leave a truncated DISCONNECT on the wire, so close
     * without it. The DISCONNECT is a SHOULD, not a MUST. */
    (void)reason;
  #else
    (void)BrokerSend_Disconnect(bc, reason);
  #endif
#else
    (void)malformed;
#endif
    BrokerClient_AbnormalClose(broker, bc);
}

/* Close after a fatal result from a packet handler. A decode or protocol
 * failure in a packet other than CONNECT gets a reason-coded DISCONNECT first
 * (MQTT 5.0 section 4.13.1); network and resource failures just close. */
static void BrokerClient_FatalClose(MqttBroker* broker, BrokerClient* bc,
    int rc)
{
    if (rc == MQTT_CODE_ERROR_MALFORMED_DATA ||
            rc == MQTT_CODE_ERROR_PACKET_ID) {
        BrokerClient_ErrorClose(broker, bc, 1);
    }
    else if (rc == MQTT_CODE_ERROR_PACKET_TYPE ||
            rc == MQTT_CODE_ERROR_PROPERTY ||
            rc == MQTT_CODE_ERROR_PROPERTY_MISMATCH) {
        BrokerClient_ErrorClose(broker, bc, 0);
    }
#ifdef WOLFMQTT_V5
    else if (BrokerClient_DeferCloseForDisconnect(bc)) {
        /* e.g. DISCONNECT 0x93 for an inbound QoS 2 overflow: let it finish */
    }
#endif
    else {
        BrokerClient_AbnormalClose(broker, bc);
    }
}

#ifdef WOLFMQTT_V5
/* Is the v5 DISCONNECT in bc->rx_buf (rx_len bytes) well formed, its
 * Properties having failed to decode only for capacity: more than
 * MQTT_MAX_PROPS (over_count set), or a property pool that ran out partway
 * (over_count 0)? The decoder stops at the count limit with the same code it
 * uses for an invalid Property, so walk the Property block here and decode
 * each Property on its own, needing one pool entry at a time: only Properties
 * a Client may send in DISCONNECT (MQTT 5.0 section 3.14.2.2), singletons
 * once. On a match, *has_expiry and *expiry report its Session Expiry
 * Interval. */
static int BrokerDisconnect_PropsWalk(BrokerClient* bc, int rx_len,
    int over_count, word32* expiry, int* has_expiry)
{
    int header_len = bc->client.packet.header_len;
    int remain_len = bc->client.packet.remain_len;
    byte* p;
    byte* q;
    byte* end;
    word32 props_len = 0;
    word32 id = 0;
    word16 len = 0;
    MqttProp* one = NULL;
    int n;
    int strings;
    int count = 0;
    int seen_expiry = 0;
    int seen_reason = 0;
    int ok = 1;
    word32 expiry_val = 0;

    if (header_len <= 0 || remain_len < 2 ||
            header_len + remain_len > rx_len) {
        return 0;
    }
    p = &bc->rx_buf[header_len + 1]; /* past the Reason Code */
    end = &bc->rx_buf[header_len + remain_len];
    n = MqttDecode_Vbi(p, &props_len, (word32)(end - p));
    if (n < 0) {
        return 0;
    }
    p += n;
    if (props_len != (word32)(end - p)) {
        return 0;
    }
    while (ok && p < end) {
        /* Find where this Property ends from its Identifier's type. */
        n = MqttDecode_Vbi(p, &id, (word32)(end - p));
        if (n < 0) {
            break;
        }
        q = p + n;
        strings = 0;
        if (id == MQTT_PROP_SESSION_EXPIRY_INTERVAL && seen_expiry++ == 0) {
            /* Check the room before advancing so q never passes end. */
            if ((end - q) < MQTT_DATA_INT_SIZE) {
                ok = 0;
            }
            else {
                q += MQTT_DATA_INT_SIZE;
            }
        }
        else if (id == MQTT_PROP_REASON_STR && seen_reason++ == 0) {
            strings = 1;
        }
        else if (id == MQTT_PROP_USER_PROP) {
            strings = 2;
        }
        else {
            ok = 0;
        }
        while (ok && strings-- > 0) {
            if (MqttDecode_Num(q, &len, (word32)(end - q)) !=
                    MQTT_DATA_LEN_SIZE ||
                    (word32)(end - q) - MQTT_DATA_LEN_SIZE < (word32)len) {
                ok = 0;
            }
            else {
                q += MQTT_DATA_LEN_SIZE + len;
            }
        }
        /* The decoder checks the Property itself (type, UTF-8). */
        if (ok && (MqttDecode_Props(MQTT_PACKET_TYPE_DISCONNECT,
                &one, p, (word32)(q - p), (word32)(q - p)) !=
                (int)(q - p))) {
            ok = 0;
        }
        if (ok && one != NULL &&
                id == MQTT_PROP_SESSION_EXPIRY_INTERVAL) {
            expiry_val = one->data_int;
        }
        if (one != NULL) {
            (void)MqttProps_Free(one);
            one = NULL;
        }
        p = q;
        count++;
    }
    if (!(ok && p == end && (!over_count || count > MQTT_MAX_PROPS))) {
        return 0;
    }
    *expiry = expiry_val;
    *has_expiry = (seen_expiry != 0);
    return 1;
}
#endif

static int BrokerClient_Process(MqttBroker* broker, BrokerClient* bc)
{
    int rc;
    int activity = 0;

#ifdef ENABLE_MQTT_WEBSOCKET
    /* A peer-initiated WS close during another client's fan-out write defers
     * this client's removal via pending_remove, but no end-of-dispatch
     * consumer runs on its own stack. Reap it here before any read so it is
     * not re-closed by BrokerClient_AbnormalClose, which would publish its
     * Will a second time. Will and subscriptions were handled at close. */
    if (bc->ws_ctx != NULL &&
        ((BrokerWsCtx*)bc->ws_ctx)->pending_remove) {
        BrokerClient_Remove(broker, bc);
        return 0;
    }
#ifndef WOLFMQTT_STATIC_MEMORY
    /* A WebSocket client the broker disconnected (BrokerClient_MarkWsClose)
     * is closed now, keeping its Session, rather than serviced further. */
    if (bc->ws_ctx != NULL && !bc->connected &&
            ((BrokerWsCtx*)bc->ws_ctx)->pending_close) {
        BrokerClient_AbnormalClose(broker, bc);
        return 0;
    }
#endif
#endif

#ifdef ENABLE_MQTT_TLS
    /* Complete TLS handshake before processing MQTT packets */
    if (!bc->tls_handshake_done) {
        int ret;
        /* Poll the socket: every client shares this loop, so a peer that
         * stalls its handshake must not block the others. The handshake is
         * still bounded by the pre-CONNECT idle timeout below, measured
         * from accept since last_rx is not refreshed until a packet. */
        bc->client.tls.timeout_ms_read = 0;
        bc->client.tls.timeout_ms_write = 0;
        ret = wolfSSL_accept(bc->client.tls.ssl);
        if (ret == WOLFSSL_SUCCESS) {
            bc->tls_handshake_done = 1;
            WBLOG_INFO(broker, "broker: TLS handshake done sock=%d %s",
                (int)bc->sock, wolfSSL_get_version(bc->client.tls.ssl));
            /* Log client certificate CN if mutual TLS.
             * Requires wolfSSL built with KEEP_PEER_CERT or similar. */
        #if defined(KEEP_PEER_CERT) || defined(OPENSSL_EXTRA) || \
            defined(OPENSSL_EXTRA_X509_SMALL) || defined(SESSION_CERTS)
            if (broker->tls_ca != NULL) {
                WOLFSSL_X509* peer = wolfSSL_get_peer_certificate(
                    bc->client.tls.ssl);
                if (peer != NULL) {
                    char* cn = wolfSSL_X509_get_subjectCN(peer);
                    (void)cn; /* may be unused if logging disabled */
                    WBLOG_INFO(broker, "broker: TLS client cert sock=%d CN=%s",
                        (int)bc->sock,
                        BrokerLog_Sanitize(cn ? cn : "(unknown)"));
                    wolfSSL_X509_free(peer);
                }
            }
        #endif
            return 1; /* activity */
        }
        else {
            int err = wolfSSL_get_error(bc->client.tls.ssl, ret);
            if (err == WOLFSSL_ERROR_WANT_READ ||
                err == WOLFSSL_ERROR_WANT_WRITE) {
                goto check_timeouts; /* handshake in progress */
            }
            WBLOG_ERR(broker, "broker: TLS handshake failed sock=%d err=%d",
                (int)bc->sock, err);
            BrokerSubs_RemoveClient(broker, bc);
            BrokerClient_Remove(broker, bc);
            return 0;
        }
    }
#endif /* ENABLE_MQTT_TLS */

#ifndef WOLFMQTT_STATIC_MEMORY
    if (bc->direct_pending_len != 0) {
        rc = BrokerClient_ResumeDirect(broker, bc);
        if (rc == MQTT_CODE_CONTINUE) {
            goto check_timeouts;
        }
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
        if (bc->close_after_direct) {
            /* The DISCONNECT that announced this close is fully written. */
            BrokerClient_AbnormalClose(broker, bc);
            return 0;
        }
        activity = 1;
    }

    if (bc->connack_pending_len != 0) {
        /* Nothing is read from this client until its CONNACK is written */
        rc = BrokerClient_ResumeConnAck(broker, bc);
        if (rc == MQTT_CODE_SUCCESS) {
            activity = 1;
        }
        else if (rc != MQTT_CODE_CONTINUE) {
            return 0;
        }
    }
    else
#endif
    {
#ifndef WOLFMQTT_STATIC_MEMORY
        /* Retry queued nonblocking/TLS-async writes before reading another
         * packet, because both directions share bc->tx_buf and the client's
         * write offset. A CONTINUE result keeps that buffer exclusively owned
         * by the queue until a later broker step completes it. */
        if (bc->connected && bc->out_q_count > 0) {
            int drain_rc = BrokerClient_DrainOutQueue(bc);
            if (drain_rc == MQTT_CODE_CONTINUE) {
                goto check_timeouts;
            }
            if (drain_rc < 0) {
                BrokerClient_AbnormalClose(broker, bc);
                return 0;
            }
            if (drain_rc > 0) {
                activity = 1;
            }
        }
#endif
        /* Try non-blocking read (timeout=0) */
        rc = MqttPacket_Read(&bc->client, bc->rx_buf, BROKER_CLIENT_RX_SZ(bc),
            0);
    }

    if (rc == MQTT_CODE_ERROR_TIMEOUT || rc == MQTT_CODE_CONTINUE) {
        /* No data available - not an error */
        rc = 0;
    }
    else if (rc < 0) {
        WBLOG_ERR(broker, "broker: read failed sock=%d rc=%d", (int)bc->sock, rc);
        BrokerClient_AbnormalClose(broker, bc);
        return 0;
    }

    if (rc > 0) {
        byte type = MQTT_PACKET_TYPE_GET(bc->rx_buf[0]);
        bc->last_rx = WOLFMQTT_BROKER_GET_TIME_S();
        activity = 1;
        WBLOG_DBG(broker, "broker: packet sock=%d type=%u len=%d",
            (int)bc->sock, type, rc);
#ifdef ENABLE_MQTT_WEBSOCKET
        if (bc->ws_ctx != NULL) {
            ((BrokerWsCtx*)bc->ws_ctx)->processing = 1;
        }
#endif
        /* [MQTT-2.2.2-2] Reject malformed fixed-header reserved flags. The
         * per-type decoders also enforce this (see MqttDecode_FixedHeader),
         * but PUBACK / PUBCOMP / PINGREQ / DISCONNECT are not run through a
         * decoder here, so the broker enforces it directly before dispatch. */
        if (!MqttPacket_FixedHeaderFlagsValid(bc->rx_buf[0])) {
            WBLOG_ERR(broker,
                "broker: invalid fixed-header flags type=%u byte=0x%02X "
                "sock=%d [MQTT-2.2.2-2]",
                type, bc->rx_buf[0], (int)bc->sock);
            if (bc->connected) {
                BrokerClient_ErrorClose(broker, bc, 1);
            }
            else {
                BrokerSubs_RemoveClient(broker, bc);
                BrokerClient_Remove(broker, bc);
            }
            return 0;
        }
        /* A client the broker already disconnected after its Session was
         * established (e.g. a queue-full DISCONNECT on a WebSocket whose
         * transport is still open) is not a pre-CONNECT client: end it as an
         * abnormal close so its Session is kept and its Will published. */
        if (!bc->connected && bc->session_established) {
            WBLOG_ERR(broker, "broker: packet type %u after broker "
                "disconnect sock=%d", type, (int)bc->sock);
            BrokerClient_AbnormalClose(broker, bc);
            return 0;
        }
        /* [MQTT-3.1.0-1] First packet must be CONNECT */
        if (type != MQTT_PACKET_TYPE_CONNECT && !bc->connected) {
            WBLOG_ERR(broker,
                "broker: packet type %u before CONNECT sock=%d",
                type, (int)bc->sock);
            BrokerSubs_RemoveClient(broker, bc);
            BrokerClient_Remove(broker, bc);
            return 0;
        }
        /* [MQTT-3.1.0-2] Second CONNECT is a protocol violation */
        if (type == MQTT_PACKET_TYPE_CONNECT && bc->connected) {
            WBLOG_ERR(broker,
                "broker: second CONNECT on sock=%d [MQTT-3.1.0-2]",
                (int)bc->sock);
            /* Its User Name and Password are in rx_buf, which stays
             * allocated while a deferred DISCONNECT is written. */
            BROKER_FORCE_ZERO(bc->rx_buf, (word32)rc);
            BrokerClient_ErrorClose(broker, bc, 0);
            return 0;
        }
        switch (type) {
            case MQTT_PACKET_TYPE_CONNECT:
            {
                int c_rc = BrokerHandle_Connect(bc, rc, broker);
                if (c_rc <= 0
            #ifndef WOLFMQTT_STATIC_MEMORY
                        && bc->connack_pending_len == 0
            #endif
                        ) {
                    BrokerClient_EndConnect(broker, bc);
                    return 0;
                }
            #ifndef WOLFMQTT_STATIC_MEMORY
                if (bc->connack_refused) {
                    /* The refusal is still going out. The client is not
                     * connected and must not be marked so; ResumeConnAck
                     * closes it once the return code has been delivered. */
                    break;
                }
            #endif
                bc->connected = 1;
                break;
            }
            case MQTT_PACKET_TYPE_PUBLISH:
            {
                int p_rc = BrokerHandle_Publish(bc, rc, broker);
                if (BrokerRcIsFatal(p_rc)) {
                    BrokerClient_FatalClose(broker, bc, p_rc);
                    return 0;
                }
                break;
            }
            case MQTT_PACKET_TYPE_PUBLISH_ACK:
                /* QoS 1 ack from subscriber - delivery complete. In
                 * dynamic-memory mode, locate the matching out_q entry,
                 * unlink/free it, decrement inflight, and drain. */
            {
                MqttPublishResp ack_resp;
                int ack_rc;
                XMEMSET(&ack_resp, 0, sizeof(ack_resp));
            #ifdef WOLFMQTT_V5
                ack_resp.protocol_level = bc->protocol_level;
            #endif
                ack_rc = MqttDecode_PublishResp(bc->rx_buf, rc,
                        MQTT_PACKET_TYPE_PUBLISH_ACK, &ack_resp);
                /* A length past the packet is Malformed (MQTT 5.0 section
                 * 1.5.4), as for every other non-CONNECT packet. */
                ack_rc = BrokerDecodeRc(bc, rc, ack_rc, 0);
                if (ack_rc >= 0) {
                #ifdef WOLFMQTT_STATIC_MEMORY
                    /* [MQTT-2.3.1-3] PUBACK completes the QoS 1 exchange, so
                     * the identifier is free for the next delivery. */
                    BrokerStaticOutId_Release(bc, ack_resp.packet_id,
                        MQTT_QOS_1);
                    BrokerStaticOrphan_OnPubAck(broker, bc,
                        ack_resp.packet_id);
                #else
                    BrokerClient_OnPubAck(bc, ack_resp.packet_id);
                #endif
                }
            #ifdef WOLFMQTT_V5
                if (ack_resp.props != NULL) {
                    (void)MqttProps_Free(ack_resp.props);
                }
            #endif
                if (BrokerRcIsFatal(ack_rc)) {
                    BrokerClient_FatalClose(broker, bc, ack_rc);
                    return 0;
                }
            }
                break;
        #if WOLFMQTT_MAX_QOS >= 2
            case MQTT_PACKET_TYPE_PUBLISH_REC:
            {
                /* QoS 2 step 2: subscriber sends PUBREC, broker
                 * responds with PUBREL */
                int p_rc = BrokerHandle_PublishRec(bc, rc);
                if (BrokerRcIsFatal(p_rc)) {
                    BrokerClient_FatalClose(broker, bc, p_rc);
                    return 0;
                }
                break;
            }
            case MQTT_PACKET_TYPE_PUBLISH_REL:
            {
                /* QoS 2 step 3: publisher sends PUBREL, broker
                 * responds with PUBCOMP */
                int p_rc = BrokerHandle_PublishRel(bc, rc);
                if (BrokerRcIsFatal(p_rc)) {
                    BrokerClient_FatalClose(broker, bc, p_rc);
                    return 0;
                }
                break;
            }
            case MQTT_PACKET_TYPE_PUBLISH_COMP:
                /* QoS 2 step 4: subscriber sends PUBCOMP - delivery
                 * complete. Remove the matching out_q entry (state
                 * PUBREL_SENT), decrement inflight, drain. */
            {
                MqttPublishResp comp_resp;
                int comp_rc;
                XMEMSET(&comp_resp, 0, sizeof(comp_resp));
            #ifdef WOLFMQTT_V5
                comp_resp.protocol_level = bc->protocol_level;
            #endif
                comp_rc = MqttDecode_PublishResp(bc->rx_buf, rc,
                        MQTT_PACKET_TYPE_PUBLISH_COMP, &comp_resp);
                /* A length past the packet is Malformed (MQTT 5.0 section
                 * 1.5.4), as for every other non-CONNECT packet. */
                comp_rc = BrokerDecodeRc(bc, rc, comp_rc, 0);
                if (comp_rc >= 0) {
                #ifdef WOLFMQTT_STATIC_MEMORY
                    /* [MQTT-2.3.1-3] PUBCOMP completes the QoS 2 exchange. */
                    BrokerStaticOutId_Release(bc, comp_resp.packet_id,
                        MQTT_QOS_2);
                    BrokerStaticOrphan_OnPubComp(broker, bc,
                        comp_resp.packet_id);
                #else
                    BrokerClient_OnPubComp(bc, comp_resp.packet_id);
                #endif
                }
            #ifdef WOLFMQTT_V5
                if (comp_resp.props != NULL) {
                    (void)MqttProps_Free(comp_resp.props);
                }
            #endif
                if (BrokerRcIsFatal(comp_rc)) {
                    BrokerClient_FatalClose(broker, bc, comp_rc);
                    return 0;
                }
            }
                break;
        #endif /* WOLFMQTT_MAX_QOS >= 2 */
            case MQTT_PACKET_TYPE_SUBSCRIBE:
            {
                int s_rc = BrokerHandle_Subscribe(bc, rc, broker);
                if (BrokerRcIsFatal(s_rc)) {
                    BrokerClient_FatalClose(broker, bc, s_rc);
                    return 0;
                }
                break;
            }
            case MQTT_PACKET_TYPE_UNSUBSCRIBE:
            {
                int u_rc = BrokerHandle_Unsubscribe(bc, rc, broker);
                if (BrokerRcIsFatal(u_rc)) {
                    BrokerClient_FatalClose(broker, bc, u_rc);
                    return 0;
                }
                break;
            }
            case MQTT_PACKET_TYPE_PING_REQ:
                /* MQTT 3.1.1 section 3.12 / v5 section 3.12: PINGREQ is fixed-header-
                 * only - Remaining Length MUST be 0. Reject malformed
                 * PINGREQ before sending PINGRESP. */
                if (bc->client.packet.remain_len != 0) {
                    BrokerClient_ErrorClose(broker, bc, 1);
                    return 0;
                }
                /* A failed PINGRESP write is an I/O error like any other
                 * direct response: close so the Will is published. */
                rc = BrokerSend_PingResp(bc);
                if (BrokerRcIsFatal(rc)) {
                    WBLOG_ERR(broker,
                        "broker: PINGRESP write failed sock=%d rc=%d",
                        (int)bc->sock, rc);
                    BrokerClient_AbnormalClose(broker, bc);
                    return 0;
                }
                break;
            case MQTT_PACKET_TYPE_DISCONNECT:
                /* MQTT 3.1.1 section 3.14: DISCONNECT has no variable header and
                 * no payload - Remaining Length MUST be 0. v5 section 3.14
                 * relaxes this to allow an optional Reason Code and
                 * Properties, so the check is gated on protocol level. */
            #ifdef WOLFMQTT_V5
                if (bc->protocol_level < MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
                    bc->client.packet.remain_len != 0) {
            #else
                if (bc->client.packet.remain_len != 0) {
            #endif
                    BrokerClient_AbnormalClose(broker, bc);
                    return 0;
                }
            #ifdef WOLFMQTT_V5
                /* Always decode v5 DISCONNECT props, not only with Will. */
                if (bc->protocol_level >= MQTT_CONNECT_PROTOCOL_LEVEL_5 &&
                        bc->client.packet.remain_len > 0) {
                    MqttDisconnect disc;
                    int disc_rc;
                    int recovered = 0;
                    int has_se = 0;
                    word32 se_val = 0;
                    XMEMSET(&disc, 0, sizeof(disc));
                    disc.protocol_level = bc->protocol_level;
                    disc_rc = MqttDecode_Disconnect(bc->rx_buf, rc, &disc);
                    if (disc_rc == MQTT_CODE_ERROR_PROPERTY ||
                            disc_rc == MQTT_CODE_ERROR_MEMORY) {
                        /* Release the partial list first: the check below
                         * decodes each Property again, one at a time. */
                        if (disc.props != NULL) {
                            (void)MqttProps_Free(disc.props);
                            disc.props = NULL;
                        }
                        recovered = BrokerDisconnect_PropsWalk(bc, rc,
                            disc_rc == MQTT_CODE_ERROR_PROPERTY, &se_val,
                            &has_se);
                    }
                    else if (disc_rc >= 0 && disc.props != NULL) {
                        MqttProp* se_prop = BrokerProps_Find(disc.props,
                            MQTT_PROP_SESSION_EXPIRY_INTERVAL);
                        if (se_prop != NULL) {
                            has_se = 1;
                            se_val = se_prop->data_int;
                        }
                    }
                    if (disc_rc >= 0 || disc_rc == MQTT_CODE_ERROR_MEMORY ||
                            recovered) {
                        if (disc_rc < 0) {
                            /* The packet is well formed but its Properties
                             * did not fit in the property pool or exceed
                             * MQTT_MAX_PROPS. The Reason Code is decoded
                             * before them, so honor it [MQTT-3.14.4-3]. The
                             * Session Expiry Interval was recovered above,
                             * unless the pool could not hold even one
                             * Property; then it keeps its CONNECT value. */
                            WBLOG_ERR(broker,
                                "broker: DISCONNECT properties dropped "
                                "rc=%d sock=%d", disc_rc, (int)bc->sock);
                        }
                        /* [MQTT-3.14.2-1] 0-to-nonzero here is a Protocol
                         * Error; any other change is permitted. */
                        if (has_se) {
                            if (bc->session_expiry_sec == 0 && se_val != 0) {
                                WBLOG_ERR(broker,
                                    "broker: DISCONNECT Session Expiry "
                                    "0->nonzero is a Protocol Error sock=%d "
                                    "[MQTT-3.14.2-1]", (int)bc->sock);
                                if (disc.props != NULL) {
                                    (void)MqttProps_Free(disc.props);
                                }
                                /* MQTT 5.0 section 3.14.2.2.2 */
                            #ifndef WOLFMQTT_STATIC_MEMORY
                                if (BrokerSend_Disconnect(bc,
                                        MQTT_REASON_PROTOCOL_ERR) ==
                                        MQTT_CODE_CONTINUE) {
                                    /* Finish writing the DISCONNECT on a
                                     * later step before closing. */
                                    bc->close_after_direct = 1;
                                    return 0;
                                }
                            #else
                                (void)BrokerSend_Disconnect(bc,
                                    MQTT_REASON_PROTOCOL_ERR);
                            #endif
                                BrokerClient_AbnormalClose(broker, bc);
                                return 0;
                            }
                            bc->session_expiry_sec = se_val;
                        }
                #ifdef WOLFMQTT_BROKER_WILL
                        /* [MQTT-3.14.4-3] Only Reason 0x00 discards the
                         * Will; any other code publishes it (MQTT 5.0
                         * section 3.1.2.5). */
                        if (disc.reason_code == MQTT_REASON_SUCCESS) {
                            BrokerClient_ClearWill(bc);
                        }
                        else {
                            BrokerClient_PublishWill(broker, bc);
                        }
                #endif
                    }
                    else {
                        /* A Malformed Packet is not a normal disconnect, so
                         * the Will is published (MQTT 5.0 section 3.1.2.5). */
                        if (disc.props != NULL) {
                            (void)MqttProps_Free(disc.props);
                        }
                        BrokerClient_AbnormalClose(broker, bc);
                        return 0;
                    }
                    /* Free any decoded v5 DISCONNECT properties. */
                    if (disc.props != NULL) {
                        (void)MqttProps_Free(disc.props);
                    }
                }
                else
            #endif
                BrokerClient_ClearWill(bc); /* normal disconnect */
                /* Retain subscriptions while the session has not expired. */
                if (bc->session_expiry_sec == 0) {
                    BrokerSubs_EndClientSession(broker, bc);
                }
                else {
                    BrokerSubs_OrphanClient(broker, bc);
                }
                BrokerClient_Remove(broker, bc);
                return 0;
            default:
                /* Unhandled packet type for this broker. Catches v3.1.1
                 * clients sending AUTH (type 15, defined only in v5),
                 * v5 clients sending AUTH (this broker does not
                 * implement enhanced authentication), and any other
                 * type the dispatch above does not recognize. The
                 * pre-dispatch flag check rejects type 0 (RESERVED)
                 * already; this default closes the connection rather
                 * than silently no-op'ing the packet. */
                WBLOG_ERR(broker,
                    "broker: unhandled packet type %u sock=%d",
                    type, (int)bc->sock);
                BrokerClient_ErrorClose(broker, bc, 0);
                return 0;
        }
#ifdef ENABLE_MQTT_WEBSOCKET
        if (bc->ws_ctx != NULL) {
            BrokerWsCtx *wsc = (BrokerWsCtx*)bc->ws_ctx;
            wsc->processing = 0;
            if (wsc->pending_remove) {
                /* The peer closed bc's connection while we were dispatching a
                 * packet (LWS_CALLBACK_CLOSED deferred the free to here). */
                BrokerClient_Remove(broker, bc);
                return 0;
            }
        }
#endif
    }

#if defined(ENABLE_MQTT_TLS) || !defined(WOLFMQTT_STATIC_MEMORY)
check_timeouts:
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
    if (bc->client.write.pos != 0) {
        /* Static mode has no connection-owned staging buffer with which to
         * resume a partial control packet. Close before another packet can
         * overwrite tx_buf and replay persistent deliveries on reconnect. */
        WBLOG_ERR(broker, "broker: abandoning partial write sock=%d pos=%d",
            (int)bc->sock, bc->client.write.pos);
        BrokerStaticClient_Close(broker, bc);
        BrokerClient_AbnormalClose(broker, bc);
        return 0;
    }
#endif

    /* Check keepalive timeout (MQTT spec 3.1.2.10: 1.5x keep alive) */
#ifndef WOLFMQTT_STATIC_MEMORY
    if (bc->connack_pending_len != 0) {
        /* MQTT 3.1.1 section 3.1.4 orders "Start message delivery and keep
         * alive monitoring" after the CONNACK step, so an accepted CONNACK
         * that is still only partly written must not be cut short by this
         * client's own keepalive deadline. Reads are withheld until that write
         * completes, so last_rx cannot advance meanwhile and the deadline
         * would otherwise always win on a slow link. The handshake stays
         * bounded by BROKER_CONNECT_TIMEOUT_SEC (measured from the CONNECT
         * that produced this CONNACK) so a peer that never drains its socket
         * cannot hold the client slot forever. */
        WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();

        if (now >= bc->last_rx && (now - bc->last_rx) >
                (WOLFMQTT_BROKER_TIME_T)BROKER_CONNECT_TIMEOUT_SEC) {
            WBLOG_ERR(broker, "broker: CONNACK write timeout sock=%d",
                (int)bc->sock);
            BROKER_FORCE_ZERO(bc->tx_buf, (word32)bc->connack_pending_len);
            bc->connack_pending_len = 0;
            if (bc->connack_refused) {
                bc->connack_refused = 0;
                BrokerClient_EndConnect(broker, bc);
            }
            else {
                BrokerClient_AbnormalClose(broker, bc);
            }
            return 0;
        }
    }
    else
#endif
    if (bc->keep_alive_sec > 0) {
        WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
        WOLFMQTT_BROKER_TIME_T deadline = (WOLFMQTT_BROKER_TIME_T)
            (((word32)bc->keep_alive_sec * 3u + 1u) / 2u);

        /* [MQTT-3.1.2-24] (MQTT v5 [MQTT-3.1.2-22]): close after 1.5x Keep
         * Alive with no packet. last_rx is truncated to its whole second, so
         * the full 1.5x has passed for certain only once the elapsed count
         * exceeds the deadline. */
        if (now >= bc->last_rx && (now - bc->last_rx) > deadline) {
            WBLOG_ERR(broker, "broker: keepalive timeout sock=%d", (int)bc->sock);
        #ifdef WOLFMQTT_V5
        #ifndef WOLFMQTT_STATIC_MEMORY
            if (bc->connack_pending_len == 0 &&
                    bc->direct_pending_len == 0 &&
                    bc->out_q_pending_len == 0) {
        #endif
                BrokerSend_Disconnect(bc, MQTT_REASON_KEEP_ALIVE_TIMEOUT);
        #ifndef WOLFMQTT_STATIC_MEMORY
            }
        #endif
        #endif
            BrokerClient_PublishWill(broker, bc); /* abnormal disconnect */
            /* Retain subscriptions while the session has not expired. */
            if (bc->session_expiry_sec == 0) {
                BrokerSubs_EndClientSession(broker, bc);
            }
            else {
                BrokerSubs_OrphanClient(broker, bc);
            }
            BrokerClient_Remove(broker, bc);
            return 0;
        }
    }
    else if (!bc->connected) {
        /* Pre-CONNECT idle timeout. A freshly accepted client has
         * keep_alive_sec == 0 until CONNECT completes, so it is not covered by
         * the keepalive check above; evict it once it has been idle past the
         * deadline (last_rx is the accept time until the first full packet)
         * so half-open sockets cannot squat the client table. */
        WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
        if (now >= bc->last_rx && (now - bc->last_rx) >
                (WOLFMQTT_BROKER_TIME_T)BROKER_CONNECT_TIMEOUT_SEC) {
            WBLOG_ERR(broker, "broker: pre-CONNECT idle timeout sock=%d",
                (int)bc->sock);
            BrokerSubs_RemoveClient(broker, bc);
            BrokerClient_Remove(broker, bc);
            return 0;
        }
    }

    return activity;
}

/* -------------------------------------------------------------------------- */
/* Public API                                                                  */
/* -------------------------------------------------------------------------- */
int MqttBroker_Init(MqttBroker* broker, MqttBrokerNet* net)
{
#ifdef WOLFMQTT_V5
    int rc;
#endif

    if (broker == NULL || net == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    XMEMSET(broker, 0, sizeof(*broker));
#ifdef WOLFMQTT_V5
    /* Restored queue properties are decoded with the shared property pool,
     * also before the first and after the last client holds a reference. */
    rc = MqttProps_Init();
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
    broker->props_ref = 1;
#endif
    XMEMCPY(&broker->net, net, sizeof(MqttBrokerNet));
    broker->listen_sock = BROKER_SOCKET_INVALID;
    broker->port = MQTT_DEFAULT_PORT;
#ifdef ENABLE_MQTT_TLS
    broker->listen_sock_tls = BROKER_SOCKET_INVALID;
    broker->port_tls = MQTT_SECURE_PORT;
#endif
    broker->running = 0;
    broker->log_level = BROKER_LOG_LEVEL_DEFAULT;
    broker->next_packet_id = 1;
    /* Seed the auto-id counter from a CSPRNG so the initial value
     * doesn't reveal broker uptime or start time. The counter still
     * advances by +1 per empty-ID CONNECT, so observing one assigned
     * auto-id discloses subsequent ones; the "auto-" prefix reservation
     * is what actually blocks hijack-via-prediction. The CSPRNG seed is
     * defense-in-depth against the residual information leak in the
     * starting value only.
     *
     * Gated on ENABLE_MQTT_TLS to avoid pulling wolfCrypt into plaintext-
     * broker builds that don't otherwise depend on it. Non-TLS builds
     * therefore start at 1; this is acceptable because (a) the prefix
     * reservation is the actual security boundary, and (b) operators
     * deploying a plaintext broker have already accepted that the wire
     * is observable. */
    broker->next_auto_id = 1;
#ifdef ENABLE_MQTT_TLS
    {
        WC_RNG rng;
        if (wc_InitRng(&rng) == 0) {
            word32 seed = 0;
            if (wc_RNG_GenerateBlock(&rng, (byte*)&seed, sizeof(seed)) == 0
                    && seed != 0) {
                broker->next_auto_id = seed;
            }
            wc_FreeRng(&rng);
        }
    }
#endif

#if defined(WOLFMQTT_WOLFIP)
    if (broker->net.ctx == &broker_wolfip_ctx) {
        broker_wolfip_log = broker;
    }
#endif
#if !defined(WOLFMQTT_WOLFIP) && !defined(WOLFMQTT_BROKER_CUSTOM_NET)
    /* For the default POSIX backend, the net callbacks expect ctx to be a
     * MqttBroker* for logging via WBLOG_*. If no context was provided,
     * default to using this broker instance to avoid NULL-dereference. */
    if (broker->net.ctx == NULL) {
        broker->net.ctx = broker;
    }
#endif

    return MQTT_CODE_SUCCESS;
}

/* An accept callback returns MQTT_CODE_CONTINUE or MQTT_CODE_ERROR_TIMEOUT
 * when no connection is pending; any other negative result means the
 * listener itself has failed. */
static int BrokerAccept_IsFailure(int rc)
{
    return (rc < 0 && rc != MQTT_CODE_CONTINUE &&
            rc != MQTT_CODE_ERROR_TIMEOUT) ? 1 : 0;
}

int MqttBroker_Step(MqttBroker* broker)
{
    int activity = 0;
    int rc;
    int accept_rc = MQTT_CODE_SUCCESS;

    if (broker == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (!broker->running) {
        return MQTT_CODE_SUCCESS;
    }

    /* Orphan expiry sweep, rate-limited to once per second. */
    {
        WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
        if (now < broker->orphan_last_expire_check ||
                (now - broker->orphan_last_expire_check) >= 1) {
#ifdef WOLFMQTT_STATIC_MEMORY
            BrokerStaticOrphan_Sweep(broker, now);
#else
            BrokerOrphan_ExpireSweep(broker);
#endif
            broker->orphan_last_expire_check = now;
        }
    }

    /* 1. Try to accept new connections (non-blocking) */

    /* Plain (non-TLS) listener */
    if (broker->listen_sock != BROKER_SOCKET_INVALID) {
        BROKER_SOCKET_T new_sock = BROKER_SOCKET_INVALID;
        rc = broker->net.accept(broker->net.ctx, broker->listen_sock,
            &new_sock);
        if (BrokerAccept_IsFailure(rc)) {
            WBLOG_ERR(broker, "broker: accept failed (plain) rc=%d", rc);
            accept_rc = rc;
        }
        if (rc == MQTT_CODE_SUCCESS && new_sock != BROKER_SOCKET_INVALID) {
        #ifdef WOLFMQTT_POSIX_SOCKET
            /* Reject socket if >= FD_SETSIZE (would overflow fd_set) */
            if (new_sock >= FD_SETSIZE) {
                WBLOG_ERR(broker,
                    "broker: accept sock=%d rejected (>= FD_SETSIZE)",
                    (int)new_sock);
                broker->net.close(broker->net.ctx, new_sock);
            }
            else
        #endif
            {
                WBLOG_INFO(broker, "broker: accept sock=%d (plain)",
                    (int)new_sock);
                if (BrokerClient_Add(broker, new_sock, 0) == NULL) {
                    WBLOG_ERR(broker,
                        "broker: accept sock=%d rejected (alloc)",
                        (int)new_sock);
                    broker->net.close(broker->net.ctx, new_sock);
                }
                activity = 1;
            }
        }
    }

#ifdef ENABLE_MQTT_TLS
    /* TLS listener */
    if (broker->listen_sock_tls != BROKER_SOCKET_INVALID) {
        BROKER_SOCKET_T new_sock = BROKER_SOCKET_INVALID;
        rc = broker->net.accept(broker->net.ctx, broker->listen_sock_tls,
            &new_sock);
        if (BrokerAccept_IsFailure(rc)) {
            WBLOG_ERR(broker, "broker: accept failed (TLS) rc=%d", rc);
            accept_rc = rc;
        }
        if (rc == MQTT_CODE_SUCCESS && new_sock != BROKER_SOCKET_INVALID) {
        #ifdef WOLFMQTT_POSIX_SOCKET
            /* Reject socket if >= FD_SETSIZE (would overflow fd_set) */
            if (new_sock >= FD_SETSIZE) {
                WBLOG_ERR(broker,
                    "broker: accept sock=%d rejected (>= FD_SETSIZE)",
                    (int)new_sock);
                broker->net.close(broker->net.ctx, new_sock);
            }
            else
        #endif
            {
                WBLOG_INFO(broker, "broker: accept sock=%d (TLS)",
                    (int)new_sock);
                if (BrokerClient_Add(broker, new_sock, 1) == NULL) {
                    WBLOG_ERR(broker,
                        "broker: accept sock=%d rejected (alloc)",
                        (int)new_sock);
                    broker->net.close(broker->net.ctx, new_sock);
                }
                activity = 1;
            }
        }
    }
#endif /* ENABLE_MQTT_TLS */

#ifdef ENABLE_MQTT_WEBSOCKET
    /* 1b. Service WebSocket connections (non-blocking).
     * lws_service() uses poll/epoll internally and may block even with
     * timeout=0 when connections are active.  Cancel the service first
     * to force the internal poll to return immediately. */
    if (broker->ws_ctx != NULL) {
        lws_cancel_service(broker->ws_ctx);
        lws_service(broker->ws_ctx, 0);
    }
#endif

    /* 2. Process each client */
#ifdef WOLFMQTT_STATIC_MEMORY
    {
        int i;
        for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
            BrokerClient* bc = &broker->clients[i];
            if (!bc->in_use) {
                continue;
            }
            if (BrokerStaticClient_ClosePending(bc)) {
                BrokerClient_AbnormalClose(broker, bc);
                continue;
            }
            rc = BrokerClient_Process(broker, bc);
            if (rc > 0) {
                activity = 1;
            }
            if (bc->in_use && BrokerStaticClient_ClosePending(bc)) {
                /* Static orphan drain can detect a short write while called
                 * from a packet handler. Defer the full abnormal-close path
                 * until that handler returned so it cannot retain bc state. */
                BrokerClient_AbnormalClose(broker, bc);
                continue;
            }
            if (bc->in_use && bc->connected) {
                /* Resume a static orphan drain that was deferred by a
                 * nonblocking write. The carrier remains until its queue is
                 * fully sent, while the live client owns the socket. */
                BrokerStaticOrphan_Drain(broker, bc);
                /* Then deliveries waiting for the in-flight window, which
                 * a PUBACK or PUBCOMP may have opened. */
                BrokerStaticLive_Drain(broker, bc);
            }
        }
    }
#else
    {
        BrokerClient* bc = broker->clients;
        while (bc) {
            BrokerClient* next = bc->next;
            rc = BrokerClient_Process(broker, bc);
            if (rc > 0) {
                activity = 1;
            }
            /* BrokerClient_Process may remove another client (e.g. client ID
             * takeover), which could free the node that next points to.
             * Validate next is still in the linked list before dereferencing */
            if (next != NULL) {
                BrokerClient* v = broker->clients;
                while (v != NULL && v != next) {
                    v = v->next;
                }
                if (v == NULL) {
                    break; /* next was freed; remaining clients handled next step */
                }
            }
            bc = next;
        }
    }
#endif

    /* 3. Process pending wills (v5 Will Delay Interval) */
    if (BrokerPendingWill_Process(broker) > 0) {
        activity = 1;
    }

    /* Report a failed listener only after this step has serviced the
     * connected clients. */
    if (accept_rc != MQTT_CODE_SUCCESS) {
        return accept_rc;
    }
    return activity ? MQTT_CODE_SUCCESS : MQTT_CODE_CONTINUE;
}

static void BrokerStart_Cleanup(MqttBroker* broker)
{
#ifdef ENABLE_MQTT_WEBSOCKET
    BrokerWs_Free(broker);
#endif
    if (broker->listen_sock != BROKER_SOCKET_INVALID) {
        broker->net.close(broker->net.ctx, broker->listen_sock);
        broker->listen_sock = BROKER_SOCKET_INVALID;
    }
#ifdef ENABLE_MQTT_TLS
    if (broker->listen_sock_tls != BROKER_SOCKET_INVALID) {
        broker->net.close(broker->net.ctx, broker->listen_sock_tls);
        broker->listen_sock_tls = BROKER_SOCKET_INVALID;
    }
  #if !defined(WOLFMQTT_BROKER_CUSTOM_NET)
    if (broker->tls_ctx != NULL && broker->tls_ctx_owned) {
        BrokerTls_Free(broker);
        broker->tls_ctx_owned = 0;
    }
  #endif
#endif
}

int MqttBroker_Start(MqttBroker* broker)
{
    int rc;

    if (broker == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

#ifdef WOLFMQTT_BROKER_AUTH
    if (broker->auth_user || broker->auth_pass) {
        /* Username and password are a credential pair: configuring only one
         * silently downgrades to single-factor auth, because the unconfigured
         * side is never checked and any client-supplied value for it is
         * accepted. Reject the partial config at startup so the operator sees
         * the mistake instead of shipping a bypassable broker. */
        if (broker->auth_user == NULL || broker->auth_pass == NULL) {
            WBLOG_ERR(broker,
                "broker: auth requires both auth_user and auth_pass "
                "(user=%s pass=%s)",
                broker->auth_user ? "set" : "(null)",
                broker->auth_pass ? "set" : "(null)");
            return MQTT_CODE_ERROR_BAD_ARG;
        }
        /* Reject configured credentials that would be silently rejected
         * by BrokerStrCompare's cmp_len guard. Catching this at startup
         * avoids a confusing state where every client auth fails. */
        if (XSTRLEN(broker->auth_user) >= BROKER_MAX_USERNAME_LEN) {
            WBLOG_ERR(broker,
                "broker: auth_user length %u >= BROKER_MAX_USERNAME_LEN (%d)",
                (unsigned)XSTRLEN(broker->auth_user),
                BROKER_MAX_USERNAME_LEN);
            return MQTT_CODE_ERROR_BAD_ARG;
        }
        if (XSTRLEN(broker->auth_pass) >= BROKER_MAX_PASSWORD_LEN) {
            WBLOG_ERR(broker,
                "broker: auth_pass length %u >= BROKER_MAX_PASSWORD_LEN (%d)",
                (unsigned)XSTRLEN(broker->auth_pass),
                BROKER_MAX_PASSWORD_LEN);
            return MQTT_CODE_ERROR_BAD_ARG;
        }
        WBLOG_INFO(broker, "broker: auth enabled (user+password) user=%s",
            broker->auth_user);
    #ifdef ENABLE_MQTT_TLS
    #ifndef WOLFMQTT_BROKER_NO_INSECURE
        if (broker->use_tls && broker->port != broker->port_tls) {
            WBLOG_ERR(broker,
                "broker: WARNING: auth credentials exposed on plaintext "
                "port %d. Rebuild with ./configure --disable-broker-insecure "
                "for TLS-only",
                broker->port);
        }
    #endif
    #endif
    }
#endif

#ifdef ENABLE_MQTT_WEBSOCKET
    /* The WSS server certificate and key are a pair: with only one set, the
     * WebSocket listener would silently run in plaintext and ignore it. */
    if (broker->use_websocket &&
            ((broker->ws_tls_cert == NULL) != (broker->ws_tls_key == NULL))) {
        WBLOG_ERR(broker, "broker: ws_tls_cert and ws_tls_key must be set "
            "together");
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    /* A WSS client CA without the server cert and key would silently run a
     * plaintext WebSocket listener with no client authentication. */
    if (broker->use_websocket && broker->ws_tls_ca != NULL &&
            broker->ws_tls_cert == NULL) {
        WBLOG_ERR(broker, "broker: ws_tls_ca requires ws_tls_cert and "
            "ws_tls_key");
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#endif

#if defined(ENABLE_MQTT_WEBSOCKET) && \
    defined(WOLFMQTT_BROKER_NO_INSECURE)
    /* TLS-only builds require WSS when WebSocket support is enabled. */
    if (broker->use_websocket && broker->ws_tls_cert == NULL) {
        WBLOG_ERR(broker, "broker: plaintext WebSocket listener refused in "
            "TLS-only build (WOLFMQTT_BROKER_NO_INSECURE); set ws_tls_cert "
            "for WSS");
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#endif

#ifdef WOLFMQTT_BROKER_PERSIST
    /* Restore persisted state (orphan subs, retained messages) before
     * opening the listen sockets so reconnecting clients see the
     * resumed session immediately. No-op when no hooks are installed.
     * A nonzero result means the backing store is unhealthy, so refuse to
     * start rather than come up with silently incomplete state. */
    rc = BrokerPersist_Restore(broker);
    if (rc != MQTT_CODE_SUCCESS) {
        WBLOG_ERR(broker, "broker: persistence restore failed rc=%d", rc);
        return rc;
    }
#endif

#ifdef ENABLE_MQTT_TLS
    /* Initialize TLS context if TLS is enabled */
    if (broker->use_tls) {
    #if !defined(WOLFMQTT_BROKER_CUSTOM_NET)
        rc = BrokerTls_Init(broker);
        if (rc != MQTT_CODE_SUCCESS) {
            WBLOG_ERR(broker, "broker: TLS init failed rc=%d", rc);
            return rc;
        }
    #else
        if (broker->tls_ctx == NULL) {
            WBLOG_ERR(broker, "broker: TLS ctx must be set before start");
            return MQTT_CODE_ERROR_BAD_ARG;
        }
    #endif
    }

    /* Start plain (non-TLS) listener */
  #ifndef WOLFMQTT_BROKER_NO_INSECURE
    if (!broker->use_tls || broker->port != broker->port_tls) {
        rc = broker->net.listen(broker->net.ctx, &broker->listen_sock,
            broker->port, BROKER_LISTEN_BACKLOG);
        if (rc != MQTT_CODE_SUCCESS) {
            WBLOG_ERR(broker, "broker: listen (plain) failed rc=%d", rc);
            goto startup_cleanup;
        }
        WBLOG_INFO(broker, "broker: listening on port %d (plain)",
            broker->port);
    }
    else if (broker->use_tls && broker->port == broker->port_tls) {
        WBLOG_INFO(broker,
            "broker: plain port == TLS port (%d), TLS-only mode",
            broker->port_tls);
    }
  #endif /* !WOLFMQTT_BROKER_NO_INSECURE */

    /* Start TLS listener */
    if (broker->use_tls) {
        rc = broker->net.listen(broker->net.ctx, &broker->listen_sock_tls,
            broker->port_tls, BROKER_LISTEN_BACKLOG);
        if (rc != MQTT_CODE_SUCCESS) {
            WBLOG_ERR(broker, "broker: listen (TLS) failed rc=%d", rc);
            goto startup_cleanup;
        }
        WBLOG_INFO(broker, "broker: listening on port %d (TLS)",
            broker->port_tls);
    }
#else
    /* No TLS support compiled in: plain listener only */
    rc = broker->net.listen(broker->net.ctx, &broker->listen_sock,
        broker->port, BROKER_LISTEN_BACKLOG);
    if (rc != MQTT_CODE_SUCCESS) {
        WBLOG_ERR(broker, "broker: listen failed rc=%d", rc);
        goto startup_cleanup;
    }
    WBLOG_INFO(broker, "broker: listening on port %d (no TLS)", broker->port);
#endif

    /* Ensure at least one listener is active */
    if (broker->listen_sock == BROKER_SOCKET_INVALID
#ifdef ENABLE_MQTT_TLS
        && broker->listen_sock_tls == BROKER_SOCKET_INVALID
#endif
    ) {
        WBLOG_ERR(broker, "broker: no listeners configured");
        rc = MQTT_CODE_ERROR_BAD_ARG;
        goto startup_cleanup;
    }

#ifdef ENABLE_MQTT_WEBSOCKET
    if (broker->use_websocket) {
        rc = BrokerWs_Init(broker);
        if (rc != MQTT_CODE_SUCCESS) {
            WBLOG_ERR(broker, "broker: WebSocket init failed rc=%d", rc);
            goto startup_cleanup;
        }
    }
#endif

    /* New listeners start with no accept failure reported. */
    broker->accept_log_err = 0;
    broker->accept_log_err_tls = 0;
    broker->running = 1;
    return MQTT_CODE_SUCCESS;

startup_cleanup:
    BrokerStart_Cleanup(broker);
    return rc;
}

int MqttBroker_Run(MqttBroker* broker)
{
    int rc;

    rc = MqttBroker_Start(broker);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }

    while (broker->running) {
        rc = MqttBroker_Step(broker);
        if (rc == MQTT_CODE_CONTINUE) {
            /* Idle - sleep briefly to avoid busy-waiting */
            BROKER_SLEEP_MS(10);
        }
        else if (rc < 0) {
            break;
        }
    }

    /* Propagate a fatal step error; a clean stop leaves rc idle or success. */
    if (rc == MQTT_CODE_CONTINUE || rc > 0) {
        rc = MQTT_CODE_SUCCESS;
    }
    return rc;
}

int MqttBroker_Stop(MqttBroker* broker)
{
    if (broker == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    broker->running = 0;
    return MQTT_CODE_SUCCESS;
}

static void BrokerSubs_FreeAll(MqttBroker* broker)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(broker->subs, sizeof(broker->subs));
#else
    while (broker->subs != NULL) {
        BrokerSub* next = broker->subs->next;
        if (broker->subs->filter != NULL) {
            BROKER_FORCE_ZERO(broker->subs->filter,
                XSTRLEN(broker->subs->filter) + 1);
            WOLFMQTT_FREE(broker->subs->filter);
        }
        if (broker->subs->client_id != NULL) {
            BROKER_FORCE_ZERO(broker->subs->client_id,
                XSTRLEN(broker->subs->client_id) + 1);
            WOLFMQTT_FREE(broker->subs->client_id);
        }
        WOLFMQTT_FREE(broker->subs);
        broker->subs_gen++;
        broker->subs = next;
    }
#endif
}

#ifdef WOLFMQTT_BROKER_PERSIST
/* BrokerPersist_Restore is called on an empty broker before its first start. */
WOLFMQTT_LOCAL void BrokerPersist_RestoreRollback(MqttBroker* broker)
{
    if (broker == NULL) {
        return;
    }
    BrokerSubs_FreeAll(broker);
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(broker->static_orphans, sizeof(broker->static_orphans));
#else
    BrokerOrphan_FreeAll(broker);
#endif
#ifdef WOLFMQTT_BROKER_RETAINED
    BrokerRetained_FreeAll(broker);
#endif
    broker->next_packet_id = 1;
}
#endif

int MqttBroker_Free(MqttBroker* broker)
{
#if !defined(WOLFMQTT_STATIC_MEMORY) && defined(WOLFMQTT_BROKER_PERSIST)
    BrokerClient* bc;
#endif

    if (broker == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    broker->running = 0;
#if defined(WOLFMQTT_WOLFIP)
    if (broker_wolfip_log == broker) {
        broker_wolfip_log = NULL;
    }
#endif

    /* Disconnect and free all clients and subscriptions */
#ifdef WOLFMQTT_STATIC_MEMORY
    {
        int i;
        for (i = 0; i < BROKER_MAX_CLIENTS; i++) {
            if (broker->clients[i].in_use) {
#ifdef WOLFMQTT_BROKER_PERSIST
                BrokerClient* bc = &broker->clients[i];
                BrokerStaticOrphanSession* orphan =
                    BrokerStaticOrphan_Find(broker, bc->client_id);
                if (orphan != NULL && bc->session_established &&
                        bc->session_expiry_sec != 0 &&
                        BROKER_STR_VALID(bc->client_id)) {
                    /* Graceful broker shutdown closes the network
                     * connection, so finite Session Expiry starts now
                     * (MQTT 5.0 section 3.1.2.11.2). */
                    orphan->orphan_since = WOLFMQTT_BROKER_GET_TIME_S();
                    (void)BrokerPersist_PutOrphanSession(broker,
                        bc->client_id, bc->protocol_level,
                        bc->session_expiry_sec, orphan->orphan_since);
                }
#endif
                BrokerSubs_RemoveClient(broker, &broker->clients[i]);
                BrokerClient_Free(&broker->clients[i]);
            }
        }
    }
#else
    while (broker->clients) {
#ifdef WOLFMQTT_BROKER_PERSIST
        bc = broker->clients;
        if (bc->session_established && bc->session_expiry_sec != 0 &&
                BROKER_STR_VALID(bc->client_id)) {
            /* Graceful broker shutdown closes the network connection, so
             * finite Session Expiry starts now (MQTT 5.0 section
             * 3.1.2.11.2), as in the static-memory branch above. */
            (void)BrokerPersist_PutOrphanSession(broker, bc->client_id,
                bc->protocol_level, bc->session_expiry_sec,
                WOLFMQTT_BROKER_GET_TIME_S());
        }
#endif
        BrokerSubs_RemoveClient(broker, broker->clients);
        BrokerClient_Remove(broker, broker->clients);
    }
#endif
    /* Free any orphaned subs (e.g. from clean_session=0 clients). */
    BrokerSubs_FreeAll(broker);

    /* Clean up pending wills and retained messages */
    BrokerPendingWill_FreeAll(broker);
    BrokerRetained_FreeAll(broker);
#ifdef WOLFMQTT_STATIC_MEMORY
    BROKER_FORCE_ZERO(broker->static_orphans, sizeof(broker->static_orphans));
#else
    BrokerOrphan_FreeAll(broker);
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
    broker->persist_restored = 0;
    broker->persist = NULL;
#endif

#ifdef ENABLE_MQTT_TLS
    if (broker->tls_ctx != NULL) {
    #if !defined(WOLFMQTT_BROKER_CUSTOM_NET)
        if (broker->tls_ctx_owned) {
            /* Context was created by BrokerTls_Init: full cleanup */
            BrokerTls_Free(broker);
        }
        else
    #endif
        {
            /* Application-provided TLS context: free ctx but skip
             * wolfSSL_Cleanup() since wolfSSL may be shared */
            wolfSSL_CTX_free(broker->tls_ctx);
            broker->tls_ctx = NULL;
        }
    }
#endif

    /* Close listen sockets */
#ifdef ENABLE_MQTT_WEBSOCKET
    BrokerWs_Free(broker);
#endif

    if (broker->listen_sock != BROKER_SOCKET_INVALID) {
        broker->net.close(broker->net.ctx, broker->listen_sock);
        broker->listen_sock = BROKER_SOCKET_INVALID;
    }
#ifdef ENABLE_MQTT_TLS
    if (broker->listen_sock_tls != BROKER_SOCKET_INVALID) {
        broker->net.close(broker->net.ctx, broker->listen_sock_tls);
        broker->listen_sock_tls = BROKER_SOCKET_INVALID;
    }
#endif

#if defined(WOLFMQTT_BROKER_PERSIST) && \
    defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT)
    /* Zero the cached AES key on teardown. ForceZero so the compiler
     * cannot elide the wipe (plain XMEMSET on a value that becomes
     * dead-on-return is at the compiler's discretion). Unconditional: a
     * failed/partial derive_key can leave bytes without setting the flag. */
    BROKER_FORCE_ZERO(broker->persist_key_cache,
        sizeof(broker->persist_key_cache));
    broker->persist_key_loaded = 0;
#endif
#ifdef WOLFMQTT_V5
    if (broker->props_ref) {
        broker->props_ref = 0;
        if (MqttProps_ShutDown() != MQTT_CODE_SUCCESS) {
            return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_SYSTEM);
        }
    }
#endif

    return MQTT_CODE_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* CLI wrapper                                                                 */
/* -------------------------------------------------------------------------- */
static void BrokerUsage(const char* prog)
{
    (void)prog; /* Suppress unused parameter warning */
    PRINTF("usage: %s [-p port] [-v level]"
#ifdef WOLFMQTT_BROKER_AUTH
           " [-u user] [-P pass]"
#endif
#ifdef ENABLE_MQTT_TLS
           " [-t] [-s port] [-V ver] [-c cert] [-K key] [-A ca]"
#endif
#ifdef ENABLE_MQTT_WEBSOCKET
           " [-w port] [-wc cert] [-wK key] [-wA ca]"
#endif
           , prog);
    PRINTF("  -p <port>   Plain port (default: %d)", MQTT_DEFAULT_PORT);
    PRINTF("  -v <level>  Log level: 1=error, 2=info (default), 3=debug");
#ifdef ENABLE_MQTT_TLS
    PRINTF("  -t          Enable TLS support");
    PRINTF("  -s <port>   TLS port (default: %d)", MQTT_SECURE_PORT);
    PRINTF("  -V <ver>    TLS version: 12=TLS 1.2, 13=TLS 1.3 (default: auto)");
    PRINTF("  -c <file>   Server certificate file (PEM)");
    PRINTF("  -K <file>   Server private key file (PEM)");
    PRINTF("  -A <file>   CA certificate for mutual TLS (PEM)");
#endif
#ifdef ENABLE_MQTT_WEBSOCKET
    PRINTF("  -w <port>   WebSocket listen port (enables WebSocket)");
    PRINTF("  -wc <file>  WSS server certificate file (PEM, enables WSS)");
    PRINTF("  -wK <file>  WSS server private key file (PEM)");
    PRINTF("  -wA <file>  CA certificate for WSS mutual TLS (PEM)");
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
    PRINTF("  -D <dir>    Persistent storage directory (enables persistence)");
#endif
    PRINTF("Features:"
#ifdef WOLFMQTT_BROKER_RETAINED
           " retained"
#endif
#ifdef WOLFMQTT_BROKER_WILL
           " will"
#endif
#ifdef WOLFMQTT_BROKER_WILDCARDS
           " wildcards"
#endif
#ifdef WOLFMQTT_BROKER_AUTH
           " auth"
#endif
#ifdef WOLFMQTT_BROKER_INSECURE
           " insecure"
#endif
#ifdef ENABLE_MQTT_TLS
           " tls"
#endif
#ifdef ENABLE_MQTT_WEBSOCKET
           " websocket"
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
           " persist"
#endif
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
           " persist-encrypt"
#endif
#if defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT) && \
    defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY)
           " persist-encrypt-dev-key"
#endif
#ifdef WOLFMQTT_STATIC_MEMORY
           " static-memory"
#endif
           );
}

#if !defined(WOLFMQTT_WOLFIP) && !defined(WOLFMQTT_BROKER_CUSTOM_NET) && \
    !defined(NO_MAIN_DRIVER)
#include <signal.h>
static volatile sig_atomic_t g_broker_shutdown = 0;
static void broker_signal_handler(int signo)
{
    (void)signo;
    g_broker_shutdown = 1;
}
#endif

#if defined(WOLFMQTT_BROKER_PERSIST) && \
    defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT) && \
    defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY)
/* Development-only derive_key hook. Returns a fixed 32-byte key so the
 * CLI can exercise the AES-GCM persistence round-trip without external
 * key management. Real deployments override this via
 * MqttBroker_SetPersistHooks before MqttBroker_Start. Compile-time
 * gated so the fixed-pattern key generator is not linked into a
 * production binary (where flipping a runtime flag would otherwise
 * substitute trivially-recoverable keys for real ones). */
static int wolfmqtt_broker_dev_derive_key(void* ctx, byte* out_key,
    word32 key_len)
{
    word32 i;
    (void)ctx;
    if (out_key == NULL || key_len < 32) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    /* Fixed pattern. Operators must replace this with a real key
     * derivation before relying on confidentiality. */
    for (i = 0; i < key_len; i++) {
        out_key[i] = (byte)(0xA0 + (i & 0x0F));
    }
    return 0;
}
#endif

#ifdef WOLFMQTT_BROKER_AUTH
/* Copy a CLI -P password into broker-owned storage and wipe the source argv
 * slot so the plaintext leaves /proc/<pid>/cmdline. The destination is cleared
 * first so no residue from a previous -P (or a rejected too-long value)
 * survives. Exposed as WOLFMQTT_LOCAL for unit tests. */
WOLFMQTT_LOCAL int wolfmqtt_broker_set_auth_pass(MqttBroker* broker,
    char* pass_arg, char* auth_pass_buf, word32 auth_pass_buf_sz)
{
    word32 pass_len;

    if (broker == NULL || pass_arg == NULL || auth_pass_buf == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    pass_len = (word32)XSTRLEN(pass_arg);

    /* Clear any residue from a previous -P before copying or rejecting. */
    BROKER_FORCE_ZERO(auth_pass_buf, auth_pass_buf_sz);

    if (pass_len >= auth_pass_buf_sz) {
        PRINTF("broker: -P password too long (max %d)",
            (int)auth_pass_buf_sz - 1);
        BROKER_FORCE_ZERO(pass_arg, pass_len);
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    XMEMCPY(auth_pass_buf, pass_arg, pass_len);
    auth_pass_buf[pass_len] = '\0';
    broker->auth_pass = auth_pass_buf;
    BROKER_FORCE_ZERO(pass_arg, pass_len);
    return MQTT_CODE_SUCCESS;
}

/* Wipe the stack copy of the CLI password on every exit path (including the
 * early error returns) so the plaintext does not outlive the call. Matters for
 * NO_MAIN_DRIVER builds that reuse the stack frame across invocations. No-op
 * when broker auth is disabled. */
#define BROKER_WIPE_AUTH_PASS() \
    BROKER_FORCE_ZERO(auth_pass_buf, sizeof(auth_pass_buf))
#else
#define BROKER_WIPE_AUTH_PASS() do {} while (0)
#endif

int wolfmqtt_broker(int argc, char** argv)
{
    int rc;
    MqttBroker broker;
    MqttBrokerNet net;
    int i;
#ifdef WOLFMQTT_BROKER_AUTH
    char auth_pass_buf[BROKER_MAX_PASSWORD_LEN] = {0};
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
    MqttBrokerPersistHooks persist_hooks;
    const char* persist_dir = NULL;
    int persist_initialized = 0;
    #if defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT) && \
        defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY)
    /* Encrypt-key source. NULL = unset (broker refuses to start when
     * encrypt is enabled and persist_dir is given). "dev" = use the
     * hard-coded dev key for CI/smoke tests. Only declared when the
     * dev-key generator is compiled in - the -E option has no other
     * recognized value. */
    const char* encrypt_key_source = NULL;
    #endif
#endif

    /* Set stdout to unbuffered for immediate output */
#ifndef WOLFMQTT_NO_STDIO
    setvbuf(stdout, NULL, _IONBF, 0);
#endif

#if defined(WOLFMQTT_WOLFIP)
    XMEMSET(&net, 0, sizeof(net));
    PRINTF("broker: use MqttBrokerNet_wolfIP_Init() for wolfIP");
    return MQTT_CODE_ERROR_BAD_ARG;
#elif !defined(WOLFMQTT_BROKER_CUSTOM_NET)
    rc = MqttBrokerNet_Init(&net);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }
#else
    XMEMSET(&net, 0, sizeof(net));
    PRINTF("broker: custom net requires callbacks to be set");
    return MQTT_CODE_ERROR_BAD_ARG;
#endif

    rc = MqttBroker_Init(&broker, &net);
    if (rc != MQTT_CODE_SUCCESS) {
        return rc;
    }

    /* Parse command line arguments */
    for (i = 1; i < argc; i++) {
        if (XSTRCMP(argv[i], "-p") == 0 && i + 1 < argc) {
            broker.port = (word16)XATOI(argv[++i]);
        }
        else if (XSTRCMP(argv[i], "-v") == 0 && i + 1 < argc) {
            broker.log_level = (byte)XATOI(argv[++i]);
        }
#ifdef WOLFMQTT_BROKER_AUTH
        else if (XSTRCMP(argv[i], "-u") == 0 && i + 1 < argc) {
            broker.auth_user = argv[++i];
        }
        else if (XSTRCMP(argv[i], "-P") == 0 && i + 1 < argc) {
            rc = wolfmqtt_broker_set_auth_pass(&broker, argv[++i],
                auth_pass_buf, (word32)sizeof(auth_pass_buf));
            if (rc != MQTT_CODE_SUCCESS) {
                (void)MqttBroker_Free(&broker);
                return rc;
            }
        }
#endif
#ifdef ENABLE_MQTT_TLS
        else if (XSTRCMP(argv[i], "-t") == 0) {
            broker.use_tls = 1;
        }
        else if (XSTRCMP(argv[i], "-s") == 0 && i + 1 < argc) {
            broker.port_tls = (word16)XATOI(argv[++i]);
        }
        else if (XSTRCMP(argv[i], "-V") == 0 && i + 1 < argc) {
            broker.tls_version = (byte)XATOI(argv[++i]);
        }
        else if (XSTRCMP(argv[i], "-c") == 0 && i + 1 < argc) {
            broker.tls_cert = argv[++i];
        }
        else if (XSTRCMP(argv[i], "-K") == 0 && i + 1 < argc) {
            broker.tls_key = argv[++i];
        }
        else if (XSTRCMP(argv[i], "-A") == 0 && i + 1 < argc) {
            broker.tls_ca = argv[++i];
        }
#endif
#ifdef ENABLE_MQTT_WEBSOCKET
        else if (XSTRCMP(argv[i], "-w") == 0 && i + 1 < argc) {
            broker.ws_port = (word16)XATOI(argv[++i]);
            broker.use_websocket = 1;
        }
        else if (XSTRCMP(argv[i], "-wc") == 0 && i + 1 < argc) {
            broker.ws_tls_cert = argv[++i];
        }
        else if (XSTRCMP(argv[i], "-wK") == 0 && i + 1 < argc) {
            broker.ws_tls_key = argv[++i];
        }
        else if (XSTRCMP(argv[i], "-wA") == 0 && i + 1 < argc) {
            broker.ws_tls_ca = argv[++i];
        }
#endif
#ifdef WOLFMQTT_BROKER_PERSIST
        else if (XSTRCMP(argv[i], "-D") == 0 && i + 1 < argc) {
            persist_dir = argv[++i];
        }
    #if defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT) && \
        defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY)
        else if (XSTRCMP(argv[i], "-E") == 0 && i + 1 < argc) {
            /* Encrypt key source. Only "dev" is recognized: install the
             * hard-coded development key (NOT for production - the key
             * is a fixed pattern in the binary, trivially recoverable).
             * Production embedders should install their own derive_key
             * hook via MqttBroker_SetPersistHooks and skip this CLI.
             * The -E flag and the dev key generator are both compile-
             * gated by WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY. */
            encrypt_key_source = argv[++i];
        }
    #endif
#endif
        else if (XSTRCMP(argv[i], "-h") == 0) {
            BrokerUsage(argv[0]);
            (void)MqttBroker_Free(&broker);
            BROKER_WIPE_AUTH_PASS();
            return 0;
        }
        else {
            BrokerUsage(argv[0]);
            (void)MqttBroker_Free(&broker);
            BROKER_WIPE_AUTH_PASS();
            return MQTT_CODE_ERROR_BAD_ARG;
        }
    }

#ifdef WOLFMQTT_BROKER_PERSIST
    /* If -D was passed, enable the default POSIX persistence backend
     * rooted at that directory. Absent the flag, persist hooks remain
     * uninstalled and the broker behaves like a build without
     * WOLFMQTT_BROKER_PERSIST. */
    if (persist_dir != NULL) {
    #ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
        #ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY
        /* This build enables AES-GCM at rest. Refuse to start unless
         * the operator explicitly opted in to a key source. The only
         * built-in option from this CLI is "-E dev" (development key).
         * Embedders providing real key management install derive_key
         * via MqttBroker_SetPersistHooks and don't reach this code. */
        if (encrypt_key_source == NULL) {
            PRINTF("broker: ERROR persist+encrypt build needs -E <source> "
                "(only \"dev\" is recognized; production deployments "
                "must install MqttBrokerPersistHooks.derive_key)");
            (void)MqttBroker_Free(&broker);
            BROKER_WIPE_AUTH_PASS();
            return MQTT_CODE_ERROR_BAD_ARG;
        }
        if (XSTRCMP(encrypt_key_source, "dev") != 0) {
            PRINTF("broker: ERROR unknown -E source \"%s\" "
                "(only \"dev\" is recognized)", encrypt_key_source);
            (void)MqttBroker_Free(&broker);
            BROKER_WIPE_AUTH_PASS();
            return MQTT_CODE_ERROR_BAD_ARG;
        }
        #else
        /* Encrypt is built in but the development key generator is not.
         * The CLI cannot install a real derive_key on the operator's
         * behalf - refuse explicitly so the failure mode is obvious. */
        PRINTF("broker: ERROR persist+encrypt build has no built-in key "
            "source (rebuild with --enable-broker-persist-encrypt-dev-key "
            "for testing, or install MqttBrokerPersistHooks.derive_key)");
        (void)MqttBroker_Free(&broker);
        BROKER_WIPE_AUTH_PASS();
        return MQTT_CODE_ERROR_BAD_ARG;
        #endif
    #endif
        rc = MqttBrokerNet_PersistPosix_Init(&persist_hooks, persist_dir);
        if (rc != 0) {
            PRINTF("broker: persist init failed dir=%s rc=%d",
                persist_dir, rc);
            /* The backend validates the store before use; a pre-created
             * directory inheriting a relaxed umask is the usual cause. */
            PRINTF("broker: hint - persist dir and its namespace "
                "subdirectories must be owned by this user, must not be "
                "group- or other-writable (mode 0700), and no path "
                "component may be a symlink");
            (void)MqttBroker_Free(&broker);
            BROKER_WIPE_AUTH_PASS();
            return rc;
        }
        persist_initialized = 1;
    #if defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT) && \
        defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY)
        /* Install the development-only derive_key hook. NOT for
         * production - the key is a fixed pattern in the binary and is
         * trivially recoverable by any adversary with read access. The
         * "DEV-KEY" log line below makes the choice obvious. */
        persist_hooks.derive_key = wolfmqtt_broker_dev_derive_key;
    #endif
        rc = MqttBroker_SetPersistHooks(&broker, &persist_hooks);
        if (rc != MQTT_CODE_SUCCESS) {
            PRINTF("broker: persist hook install failed rc=%d", rc);
            MqttBroker_Free(&broker);
            MqttBrokerNet_PersistPosix_Free(&persist_hooks);
            BROKER_WIPE_AUTH_PASS();
            return rc;
        }
        PRINTF("broker: persist enabled dir=%s%s", persist_dir,
        #if defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT) && \
            defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY)
            " (encrypted, DEV-KEY: NOT FOR PRODUCTION)"
        #elif defined(WOLFMQTT_BROKER_PERSIST_ENCRYPT)
            " (encrypted)"
        #else
            ""
        #endif
            );
    }
#endif

#if !defined(WOLFMQTT_WOLFIP) && !defined(WOLFMQTT_BROKER_CUSTOM_NET) && \
    !defined(NO_MAIN_DRIVER)
    /* Reset shutdown flag so this wrapper is reusable across multiple
     * invocations in the same process (tests, embedding). */
    g_broker_shutdown = 0;
    signal(SIGINT, broker_signal_handler);
    signal(SIGTERM, broker_signal_handler);
    /* Belt-and-suspenders for the SIGPIPE-on-peer-close path. The socket
     * layer already uses MSG_NOSIGNAL / SO_NOSIGPIPE per platform, but
     * ignore SIGPIPE process-wide too so any reused or custom net callback
     * cannot kill the broker on a write to a closed peer. */
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

    rc = MqttBroker_Start(&broker);
    if (rc == MQTT_CODE_SUCCESS) {
        while (broker.running && !g_broker_shutdown) {
            rc = MqttBroker_Step(&broker);
            if (rc == MQTT_CODE_CONTINUE) {
                BROKER_SLEEP_MS(10);
            }
            else if (rc < 0) {
                break;
            }
        }
        if (g_broker_shutdown) {
            PRINTF("broker: received shutdown signal, shutting down");
            MqttBroker_Stop(&broker);
            rc = MQTT_CODE_SUCCESS;
        }
    }
#else
    rc = MqttBroker_Run(&broker);
#endif

    MqttBroker_Free(&broker);

    /* Erase the broker-owned password copy before returning. */
    BROKER_WIPE_AUTH_PASS();

#ifdef WOLFMQTT_BROKER_PERSIST
    if (persist_initialized) {
        MqttBrokerNet_PersistPosix_Free(&persist_hooks);
    }
#endif

    return rc;
}
#undef BROKER_WIPE_AUTH_PASS

#ifndef NO_MAIN_DRIVER
int main(int argc, char** argv)
{
    return wolfmqtt_broker(argc, argv);
}
#endif

#else /* WOLFMQTT_BROKER */
#ifndef NO_MAIN_DRIVER
int main(int argc, char** argv)
{
    (void)argc;
    (void)argv;
    PRINTF("broker: not built (configure with --enable-broker)");
    return 0;
}
#endif
#endif /* WOLFMQTT_BROKER */
