/* mqtt_broker_persist.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfMQTT.
 *
 * wolfMQTT is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * wolfMQTT is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* Shadow-write helpers for the broker persistence layer. Every public
 * helper here is callable from src/mqtt_broker.c at the corresponding
 * state-change trigger point. Helpers no-op when broker->persist is
 * NULL, so the call sites do not need to guard.
 *
 * Record format on the wire (each kv_put/kv_get blob):
 *
 *   off  size   field
 *     0    4    magic       = "WMQB"
 *     4    2    schema_ver  = WOLFMQTT_BROKER_PERSIST_SCHEMA_VER (big endian)
 *     6    1    rec_kind    = namespace echo
 *     7    1    wrap_mode   = 0 plaintext, 1 AES-GCM
 *     8    4    body_len    (big endian)
 *    12   ...   body        (encoding depends on namespace and wrap_mode)
 *
 * The body encoding is intentionally simple: fixed-width header fields
 * first, variable-length strings/payloads last, lengths prefixed
 * big-endian. Forward compatibility is by schema-version bump + wipe.
 * wrap_mode is bound as AAD by the AES-GCM path so a tamper that
 * flips it (or flips rec_kind) fails the tag check. The AAD also carries
 * the namespace and exact storage key, so a ciphertext copied to another
 * key fails too. Stores written before the key was bound fail the META
 * tag check and go through the schema-mismatch path on the next start.
 *
 * The schema-mismatch path wipes every persisted record in dynamic memory
 * builds. WOLFMQTT_STATIC_MEMORY builds skip the wipe: they re-stamp META
 * and leave the stale records in place.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_broker.h"

#ifdef WOLFMQTT_BROKER_PERSIST

/* The broker has private static structs we need to inspect (BrokerSub,
 * BrokerRetainedMsg, BrokerOutPub). Pull them in by including the public
 * header which exposes the typedefs. mqtt_broker.c defines static
 * helpers we cannot reach from here, but we don't need them: the
 * persist layer takes already-snapshot data via its function arguments. */

/* Local mirror of the WBLOG_* macros from mqtt_broker.c. Both files
 * are linked into the same broker binary; sharing a header for the
 * macros would force every embedder of wolfmqtt to inherit them, so
 * keep them file-local. */
#ifdef WOLFMQTT_BROKER_NO_LOG
    #define WMQB_LOG_ERR(b, ...)   do { (void)(b); } while(0)
    #define WMQB_LOG_INFO(b, ...)  do { (void)(b); } while(0)
#else
    #define WMQB_LOG(b, level, ...) \
        do { if ((b)->log_level >= (level)) PRINTF(__VA_ARGS__); } while(0)
    #define WMQB_LOG_ERR(b, ...)   WMQB_LOG(b, BROKER_LOG_ERROR, __VA_ARGS__)
    #define WMQB_LOG_INFO(b, ...)  WMQB_LOG(b, BROKER_LOG_INFO, __VA_ARGS__)
#endif

/* Time abstraction. Mirrors the fallback in src/mqtt_broker.c so this
 * translation unit doesn't depend on a private header. Override via
 * user_settings.h same as the broker core does. */
#ifndef WOLFMQTT_BROKER_GET_TIME_S
    #if defined(WOLFMQTT_WOLFIP)
        #error "WOLFMQTT_WOLFIP requires WOLFMQTT_BROKER_GET_TIME_S to be defined"
    #else
        #include <time.h>
        #define WOLFMQTT_BROKER_GET_TIME_S() \
            ((WOLFMQTT_BROKER_TIME_T)time(NULL))
    #endif
#endif

#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    #include <wolfssl/wolfcrypt/aes.h>
    #include <wolfssl/wolfcrypt/random.h>
    #define WMQB_AES_KEY_LEN   32
    #define WMQB_GCM_NONCE_LEN 12
    #define WMQB_GCM_TAG_LEN   16
#endif

#define WMQB_HDR_LEN  12

/* SESSION body flags. Earlier static builds wrote v5 Session Expiry as
 * 0xFFFFFFFF and did not restore static Sessions. Mark records whose expiry
 * field is trustworthy, independent of the writer's memory mode. Unmarked
 * schema-v3 records are ambiguous and must be preserved, not deleted. */
#define WMQB_SESSION_FLAG_EXPIRY_VALID 0x01

/* Build's expected wrap_mode (byte 7 of every record header). Toggling
 * --enable-broker-persist-encrypt changes this value so a directory
 * written by the other build is rejected via the schema-mismatch path on
 * next startup (a wipe in dynamic memory builds only; see above). */
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    #define WMQB_WRAP_MODE WOLFMQTT_BROKER_PERSIST_WRAP_AES_GCM
#else
    #define WMQB_WRAP_MODE WOLFMQTT_BROKER_PERSIST_WRAP_PLAIN
#endif

/* Big-endian numeric writers (no host-byte-order dependency in the
 * stored bytes, so a record written on x86 can be read on any platform). */
static INLINE void wmqb_w_u16(byte* p, word16 v)
{
    p[0] = (byte)((v >> 8) & 0xFF);
    p[1] = (byte)(v & 0xFF);
}
static INLINE void wmqb_w_u32(byte* p, word32 v)
{
    p[0] = (byte)((v >> 24) & 0xFF);
    p[1] = (byte)((v >> 16) & 0xFF);
    p[2] = (byte)((v >> 8) & 0xFF);
    p[3] = (byte)(v & 0xFF);
}
static INLINE void wmqb_w_u64(byte* p, word64 v)
{
    p[0] = (byte)((v >> 56) & 0xFF);
    p[1] = (byte)((v >> 48) & 0xFF);
    p[2] = (byte)((v >> 40) & 0xFF);
    p[3] = (byte)((v >> 32) & 0xFF);
    p[4] = (byte)((v >> 24) & 0xFF);
    p[5] = (byte)((v >> 16) & 0xFF);
    p[6] = (byte)((v >> 8) & 0xFF);
    p[7] = (byte)(v & 0xFF);
}
static INLINE word16 wmqb_r_u16(const byte* p)
{
    return (word16)(((word16)p[0] << 8) | (word16)p[1]);
}
static INLINE word32 wmqb_r_u32(const byte* p)
{
    return ((word32)p[0] << 24) | ((word32)p[1] << 16) |
           ((word32)p[2] << 8) | (word32)p[3];
}
static INLINE word64 wmqb_r_u64(const byte* p)
{
    return ((word64)p[0] << 56) | ((word64)p[1] << 48) |
           ((word64)p[2] << 40) | ((word64)p[3] << 32) |
           ((word64)p[4] << 24) | ((word64)p[5] << 16) |
           ((word64)p[6] << 8) | (word64)p[7];
}

/* Write the 12-byte record header. Caller guarantees buf has room.
 * rec_kind is one of BROKER_PERSIST_NS_* and fits in a single byte
 * (values are all < 0x80 by design). */
static void wmqb_write_header(byte* buf, word16 rec_kind, word32 body_len)
{
    buf[0] = WOLFMQTT_BROKER_PERSIST_MAGIC0;
    buf[1] = WOLFMQTT_BROKER_PERSIST_MAGIC1;
    buf[2] = WOLFMQTT_BROKER_PERSIST_MAGIC2;
    buf[3] = WOLFMQTT_BROKER_PERSIST_MAGIC3;
    wmqb_w_u16(&buf[4], (word16)WOLFMQTT_BROKER_PERSIST_SCHEMA_VER);
    buf[6] = (byte)(rec_kind & 0xFF);
    buf[7] = (byte)WMQB_WRAP_MODE;
    wmqb_w_u32(&buf[8], body_len);
}

/* Validate header against this build's schema. Returns 0 on match,
 * negative on magic or version mismatch. Body length is returned via
 * out_body_len. */
static INLINE int wmqb_read_header(const byte* buf, word32 buf_len,
    word16 expect_kind, word32* out_body_len)
{
    word32 body_len;

    if (buf_len < WMQB_HDR_LEN) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (buf[0] != WOLFMQTT_BROKER_PERSIST_MAGIC0 ||
        buf[1] != WOLFMQTT_BROKER_PERSIST_MAGIC1 ||
        buf[2] != WOLFMQTT_BROKER_PERSIST_MAGIC2 ||
        buf[3] != WOLFMQTT_BROKER_PERSIST_MAGIC3) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (wmqb_r_u16(&buf[4]) !=
            (word16)WOLFMQTT_BROKER_PERSIST_SCHEMA_VER) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (buf[6] != (byte)(expect_kind & 0xFF)) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (buf[7] != (byte)WMQB_WRAP_MODE) {
        /* Build expected plaintext but found encrypted record, or
         * vice versa. Treat as schema mismatch so the caller wipes. */
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    /* Read body length into a local so the bounds check works whether
     * out_body_len is NULL or not. Callers that only validate the
     * header (kind/version) without inspecting body length pass NULL. */
    body_len = wmqb_r_u32(&buf[8]);
    if (body_len > (buf_len - WMQB_HDR_LEN)) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (out_body_len != NULL) {
        *out_body_len = body_len;
    }
    return 0;
}

/* Volatile wipe the compiler cannot elide, for plaintext about to be freed
 * and for stack copies of client identifiers. */
static void wmqb_force_zero(void* mem, word32 len)
{
    volatile byte* p = (volatile byte*)mem;
    if (p == NULL) {
        return;
    }
    while (len > 0) {
        *p++ = 0;
        len--;
    }
}

#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT

/* Lazy-init key cache. Single-threaded broker - no lock needed. The
 * application-provided derive_key hook fills 32 bytes on first request.
 * The cache lives on the MqttBroker (broker->persist_key_cache /
 * broker->persist_key_loaded) so multiple broker instances in one
 * process don't share key material, and MqttBroker_Free can ForceZero
 * the cached key on teardown. */
static int wmqb_get_key(MqttBroker* broker)
{
    const MqttBrokerPersistHooks* h;
    if (broker == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (broker->persist_key_loaded) {
        return 0;
    }
    h = broker->persist;
    if (h == NULL || h->derive_key == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (h->derive_key(h->ctx, broker->persist_key_cache,
            (word32)sizeof(broker->persist_key_cache)) != 0) {
        wmqb_force_zero(broker->persist_key_cache,
            (word32)sizeof(broker->persist_key_cache));
        return MQTT_CODE_ERROR_SYSTEM;
    }
    broker->persist_key_loaded = 1;
    return 0;
}

/* Wrap a plaintext record (header(12) + body) into an encrypted blob:
 *   header(12) || nonce(12) || ct(body_len) || tag(16)
 * Header is passed unencrypted but is bound as AAD so any tamper of
 * the namespace / body_len fields fails the tag check. Caller must
 * free the returned buffer.
 *
 * TODO(perf): each call here pays a fresh wc_AesInit + wc_AesGcmSetKey
 * + wc_AesFree cycle. For bursty workloads (every PUBLISH on the orphan
 * path triggers an encrypt), caching an Aes context on the broker and
 * rekeying only when persist_key_cache changes would amortize the AES
 * key schedule. Requires deciding the threading model first - today
 * the broker is single-threaded so a single shared context is safe. */
/* AES-GCM additional data: the record header followed by where the record
 * is stored, encoded unambiguously as namespace(1) || key_len(2, big
 * endian) || key. A ciphertext moved to another namespace or storage key
 * then fails authentication. Caller frees the returned buffer. */
static byte* wmqb_build_aad(const byte* hdr, byte ns, const byte* key,
    word16 key_len, word32* aad_len)
{
    byte* aad;

    *aad_len = (word32)WMQB_HDR_LEN + 3u + key_len;
    aad = (byte*)WOLFMQTT_MALLOC(*aad_len);
    if (aad == NULL) {
        return NULL;
    }
    XMEMCPY(aad, hdr, WMQB_HDR_LEN);
    aad[WMQB_HDR_LEN] = ns;
    wmqb_w_u16(&aad[WMQB_HDR_LEN + 1], key_len);
    if (key_len > 0) {
        XMEMCPY(&aad[WMQB_HDR_LEN + 3], key, key_len);
    }
    return aad;
}

static int wmqb_encrypt_blob(MqttBroker* broker, byte ns,
    const byte* key, word16 key_len,
    const byte* plain, word32 plain_len, byte** ct_out, word32* ct_out_len)
{
    Aes aes;
    WC_RNG rng;
    byte* out;
    byte* aad;
    word32 aad_len;
    word32 body_len;
    int rc;

    if (broker == NULL || plain == NULL || plain_len < WMQB_HDR_LEN ||
            (key == NULL && key_len > 0) ||
            ct_out == NULL || ct_out_len == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    rc = wmqb_get_key(broker);
    if (rc != 0) {
        return rc;
    }
    body_len = plain_len - WMQB_HDR_LEN;
    *ct_out_len = WMQB_HDR_LEN + WMQB_GCM_NONCE_LEN + body_len +
                  WMQB_GCM_TAG_LEN;
    out = (byte*)WOLFMQTT_MALLOC(*ct_out_len);
    if (out == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    aad = wmqb_build_aad(plain, ns, key, key_len, &aad_len);
    if (aad == NULL) {
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_MEMORY;
    }
    XMEMCPY(out, plain, WMQB_HDR_LEN);
    if (wc_InitRng(&rng) != 0) {
        WOLFMQTT_FREE(aad);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (wc_RNG_GenerateBlock(&rng,
            out + WMQB_HDR_LEN, WMQB_GCM_NONCE_LEN) != 0) {
        wc_FreeRng(&rng);
        WOLFMQTT_FREE(aad);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    wc_FreeRng(&rng);

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WOLFMQTT_FREE(aad);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (wc_AesGcmSetKey(&aes, broker->persist_key_cache,
            (word32)sizeof(broker->persist_key_cache)) != 0) {
        wc_AesFree(&aes);
        wmqb_force_zero(&aes, (word32)sizeof(aes));
        WOLFMQTT_FREE(aad);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (wc_AesGcmEncrypt(&aes,
            out + WMQB_HDR_LEN + WMQB_GCM_NONCE_LEN,        /* ct */
            plain + WMQB_HDR_LEN, body_len,                  /* plaintext */
            out + WMQB_HDR_LEN, WMQB_GCM_NONCE_LEN,          /* nonce */
            out + WMQB_HDR_LEN + WMQB_GCM_NONCE_LEN + body_len, /* tag */
            WMQB_GCM_TAG_LEN,
            aad, aad_len) != 0) {          /* aad = header + location */
        wc_AesFree(&aes);
        wmqb_force_zero(&aes, (word32)sizeof(aes));
        WOLFMQTT_FREE(aad);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    /* The Aes holds the expanded persistence key. wc_AesFree only clears
     * it in newer wolfSSL releases, so wipe it here on every path. */
    wc_AesFree(&aes);
    wmqb_force_zero(&aes, (word32)sizeof(aes));
    WOLFMQTT_FREE(aad);
    *ct_out = out;
    return 0;
}

/* Reverse of wmqb_encrypt_blob. Caller must free the returned plain.
 * TODO(perf): see wmqb_encrypt_blob - same per-call key-schedule cost. */
static int wmqb_decrypt_blob(MqttBroker* broker, byte ns,
    const byte* key, word16 key_len,
    const byte* ct, word32 ct_len, byte** plain_out, word32* plain_out_len)
{
    Aes aes;
    byte* out;
    byte* aad;
    word32 aad_len;
    word32 body_len;
    int rc;

    if (broker == NULL || ct == NULL ||
            ct_len < (word32)(WMQB_HDR_LEN + WMQB_GCM_NONCE_LEN +
                              WMQB_GCM_TAG_LEN) ||
            (key == NULL && key_len > 0) ||
            plain_out == NULL || plain_out_len == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    rc = wmqb_get_key(broker);
    if (rc != 0) {
        return rc;
    }
    body_len = ct_len - WMQB_HDR_LEN - WMQB_GCM_NONCE_LEN -
               WMQB_GCM_TAG_LEN;
    *plain_out_len = WMQB_HDR_LEN + body_len;
    out = (byte*)WOLFMQTT_MALLOC(*plain_out_len);
    if (out == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    aad = wmqb_build_aad(ct, ns, key, key_len, &aad_len);
    if (aad == NULL) {
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_MEMORY;
    }
    XMEMCPY(out, ct, WMQB_HDR_LEN);

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
        WOLFMQTT_FREE(aad);
        wmqb_force_zero(out, *plain_out_len);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (wc_AesGcmSetKey(&aes, broker->persist_key_cache,
            (word32)sizeof(broker->persist_key_cache)) != 0) {
        wc_AesFree(&aes);
        wmqb_force_zero(&aes, (word32)sizeof(aes));
        WOLFMQTT_FREE(aad);
        wmqb_force_zero(out, *plain_out_len);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_SYSTEM;
    }
    if (wc_AesGcmDecrypt(&aes,
            out + WMQB_HDR_LEN,
            ct + WMQB_HDR_LEN + WMQB_GCM_NONCE_LEN, body_len,
            ct + WMQB_HDR_LEN, WMQB_GCM_NONCE_LEN,
            ct + WMQB_HDR_LEN + WMQB_GCM_NONCE_LEN + body_len,
            WMQB_GCM_TAG_LEN,
            aad, aad_len) != 0) {
        wc_AesFree(&aes);
        wmqb_force_zero(&aes, (word32)sizeof(aes));
        WOLFMQTT_FREE(aad);
        wmqb_force_zero(out, *plain_out_len);
        WOLFMQTT_FREE(out);
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    wc_AesFree(&aes);
    wmqb_force_zero(&aes, (word32)sizeof(aes));
    WOLFMQTT_FREE(aad);
    *plain_out = out;
    return 0;
}
#endif /* WOLFMQTT_BROKER_PERSIST_ENCRYPT */

/* Commit a blob to the backend and sync if available. Returns the hook's
 * return code, or 0 if hooks are disabled (silent no-op). When persist
 * encryption is enabled, the blob is wrapped here so callers can keep
 * passing plaintext (header + body). */
static int wmqb_kv_put_commit(MqttBroker* broker, byte ns,
    const byte* key, word16 key_len, const byte* blob, word32 blob_len)
{
    int rc;
    const MqttBrokerPersistHooks* h;
    if (broker == NULL) {
        return 0;
    }
    h = broker->persist;
    if (h == NULL || h->kv_put == NULL) {
        return 0;
    }
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    {
        byte*  enc;
        word32 enc_len;
        rc = wmqb_encrypt_blob(broker, ns, key, key_len, blob, blob_len,
            &enc, &enc_len);
        if (rc != 0) {
            return rc;
        }
        rc = h->kv_put(h->ctx, ns, key, key_len, enc, enc_len);
        WOLFMQTT_FREE(enc);
    }
#else
    rc = h->kv_put(h->ctx, ns, key, key_len, blob, blob_len);
#endif
    /* The write is not committed until the backend has made it durable. */
    if (rc == 0 && h->sync != NULL) {
        rc = h->sync(h->ctx);
    }
    return rc;
}

static int wmqb_kv_del_commit(MqttBroker* broker, byte ns,
    const byte* key, word16 key_len)
{
    int rc;
    const MqttBrokerPersistHooks* h;
    if (broker == NULL) {
        return 0;
    }
    h = broker->persist;
    if (h == NULL || h->kv_del == NULL) {
        return 0;
    }
    rc = h->kv_del(h->ctx, ns, key, key_len);
    /* The delete is not committed until the backend has made it durable. */
    if (rc == 0 && h->sync != NULL) {
        rc = h->sync(h->ctx);
    }
    return rc;
}

#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
/* iter callback wrapper: decrypts each blob before delegating to the
 * "real" callback. Failures (bad tag) are logged via the iter cb's
 * skipped counter convention - we forward 0-len which the inner cb
 * treats as malformed. The persist context passed to the inner cb is
 * augmented to carry the original cb pointer and ctx. */
struct wmqb_iter_decrypt_ctx {
    MqttBroker*                    broker;
    MqttBrokerPersist_IterCb       inner_cb;
    void*                          inner_ctx;
    int                            fatal_rc;
    byte                           ns;
};

static int wmqb_iter_decrypt_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_iter_decrypt_ctx* d =
        (struct wmqb_iter_decrypt_ctx*)cb_ctx;
    byte*  plain;
    word32 plain_len;
    int    rc;
    int    stop;

    rc = wmqb_decrypt_blob(d->broker, d->ns, key, key_len, blob, blob_len,
        &plain, &plain_len);
    if (rc == MQTT_CODE_ERROR_MEMORY) {
        /* Out of memory says nothing about the record; stop rather than
         * restore without it. */
        d->fatal_rc = rc;
        return 1;
    }
    if (rc != 0) {
        /* Forward an empty blob; inner cb will read_header-fail and
         * bump its skipped counter. */
        return d->inner_cb(key, key_len, blob, 0, d->inner_ctx);
    }
    stop = d->inner_cb(key, key_len, plain, plain_len, d->inner_ctx);
    wmqb_force_zero(plain, plain_len);
    WOLFMQTT_FREE(plain);
    return stop;
}

/* Drop-in replacement for h->kv_iter that decrypts each blob. */
static int wmqb_iter_decrypt(MqttBroker* broker, byte ns,
    MqttBrokerPersist_IterCb cb, void* cb_ctx)
{
    struct wmqb_iter_decrypt_ctx wrap;
    const MqttBrokerPersistHooks* h;
    int rc;

    if (broker == NULL || cb == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    h = broker->persist;
    if (h == NULL || h->kv_iter == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    wrap.broker = broker;
    wrap.inner_cb = cb;
    wrap.inner_ctx = cb_ctx;
    wrap.fatal_rc = 0;
    wrap.ns = ns;
    rc = h->kv_iter(h->ctx, ns, wmqb_iter_decrypt_cb, &wrap);
    if (rc == 0) {
        rc = wrap.fatal_rc;
    }
    return rc;
}

/* Decrypt-on-get for the META record specifically. The 256-byte stack
 * buffer is sized for META's encrypted layout (12 hdr + 12 nonce + 4
 * body + 16 tag = 44 bytes). Do NOT promote this to a generic helper -
 * any namespace with a larger record will quietly fail OUT_OF_BUFFER
 * (or trip the kv_get backend's own truncation behavior). New callers
 * should add a sized variant rather than widen this one. */
static int wmqb_kv_get_decrypt_meta(MqttBroker* broker, byte ns,
    const byte* key, word16 key_len, byte* out, word32* inout_len)
{
    /* Read encrypted into a temp, decrypt, then copy plaintext into
     * caller buffer. Caller's buffer should be at least
     * (encrypted_len - nonce - tag). */
    byte   enc[256];
    word32 cap = sizeof(enc);
    byte*  plain;
    word32 plain_len;
    int    rc;
    const MqttBrokerPersistHooks* h;

    if (broker == NULL || out == NULL || inout_len == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    h = broker->persist;
    if (h == NULL || h->kv_get == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    /* Compile-time sanity: WMQB_HDR_LEN(12) + nonce(12) + body + tag(16)
     * must fit in enc[256]. With ns==BROKER_PERSIST_NS_META the
     * plaintext body is 4 bytes -> 12+12+4+16 = 44 bytes. Plenty. If
     * a new caller routes through this with a larger record, this
     * limit needs revisiting. */
    rc = h->kv_get(h->ctx, ns, key, key_len, enc, &cap);
    if (rc != 0) {
        return rc;
    }
    rc = wmqb_decrypt_blob(broker, ns, key, key_len, enc, cap, &plain,
        &plain_len);
    if (rc != 0) {
        return rc;
    }
    if (plain_len > *inout_len) {
        wmqb_force_zero(plain, plain_len);
        WOLFMQTT_FREE(plain);
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    XMEMCPY(out, plain, plain_len);
    *inout_len = plain_len;
    wmqb_force_zero(plain, plain_len);
    WOLFMQTT_FREE(plain);
    return 0;
}
#endif /* WOLFMQTT_BROKER_PERSIST_ENCRYPT */

/* Iter helper used by the restore code. When encryption is enabled,
 * wraps the callback to decrypt each blob; otherwise calls kv_iter
 * directly. */
static int wmqb_kv_iter(MqttBroker* broker, byte ns,
    MqttBrokerPersist_IterCb cb, void* cb_ctx)
{
    const MqttBrokerPersistHooks* h;
    if (broker == NULL || cb == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    h = broker->persist;
    if (h == NULL || h->kv_iter == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    return wmqb_iter_decrypt(broker, ns, cb, cb_ctx);
#else
    return h->kv_iter(h->ctx, ns, cb, cb_ctx);
#endif
}

/* -------------------------------------------------------------------------- */
/* Public API                                                                  */
/* -------------------------------------------------------------------------- */
int MqttBroker_SetPersistHooks(MqttBroker* broker,
    const MqttBrokerPersistHooks* hooks)
{
    if (broker == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (hooks != NULL && (hooks->stream_open != NULL ||
            hooks->stream_read != NULL || hooks->stream_write != NULL ||
            hooks->stream_close != NULL) &&
            (hooks->kv_put == NULL || hooks->kv_get == NULL ||
             hooks->kv_del == NULL || hooks->kv_iter == NULL)) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (hooks != NULL && (broker->running || broker->persist_restored)) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    wmqb_force_zero(broker->persist_key_cache,
        (word32)sizeof(broker->persist_key_cache));
    broker->persist_key_loaded = 0;
#endif
    broker->persist = hooks;
    return MQTT_CODE_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Shadow-write helpers (PutSession / PutSubs / PutRetained / PutOutPub /
 * Del* / Restore). Each helper:
 *   1) bails immediately if broker->persist is NULL,
 *   2) snapshots the relevant in-memory state into a heap buffer,
 *   3) commits via wmqb_kv_put_commit / wmqb_kv_del_commit.
 *
 * Restore is implemented in P6.                                               */
/* -------------------------------------------------------------------------- */

/* Write one persisted session record and commit.
 *
 * Body layout (schema v3):
 *   off  size   field
 *     0    1    protocol_level
 *     1    1    flags       (WMQB_SESSION_FLAG_EXPIRY_VALID)
 *     2    4    session_expiry_sec  (big endian; 0xFFFFFFFF = never)
 *     6    8    orphan_since        (big endian; 0 = still connected)
 *    14    2    client_id_len  (big endian)
 *    16    N    client_id   (no NUL terminator on the wire)
 *
 * Key is the client_id bytes. */
static int wmqb_put_session_record(MqttBroker* broker, const char* cid,
    word16 cid_len, byte protocol_level, word32 session_expiry_sec,
    word64 orphan_since)
{
    word32 body_len;
    word32 total_len;
    byte*  buf;
    int    rc;

    body_len = 1 + 1 + 4 + 8 + 2 + cid_len;
    total_len = WMQB_HDR_LEN + body_len;
    buf = (byte*)WOLFMQTT_MALLOC(total_len);
    if (buf == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    wmqb_write_header(buf, BROKER_PERSIST_NS_SESSION, body_len);
    buf[WMQB_HDR_LEN + 0] = protocol_level;
    buf[WMQB_HDR_LEN + 1] = WMQB_SESSION_FLAG_EXPIRY_VALID;
    wmqb_w_u32(&buf[WMQB_HDR_LEN + 2], session_expiry_sec);
    wmqb_w_u64(&buf[WMQB_HDR_LEN + 6], orphan_since);
    wmqb_w_u16(&buf[WMQB_HDR_LEN + 14], cid_len);
    XMEMCPY(&buf[WMQB_HDR_LEN + 16], cid, cid_len);

    rc = wmqb_kv_put_commit(broker, BROKER_PERSIST_NS_SESSION,
        (const byte*)cid, cid_len, buf, total_len);
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    wmqb_force_zero(buf, total_len);
#endif
    WOLFMQTT_FREE(buf);
    return rc;
}

/* Snapshot a connected client into a persisted session record and commit.
 * orphan_since is stamped 0 here (the client is still connected); it is set
 * to the disconnect time later via BrokerPersist_PutOrphanSession. */
int BrokerPersist_PutSession(MqttBroker* broker,
    const struct BrokerClient* bc)
{
    const BrokerClient* c = (const BrokerClient*)bc;
    const char* cid;
    word16 cid_len;
    word32 expiry;

    if (broker == NULL || broker->persist == NULL || c == NULL) {
        return 0;
    }
    /* MQTT v5 Session Expiry 0 means no Session survives disconnect. */
    cid = c->client_id;
    if (cid == NULL || *cid == '\0' || c->session_expiry_sec == 0) {
        return 0;
    }
    cid_len = (word16)XSTRLEN(cid);
    expiry = c->session_expiry_sec;
    return wmqb_put_session_record(broker, cid, cid_len, c->protocol_level,
        expiry, 0);
}

/* Re-persist a session record for a client that has just been orphaned,
 * stamping orphan_since so the v5 Session Expiry timer is measured from the
 * disconnect time across a broker restart (not reset to restore time). */
int BrokerPersist_PutOrphanSession(MqttBroker* broker, const char* client_id,
    byte protocol_level, word32 session_expiry_sec,
    WOLFMQTT_BROKER_TIME_T orphan_since)
{
    if (broker == NULL || broker->persist == NULL || client_id == NULL ||
            *client_id == '\0') {
        return 0;
    }
    return wmqb_put_session_record(broker, client_id,
        (word16)XSTRLEN(client_id), protocol_level, session_expiry_sec,
        (word64)orphan_since);
}

int BrokerPersist_DelSession(MqttBroker* broker, const char* client_id)
{
    if (broker == NULL || broker->persist == NULL || client_id == NULL) {
        return 0;
    }
    return wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_SESSION,
        (const byte*)client_id, (word16)XSTRLEN(client_id));
}

/* Snapshot every BrokerSub bound to client_id into a single per-client
 * subscription record.
 *
 * Body layout:
 *   off  size   field
 *     0    2    count   (big endian; 0 == "no subs", caller may DelSubs instead)
 *     2   ...   N entries, each:
 *                  1    qos
 *                  1    options (v5 No Local and Retain As Published bits,
 *                         MQTT_SUBSCRIBE_NO_LOCAL and
 *                         MQTT_SUBSCRIBE_RETAIN_AS_PUBLISHED; 0 in records
 *                         written before they were kept)
 *                  2    filter_len  (big endian)
 *                  N    filter      (no NUL)
 */
int BrokerPersist_PutSubs(MqttBroker* broker, const char* client_id)
{
    word16 cid_len;
    word32 body_len;
    word32 total_len;
    byte*  buf;
    byte*  p;
    word16 count = 0;
    int    rc;
#ifdef WOLFMQTT_STATIC_MEMORY
    int i;
#else
    const BrokerSub* sub;
#endif

    if (broker == NULL || broker->persist == NULL || client_id == NULL ||
        *client_id == '\0') {
        return 0;
    }
    {
        size_t raw = XSTRLEN(client_id);
        /* word16 downcast - reject lengths that wouldn't fit instead
         * of silently truncating. MQTT strings are at most 65535 bytes
         * (MQTT 3.1.1 section 1.5.3); the 23-byte Client ID limit in
         * [MQTT-3.1.3-5] is a minimum a server must accept, not a cap.
         * Anything longer is malformed input from a caller. */
        if (raw == 0 || raw > 0xFFFFu) {
            return MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        cid_len = (word16)raw;
    }

    /* Pass 1: count + size */
    body_len = 2;
#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        const BrokerSub* s = &broker->subs[i];
        if (!s->in_use) {
            continue;
        }
        if (XSTRCMP(s->client_id, client_id) != 0) {
            continue;
        }
        count++;
        body_len += 1 + 1 + 2 + (word32)XSTRLEN(s->filter);
    }
#else
    for (sub = broker->subs; sub != NULL; sub = sub->next) {
        if (sub->client_id == NULL ||
            XSTRCMP(sub->client_id, client_id) != 0) {
            continue;
        }
        if (sub->filter == NULL) {
            continue;
        }
        count++;
        body_len += 1 + 1 + 2 + (word32)XSTRLEN(sub->filter);
    }
#endif

    if (count == 0) {
        /* Caller did all the unsubscribes; remove the record entirely. */
        return wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_SUBS,
            (const byte*)client_id, cid_len);
    }

    total_len = WMQB_HDR_LEN + body_len;
    buf = (byte*)WOLFMQTT_MALLOC(total_len);
    if (buf == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    wmqb_write_header(buf, BROKER_PERSIST_NS_SUBS, body_len);
    p = &buf[WMQB_HDR_LEN];
    wmqb_w_u16(p, count); p += 2;

#ifdef WOLFMQTT_STATIC_MEMORY
    for (i = 0; i < BROKER_MAX_SUBS; i++) {
        const BrokerSub* s = &broker->subs[i];
        word16 flen;
        if (!s->in_use) {
            continue;
        }
        if (XSTRCMP(s->client_id, client_id) != 0) {
            continue;
        }
        flen = (word16)XSTRLEN(s->filter);
        *p++ = (byte)s->qos;
        *p++ = s->options;
        wmqb_w_u16(p, flen); p += 2;
        XMEMCPY(p, s->filter, flen); p += flen;
    }
#else
    for (sub = broker->subs; sub != NULL; sub = sub->next) {
        word16 flen;
        if (sub->client_id == NULL ||
            XSTRCMP(sub->client_id, client_id) != 0 ||
            sub->filter == NULL) {
            continue;
        }
        flen = (word16)XSTRLEN(sub->filter);
        *p++ = (byte)sub->qos;
        *p++ = sub->options;
        wmqb_w_u16(p, flen); p += 2;
        XMEMCPY(p, sub->filter, flen); p += flen;
    }
#endif

    rc = wmqb_kv_put_commit(broker, BROKER_PERSIST_NS_SUBS,
        (const byte*)client_id, cid_len, buf, total_len);
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    wmqb_force_zero(buf, total_len);
#endif
    WOLFMQTT_FREE(buf);
    return rc;
}

int BrokerPersist_DelSubs(MqttBroker* broker, const char* client_id)
{
    if (broker == NULL || broker->persist == NULL || client_id == NULL) {
        return 0;
    }
    return wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_SUBS,
        (const byte*)client_id, (word16)XSTRLEN(client_id));
}

/* Snapshot a retained message into a persisted record.
 *
 * Body layout:
 *   off  size   field
 *     0    1    qos
 *     1    1    flags        (bit 0 = WMQB_RETAINED_FLAG_PROPS: a Properties
 *                             block follows the payload; v5 builds only)
 *     2    8    store_time   (big endian, seconds since epoch)
 *    10    4    expiry_sec   (big endian, 0 == no expiry)
 *    14    2    topic_len    (big endian)
 *    16    N    topic
 *    16+N 4     payload_len  (big endian)
 *    20+N M     payload
 *    20+N+M 2   props_len    (big endian; only when flag bit 0 is set)
 *    22+N+M P   props        (encoded v5 PUBLISH Properties, no Property
 *                             Length prefix)
 *
 * Key is the topic bytes. */
#ifdef WOLFMQTT_BROKER_RETAINED
/* Retained record flags byte (formerly reserved); 0 unless the record
 * carries Properties */
#define WMQB_RETAINED_FLAG_PROPS 0x01

#ifdef WOLFMQTT_V5
/* Locate the Properties of a retained record whose payload ended at p. A
 * record without WMQB_RETAINED_FLAG_PROPS has none. Returns 0, or
 * MALFORMED_DATA when the block runs past the record. */
static int wmqb_retained_props(byte flags, const byte* p, const byte* end,
    const byte** props, word16* props_len)
{
    *props = NULL;
    *props_len = 0;
    if ((flags & WMQB_RETAINED_FLAG_PROPS) == 0) {
        return 0;
    }
    if ((word32)(end - p) < 2) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    *props_len = wmqb_r_u16(p);
    if (*props_len == 0 || (word32)(end - p) - 2 < *props_len) {
        *props_len = 0;
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    *props = p + 2;
    return 0;
}
#endif

int BrokerPersist_PutRetained(MqttBroker* broker,
    const struct BrokerRetainedMsg* rm)
{
    const BrokerRetainedMsg* m = (const BrokerRetainedMsg*)rm;
    const char* topic;
    word16 topic_len;
    word32 payload_len;
    const byte* payload;
    word32 body_len;
    word32 total_len;
    byte*  buf;
    byte*  p;
    int    rc;

    if (broker == NULL || broker->persist == NULL || m == NULL) {
        return 0;
    }
    topic = m->topic;
    if (topic == NULL || *topic == '\0') {
        return 0;
    }
    topic_len = (word16)XSTRLEN(topic);
    payload_len = m->payload_len;
    payload = m->payload;

    body_len = 1 + 1 + 8 + 4 + 2 + topic_len + 4 + payload_len;
#ifdef WOLFMQTT_V5
    /* Flag bit WMQB_RETAINED_FLAG_PROPS: the message's Properties follow
     * the payload as a 2-byte length and the encoded block. A record
     * without the flag (or from a v3.1.1 build) has none. */
    if (m->props_len > 0) {
        body_len += 2 + (word32)m->props_len;
    }
#endif
    total_len = WMQB_HDR_LEN + body_len;
    buf = (byte*)WOLFMQTT_MALLOC(total_len);
    if (buf == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    wmqb_write_header(buf, BROKER_PERSIST_NS_RETAINED, body_len);
    p = &buf[WMQB_HDR_LEN];
    *p++ = (byte)m->qos;
#ifdef WOLFMQTT_V5
    *p++ = (m->props_len > 0) ? WMQB_RETAINED_FLAG_PROPS : 0;
#else
    *p++ = 0;
#endif
    wmqb_w_u64(p, (word64)m->store_time); p += 8;
    wmqb_w_u32(p, m->expiry_sec); p += 4;
    wmqb_w_u16(p, topic_len); p += 2;
    XMEMCPY(p, topic, topic_len); p += topic_len;
    wmqb_w_u32(p, payload_len); p += 4;
    if (payload_len > 0 && payload != NULL) {
        XMEMCPY(p, payload, payload_len);
    }
#ifdef WOLFMQTT_V5
    p += payload_len;
    if (m->props_len > 0) {
        wmqb_w_u16(p, m->props_len); p += 2;
        XMEMCPY(p, m->props, m->props_len);
    }
#endif

    rc = wmqb_kv_put_commit(broker, BROKER_PERSIST_NS_RETAINED,
        (const byte*)topic, topic_len, buf, total_len);
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    wmqb_force_zero(buf, total_len);
#endif
    WOLFMQTT_FREE(buf);
    return rc;
}

int BrokerPersist_DelRetained(MqttBroker* broker, const char* topic)
{
    if (broker == NULL || broker->persist == NULL || topic == NULL) {
        return 0;
    }
    return wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_RETAINED,
        (const byte*)topic, (word16)XSTRLEN(topic));
}
#endif /* WOLFMQTT_BROKER_RETAINED */

/* OUTQ key encoding:  client_id_bytes || 0x00 || packet_id_be(2 bytes).
 * The trailing 0x00 separator + fixed-width packet_id keep the key
 * deterministic for any client_id (which can itself contain arbitrary
 * UTF-8). 0x00 is illegal in MQTT-valid client_ids
 * ([MQTT-3.1.3-5] rejects null chars), so the separator is unambiguous. */
static int wmqb_outq_build_key(const char* client_id, word16 packet_id,
    byte* out_key, word16 out_cap, word16* out_len)
{
    size_t cid_len;
    if (client_id == NULL || out_key == NULL || out_len == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    cid_len = XSTRLEN(client_id);
    if (cid_len + 1 + 2 > out_cap) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    XMEMCPY(out_key, client_id, cid_len);
    out_key[cid_len] = 0x00;
    wmqb_w_u16(&out_key[cid_len + 1], packet_id);
    *out_len = (word16)(cid_len + 3);
    return 0;
}

/* Snapshot a single outbound-queue entry into a persisted record.
 *
 * Body layout:
 *   off  size   field
 *     0    1    state          (BROKER_OUTQ_*)
 *     1    1    qos
 *     2    1    retain
 *     3    1    protocol_level
 *     4    1    retransmit_dup
 *     5    1    flags          (bit 0: Message Expiry Interval present)
 *     6    2    packet_id      (redundant with key, simplifies decode)
 *     8    8    enq_time
 *    16    8    enqueue_seq
 *    24    4    expiry_sec
 *    28    2    topic_len
 *    30    N    topic
 *  30+N    4    payload_len
 *  34+N    M    payload
 *  34+N+M  4    props_len
 *  38+N+M  P    props          (v5 PUBLISH Properties, no length prefix)    */
int BrokerPersist_PutOutPub(MqttBroker* broker, const char* client_id,
    const struct BrokerOutPub* e)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    /* BrokerOutPub is dynamic-memory only. Static-memory builds hold
     * offline QoS>0 messages in BrokerStaticOrphanSession.out_q
     * (BrokerStaticOutPub), and those entries are not persisted, so this
     * function is a no-op there. The symbol still exists so static and
     * dynamic builds share the same ABI. */
    (void)broker; (void)client_id; (void)e;
    return 0;
#else
    const BrokerOutPub* p_e = (const BrokerOutPub*)e;
    word16 topic_len;
    word32 payload_len;
    word32 body_len;
    word32 total_len;
    byte*  buf;
    byte*  bp;
    byte   key[256 + 3];
    word16 key_len;
    int    rc;
    int    props_len = 0;

    if (broker == NULL || broker->persist == NULL ||
            client_id == NULL || p_e == NULL) {
        return 0;
    }
    /* QoS 0 entries are not persisted per [MQTT-3.3.1-3]; if they
     * leak in here, no-op. */
    if (p_e->qos == MQTT_QOS_0) {
        return 0;
    }
    if (p_e->topic == NULL || p_e->enqueue_seq == 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (p_e->retransmit_dup > 1) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    topic_len = (word16)XSTRLEN(p_e->topic);
    payload_len = p_e->payload_len;

    rc = wmqb_outq_build_key(client_id, p_e->packet_id, key, sizeof(key),
            &key_len);
    if (rc != 0) {
        return rc;
    }
#ifdef WOLFMQTT_V5
    props_len = BrokerOutPub_EncodeProps(p_e, NULL);
    if (props_len < 0) {
        return props_len;
    }
#endif
    body_len = 1 + 1 + 1 + 1 + 2 + 2 + 8 + 8 + 4 + 2 + topic_len + 4
                + payload_len + 4 + (word32)props_len;
    total_len = WMQB_HDR_LEN + body_len;
    buf = (byte*)WOLFMQTT_MALLOC(total_len);
    if (buf == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    wmqb_write_header(buf, BROKER_PERSIST_NS_OUTQ, body_len);
    bp = &buf[WMQB_HDR_LEN];
    *bp++ = p_e->state;
    *bp++ = (byte)p_e->qos;
    *bp++ = p_e->retain;
    *bp++ = p_e->protocol_level;
    *bp++ = p_e->retransmit_dup;
    *bp++ = p_e->has_expiry ? 1 : 0;
    wmqb_w_u16(bp, p_e->packet_id); bp += 2;
    wmqb_w_u64(bp, (word64)p_e->enq_time); bp += 8;
    wmqb_w_u64(bp, p_e->enqueue_seq); bp += 8;
    wmqb_w_u32(bp, p_e->expiry_sec); bp += 4;
    wmqb_w_u16(bp, topic_len); bp += 2;
    XMEMCPY(bp, p_e->topic, topic_len); bp += topic_len;
    wmqb_w_u32(bp, payload_len); bp += 4;
    if (payload_len > 0 && p_e->payload != NULL) {
        XMEMCPY(bp, p_e->payload, payload_len);
    }
    bp += payload_len;
    wmqb_w_u32(bp, (word32)props_len); bp += 4;
#ifdef WOLFMQTT_V5
    if (props_len > 0 && BrokerOutPub_EncodeProps(p_e, bp) != props_len) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_PROPERTY);
    }
#endif

    if (rc == 0) {
        rc = wmqb_kv_put_commit(broker, BROKER_PERSIST_NS_OUTQ,
            key, key_len, buf, total_len);
    }
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    wmqb_force_zero(buf, total_len);
#endif
    WOLFMQTT_FREE(buf);
    return rc;
#endif /* WOLFMQTT_STATIC_MEMORY */
}

int BrokerPersist_DelOutPub(MqttBroker* broker, const char* client_id,
    word16 packet_id)
{
    byte key[256 + 3];
    word16 key_len;
    int rc;
    if (broker == NULL || broker->persist == NULL || client_id == NULL) {
        return 0;
    }
    rc = wmqb_outq_build_key(client_id, packet_id, key, sizeof(key),
            &key_len);
    if (rc != 0) {
        return rc;
    }
    return wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_OUTQ,
        key, key_len);
}

#ifdef WOLFMQTT_STATIC_MEMORY
/* Static mode deletes one matching key per iterator pass so it needs no heap
 * storage and never mutates the backend while its iterator is active. */
struct wmqb_static_delq_ctx {
    const byte* cid;
    word16 cid_len;
    byte key[256 + 3];
    word16 key_len;
    int found;
    int error;
};

static int wmqb_static_delq_iter_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_static_delq_ctx* dq =
        (struct wmqb_static_delq_ctx*)cb_ctx;
    (void)blob;
    (void)blob_len;

    if ((word32)key_len < (word32)dq->cid_len + 1u ||
            XMEMCMP(key, dq->cid, dq->cid_len) != 0 ||
            key[dq->cid_len] != 0x00) {
        return 0;
    }
    if (key_len > (word16)sizeof(dq->key)) {
        dq->error = MQTT_CODE_ERROR_OUT_OF_BUFFER;
        return 1;
    }
    XMEMCPY(dq->key, key, key_len);
    dq->key_len = key_len;
    dq->found = 1;
    return 1;
}
#else
/* Key-collection list used by DelOutQueue and the schema-wipe iter. A
 * single linked node of (key bytes, len) so iter callbacks can stash
 * keys and the caller can del them after iteration finishes. */
struct wmqb_wipe_key {
    word16 key_len;
    byte*  key;
    struct wmqb_wipe_key* next;
};

/* DelOutQueue iterator context: matches against client_id prefix and
 * collects keys to delete after iteration completes. */
struct wmqb_delq_ctx {
    const byte* cid;
    word16 cid_len;
    struct wmqb_wipe_key* head;
    int alloc_failed; /* a matching key could not be collected */
};

static int wmqb_delq_iter_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_delq_ctx* dq = (struct wmqb_delq_ctx*)cb_ctx;
    struct wmqb_wipe_key* node;
    (void)blob; (void)blob_len;
    /* Match key prefix: cid bytes followed by 0x00. */
    if ((word32)key_len < (word32)dq->cid_len + 1u) {
        return 0;
    }
    if (XMEMCMP(key, dq->cid, dq->cid_len) != 0) {
        return 0;
    }
    if (key[dq->cid_len] != 0x00) {
        return 0;
    }
    node = (struct wmqb_wipe_key*)WOLFMQTT_MALLOC(sizeof(*node));
    if (node == NULL) {
        dq->alloc_failed = 1;
        return 1;
    }
    node->key = (byte*)WOLFMQTT_MALLOC(key_len);
    if (node->key == NULL) {
        WOLFMQTT_FREE(node);
        dq->alloc_failed = 1;
        return 1;
    }
    XMEMCPY(node->key, key, key_len);
    node->key_len = key_len;
    node->next = dq->head;
    dq->head = node;
    return 0;
}
#endif

int BrokerPersist_DelOutQueue(MqttBroker* broker, const char* client_id)
{
    if (broker == NULL || broker->persist == NULL || client_id == NULL) {
        return 0;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    {
        const MqttBrokerPersistHooks* h = broker->persist;
        struct wmqb_static_delq_ctx ctx;
        int deleted = 0;
        int rc;

        if (h->kv_iter == NULL || h->kv_del == NULL) {
            return 0;
        }
        for (;;) {
            XMEMSET(&ctx, 0, sizeof(ctx));
            ctx.cid = (const byte*)client_id;
            ctx.cid_len = (word16)XSTRLEN(client_id);
            rc = h->kv_iter(h->ctx, BROKER_PERSIST_NS_OUTQ,
                wmqb_static_delq_iter_cb, &ctx);
            if (ctx.error != 0) {
                rc = ctx.error;
                break;
            }
            if (!ctx.found) {
                if (rc == 0) {
                    rc = deleted;
                }
                break;
            }
            rc = wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_OUTQ,
                ctx.key, ctx.key_len);
            if (rc != 0) {
                break;
            }
            deleted++;
        }
        /* ctx.key starts with the client identifier */
        wmqb_force_zero(&ctx, (word32)sizeof(ctx));
        return rc;
    }
#else
    {
        const MqttBrokerPersistHooks* h = broker->persist;
        struct wmqb_delq_ctx ctx;
        struct wmqb_wipe_key* cur;
        int deleted = 0;
        int rc;
        int del_rc;
        int sync_rc;
        if (h->kv_iter == NULL || h->kv_del == NULL) {
            return 0;
        }
        XMEMSET(&ctx, 0, sizeof(ctx));
        ctx.cid = (const byte*)client_id;
        ctx.cid_len = (word16)XSTRLEN(client_id);
        /* DelOutQueue only needs keys, not blob bodies - the wipe-key
         * iterator callback ignores blob bytes - so bypassing the
         * decrypt wrapper here is safe and avoids unnecessary AES
         * cycles. */
        rc = h->kv_iter(h->ctx, BROKER_PERSIST_NS_OUTQ,
            wmqb_delq_iter_cb, &ctx);
        if (rc == 0 && ctx.alloc_failed) {
            rc = MQTT_CODE_ERROR_MEMORY;
        }
        /* Delete what was collected even after a failure, but report the
         * first error: the queue is not fully removed. */
        cur = ctx.head;
        while (cur != NULL) {
            struct wmqb_wipe_key* next = cur->next;
            del_rc = h->kv_del(h->ctx, BROKER_PERSIST_NS_OUTQ, cur->key,
                cur->key_len);
            if (del_rc == 0) {
                deleted++;
            }
            else if (rc == 0) {
                rc = del_rc;
            }
            WOLFMQTT_FREE(cur->key);
            WOLFMQTT_FREE(cur);
            cur = next;
        }
        if (h->sync != NULL) {
            sync_rc = h->sync(h->ctx);
            if (rc == 0) {
                rc = sync_rc;
            }
        }
        return (rc != 0) ? rc : deleted;
    }
#endif
}

/* META record. Body = 4-byte big-endian schema_ver (redundant with the
 * header check, but lets a stand-alone tool inspect the file without
 * knowing the broker's header format). Key is the single zero byte. */
static int wmqb_meta_check(MqttBroker* broker, int* out_present)
{
    const MqttBrokerPersistHooks* h = broker->persist;
    const byte meta_key = 0;
    byte buf[WMQB_HDR_LEN + 4];
    word32 cap = sizeof(buf);
    int rc;
    word32 body_len = 0;

    if (out_present != NULL) {
        *out_present = 0;
    }
    if (h->kv_get == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
    rc = wmqb_kv_get_decrypt_meta(broker, BROKER_PERSIST_NS_META,
            &meta_key, 1, buf, &cap);
#else
    rc = h->kv_get(h->ctx, BROKER_PERSIST_NS_META, &meta_key, 1, buf, &cap);
#endif
    if (rc == MQTT_CODE_ERROR_NOT_FOUND) {
        /* Genuine "first run" - the META record simply does not exist.
         * meta_present stays 0; caller stamps a fresh META. */
        return 0;
    }
    if (rc == MQTT_CODE_ERROR_OUT_OF_BUFFER) {
        /* Schema mismatch on the encrypted path: an encrypted META read
         * by a plaintext build (or vice versa) trips the size / decrypt
         * check. Surface as MALFORMED_DATA so the caller's wipe-and-
         * restart branch fires. */
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (rc != 0) {
        /* Real backend failure (I/O error, permission denied, etc.).
         * Surface to the caller so the broker refuses to start rather
         * than silently masking the failure as "first run" and
         * restamping META over state that may still be present once
         * the backend recovers. */
        return rc;
    }
    if (cap < WMQB_HDR_LEN + 4) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (out_present != NULL) {
        *out_present = 1;
    }
    return wmqb_read_header(buf, cap, BROKER_PERSIST_NS_META, &body_len);
}

/* Write the current META record so subsequent runs detect schema match. */
static int wmqb_meta_write(MqttBroker* broker)
{
    const byte meta_key = 0;
    byte buf[WMQB_HDR_LEN + 4];
    wmqb_write_header(buf, BROKER_PERSIST_NS_META, 4);
    wmqb_w_u32(&buf[WMQB_HDR_LEN], WOLFMQTT_BROKER_PERSIST_SCHEMA_VER);
    return wmqb_kv_put_commit(broker, BROKER_PERSIST_NS_META,
        &meta_key, 1, buf, sizeof(buf));
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* One Session that ended (zero Session Expiry) before this restart. outq_err is
 * set only if that client's own OUTQ delete failed, so a single client's
 * transient error defers just its own SUBS/SESSION cleanup, not everyone's. */
struct wmqb_ended_session {
    word16 key_len;
    byte*  key;
    byte   outq_err;
    struct wmqb_ended_session* next;
};
#endif

/* Restore iterator context. Used for retained-msg, subs, session,
 * and OUTQ callbacks. */
struct wmqb_restore_ctx {
    MqttBroker* broker;
    int         loaded;
    int         skipped;
    int         fatal_rc;
#ifndef WOLFMQTT_STATIC_MEMORY
    /* Session keys whose zero Session Expiry ended them before this restart */
    struct wmqb_ended_session* ended;
    int         ended_count;
#endif
};

#ifdef WOLFMQTT_STATIC_MEMORY
struct wmqb_static_expired_ctx {
    char client_id[BROKER_MAX_CLIENT_ID_LEN];
    word16 key_len;
    WOLFMQTT_BROKER_TIME_T now;
    int found;
    int error;
};

static int wmqb_static_find_expired_session_cb(const byte* key,
    word16 key_len, const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_static_expired_ctx* ctx =
        (struct wmqb_static_expired_ctx*)cb_ctx;
    word32 body_len = 0;
    word32 session_expiry;
    word64 orphan_since;
    word16 cid_len;
    word16 i;
    const byte* p;

    if (ctx == NULL || key == NULL || key_len == 0 ||
            key_len >= BROKER_MAX_CLIENT_ID_LEN ||
            wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_SESSION,
                &body_len) != 0 || body_len < 16) {
        return 0;
    }
    p = &blob[WMQB_HDR_LEN];
    if (p[1] != WMQB_SESSION_FLAG_EXPIRY_VALID) {
        /* Schema-v3 unmarked records may come from either memory mode. Their
         * expiry cannot be trusted in static mode, but deleting them would
         * destroy valid dynamic-build persistence state. */
        return 0;
    }
    cid_len = wmqb_r_u16(&p[14]);
    if (body_len < (word32)(16 + cid_len) || cid_len != key_len ||
            XMEMCMP(key, &p[16], key_len) != 0) {
        ctx->error = MQTT_CODE_ERROR_MALFORMED_DATA;
        return 1;
    }
    for (i = 0; i < key_len; i++) {
        if (key[i] == 0x00) {
            ctx->error = MQTT_CODE_ERROR_MALFORMED_DATA;
            return 1;
        }
    }
    session_expiry = wmqb_r_u32(&p[2]);
    orphan_since = wmqb_r_u64(&p[6]);
    if (session_expiry != 0 &&
            (session_expiry == 0xFFFFFFFFu || orphan_since == 0 ||
            (word64)ctx->now < orphan_since ||
            (word64)ctx->now - orphan_since <=
                (word64)session_expiry)) {
        return 0;
    }
    XMEMCPY(ctx->client_id, key, key_len);
    ctx->client_id[key_len] = '\0';
    ctx->key_len = key_len;
    ctx->found = 1;
    return 1;
}

/* Locate one expired record, leave the iterator, then delete it. Repeating
 * keeps bounded static-memory behavior without mutating a backend iterator. */
static int wmqb_static_prune_expired_sessions(MqttBroker* broker)
{
    const MqttBrokerPersistHooks* h = broker->persist;
    struct wmqb_static_expired_ctx ctx;
    int rc;

    if (h->kv_iter == NULL || h->kv_del == NULL) {
        return 0;
    }
    for (;;) {
        XMEMSET(&ctx, 0, sizeof(ctx));
        ctx.now = WOLFMQTT_BROKER_GET_TIME_S();
        rc = wmqb_kv_iter(broker, BROKER_PERSIST_NS_SESSION,
            wmqb_static_find_expired_session_cb, &ctx);
        if (ctx.error != 0) {
            rc = ctx.error;
            break;
        }
        if (!ctx.found) {
            break;
        }
        rc = BrokerPersist_DelOutQueue(broker, ctx.client_id);
        if (rc < 0) {
            break;
        }
        rc = BrokerPersist_DelSubs(broker, ctx.client_id);
        if (rc != 0) {
            break;
        }
        rc = wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_SESSION,
            (const byte*)ctx.client_id, ctx.key_len);
        if (rc != 0) {
            break;
        }
    }
    /* ctx.client_id holds the selected session's identifier */
    wmqb_force_zero(&ctx, (word32)sizeof(ctx));
    return rc;
}

static BrokerStaticOrphanSession* wmqb_restore_create_orphan(
    MqttBroker* broker, const byte* client_id, word16 cid_len,
    byte protocol_level, word32 session_expiry_sec, word64 orphan_since)
{
    BrokerStaticOrphanSession* orphan = NULL;
    int i;

    if (broker == NULL || client_id == NULL || cid_len == 0 ||
            cid_len >= BROKER_MAX_CLIENT_ID_LEN) {
        return NULL;
    }
    for (i = 0; i < BROKER_MAX_STATIC_ORPHAN_SESSIONS; i++) {
        if (!broker->static_orphans[i].in_use) {
            orphan = &broker->static_orphans[i];
            break;
        }
    }
    if (orphan == NULL) {
        WMQB_LOG_ERR(broker,
            "broker: persist static session pool full client_id_len=%u",
            (unsigned)cid_len);
        return NULL;
    }
    XMEMSET(orphan, 0, sizeof(*orphan));
    orphan->in_use = 1;
    XMEMCPY(orphan->client_id, client_id, cid_len);
    orphan->client_id[cid_len] = '\0';
    orphan->protocol_level = protocol_level;
    orphan->session_expiry_sec = session_expiry_sec;
    orphan->orphan_since = (orphan_since != 0) ?
        (WOLFMQTT_BROKER_TIME_T)orphan_since :
        WOLFMQTT_BROKER_GET_TIME_S();
    return orphan;
}

static BrokerStaticOrphanSession* wmqb_restore_find_orphan(
    MqttBroker* broker, const byte* client_id, word16 cid_len)
{
    int i;

    if (broker == NULL || client_id == NULL) {
        return NULL;
    }
    for (i = 0; i < BROKER_MAX_STATIC_ORPHAN_SESSIONS; i++) {
        BrokerStaticOrphanSession* orphan = &broker->static_orphans[i];
        if (orphan->in_use && XSTRLEN(orphan->client_id) == cid_len &&
                XMEMCMP(orphan->client_id, client_id, cid_len) == 0) {
            return orphan;
        }
    }
    return NULL;
}
#else
/* Create an orphan slot from a NS_SESSION record. Does NOT call the
 * shadow-write Put hook (would be circular). Returns the new orphan
 * or NULL on failure. */
static BrokerOrphanSession* wmqb_restore_create_orphan(MqttBroker* broker,
    const byte* client_id, word16 cid_len, byte protocol_level,
    word32 session_expiry_sec, word64 orphan_since)
{
    BrokerOrphanSession* o;
    if (broker == NULL || client_id == NULL || cid_len == 0) {
        return NULL;
    }
    if (broker->orphan_session_count >= BROKER_MAX_PERSIST_SESSIONS) {
        /* Cap is enforced when records are written, so the persisted
         * set should fit. If it does not (e.g., macro reduced between
         * runs), the oldest restored sessions get skipped. */
        return NULL;
    }
    o = (BrokerOrphanSession*)WOLFMQTT_MALLOC(sizeof(*o));
    if (o == NULL) {
        return NULL;
    }
    XMEMSET(o, 0, sizeof(*o));
    o->client_id = (char*)WOLFMQTT_MALLOC((size_t)cid_len + 1);
    if (o->client_id == NULL) {
        WOLFMQTT_FREE(o);
        return NULL;
    }
    XMEMCPY(o->client_id, client_id, cid_len);
    o->client_id[cid_len] = '\0';
    o->protocol_level = protocol_level;
    o->session_expiry_sec = session_expiry_sec;
    /* Use the persisted disconnect time so the v5 Session Expiry timer is
     * not reset by the restart. orphan_since==0 means the record was last
     * written while the client was still connected (e.g. crash before a
     * clean orphan), so start the timer now. */
    o->orphan_since = (orphan_since != 0) ?
        (WOLFMQTT_BROKER_TIME_T)orphan_since : WOLFMQTT_BROKER_GET_TIME_S();
    o->next = broker->orphan_sessions;
    broker->orphan_sessions = o;
    broker->orphan_session_count++;
    return o;
}

/* Locate an existing orphan by client_id (linear scan; pool is small
 * by design). NULL if none. */
static BrokerOrphanSession* wmqb_restore_find_orphan(MqttBroker* broker,
    const byte* client_id, word16 cid_len)
{
    BrokerOrphanSession* cur;
    if (broker == NULL || client_id == NULL) {
        return NULL;
    }
    for (cur = broker->orphan_sessions; cur != NULL; cur = cur->next) {
        if (cur->client_id == NULL) {
            continue;
        }
        if (XSTRLEN(cur->client_id) == cid_len &&
                XMEMCMP(cur->client_id, client_id, cid_len) == 0) {
            return cur;
        }
    }
    return NULL;
}
#endif /* WOLFMQTT_STATIC_MEMORY */

/* Account for a record that failed to restore. A malformed or unsupported
 * record is skipped; running out of memory is not a property of the record,
 * so it stops the iteration and fails the restore. Returns the iterator
 * callback's stop flag. */
static int wmqb_restore_record_failed(struct wmqb_restore_ctx* c, int rc)
{
    c->skipped++;
    if (rc == MQTT_CODE_ERROR_MEMORY) {
        c->fatal_rc = rc;
        return 1;
    }
    return 0;
}

#ifdef WOLFMQTT_BROKER_RETAINED
/* NS_RETAINED body prefix: qos(1) _reserved(1) store_time(8) expiry(4)
 * topic_len(2). */
#define WMQB_RETAINED_BODY_MIN (1 + 1 + 8 + 4 + 2)

/* 1 once a record's v5 Message Expiry Interval has elapsed. now >= store_time
 * guards the unsigned subtraction so a backward clock step reads as "not
 * expired" instead of wrapping huge. */
static int wmqb_retained_expired(const byte* blob, word32 blob_len)
{
    word32 body_len = 0;
    word32 expiry;
    word64 store_time;
    WOLFMQTT_BROKER_TIME_T now;
    const byte* p;

    if (wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_RETAINED,
            &body_len) != 0 || body_len < WMQB_RETAINED_BODY_MIN) {
        return 0;
    }
    p = &blob[WMQB_HDR_LEN];
    store_time = wmqb_r_u64(&p[2]);
    expiry = wmqb_r_u32(&p[10]);
    if (expiry == 0) {
        return 0;
    }
    now = WOLFMQTT_BROKER_GET_TIME_S();
    /* Whole-second clock: passed for certain once the count exceeds it. */
    return (now >= (WOLFMQTT_BROKER_TIME_T)store_time &&
        (now - (WOLFMQTT_BROKER_TIME_T)store_time) > expiry);
}

/* Allocate and insert a retained-message node from a decoded NS_RETAINED
 * blob. Dynamic mode prepends a heap node onto broker->retained; static
 * mode copies into the first free slot of broker->retained[]. Mirrors
 * BrokerRetained_Store but without the already-exists merge logic
 * (every key is fresh at startup). */
static int wmqb_decode_and_insert_retained(MqttBroker* broker,
    const byte* blob, word32 blob_len)
{
    word32 body_len = 0;
    int rc;
    const byte* p;
    const byte* end;
    word16 topic_len;
    word32 payload_len;
    word64 store_time;
    word32 expiry;
    byte qos;
    byte flags;
#ifdef WOLFMQTT_V5
    word16 props_len = 0;
    const byte* props = NULL;
#endif

    rc = wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_RETAINED,
            &body_len);
    if (rc != 0) {
        return rc;
    }
    p = &blob[WMQB_HDR_LEN];
    end = p + body_len;
    if ((word32)(end - p) < WMQB_RETAINED_BODY_MIN) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    qos = *p++;
    flags = *p++;
    store_time = wmqb_r_u64(p); p += 8;
    expiry = wmqb_r_u32(p); p += 4;
    topic_len = wmqb_r_u16(p); p += 2;
    if ((word32)(end - p) < (word32)topic_len + 4) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }

    /* Skip records whose expiry already elapsed so they do not consume a
     * retained slot / the cap at restore. Counted as skipped, not loaded. The
     * sweep below normally removed them first; this covers a backend that
     * refused the delete. */
    if (wmqb_retained_expired(blob, blob_len)) {
        return 1;
    }

#ifdef WOLFMQTT_STATIC_MEMORY
    {
        int i;
        BrokerRetainedMsg* slot = NULL;
        /* Use >= (not + 1 >) so a malformed topic_len == 0xFFFF on
         * a word16 cannot wrap to 0 and bypass this check. */
        if (topic_len >= BROKER_MAX_TOPIC_LEN) {
            return MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        for (i = 0; i < BROKER_MAX_RETAINED; i++) {
            if (!broker->retained[i].in_use) {
                slot = &broker->retained[i];
                break;
            }
        }
        if (slot == NULL) {
            return MQTT_CODE_ERROR_OUT_OF_BUFFER;
        }
        XMEMSET(slot, 0, sizeof(*slot));
        slot->in_use = 1;
        XMEMCPY(slot->topic, p, topic_len);
        slot->topic[topic_len] = '\0';
        p += topic_len;
        payload_len = wmqb_r_u32(p); p += 4;
        if ((word32)(end - p) < payload_len ||
                payload_len > BROKER_MAX_PAYLOAD_LEN) {
            XMEMSET(slot, 0, sizeof(*slot));
            return MQTT_CODE_ERROR_MALFORMED_DATA;
        }
        if (payload_len > 0) {
            XMEMCPY(slot->payload, p, payload_len);
        }
        p += payload_len;
    #ifdef WOLFMQTT_V5
        if (wmqb_retained_props(flags, p, end, &props, &props_len) != 0 ||
                props_len > BROKER_MAX_WILL_PROPS_LEN) {
            XMEMSET(slot, 0, sizeof(*slot));
            return MQTT_CODE_ERROR_MALFORMED_DATA;
        }
        if (props_len > 0) {
            XMEMCPY(slot->props, props, props_len);
        }
        slot->props_len = props_len;
    #else
        (void)flags;
    #endif
        slot->payload_len = payload_len;
        slot->qos = (MqttQoS)qos;
        slot->store_time = (WOLFMQTT_BROKER_TIME_T)store_time;
        slot->expiry_sec = expiry;
    }
#else
    {
        BrokerRetainedMsg* m;
        /* Enforce the same dynamic cap on restore that BrokerRetained_Store
         * applies, otherwise a restart would reset retained_count to 0 and
         * let a client add another BROKER_MAX_RETAINED topics (heap DoS).
         * Return non-zero so the iterator counts it as skipped (not loaded)
         * rather than silently hiding the dropped record. */
        if (broker->retained_count >= BROKER_MAX_RETAINED) {
            return 1;
        }
        m = (BrokerRetainedMsg*)WOLFMQTT_MALLOC(sizeof(*m));
        if (m == NULL) {
            return MQTT_CODE_ERROR_MEMORY;
        }
        XMEMSET(m, 0, sizeof(*m));
        m->topic = (char*)WOLFMQTT_MALLOC((size_t)topic_len + 1);
        if (m->topic == NULL) {
            WOLFMQTT_FREE(m);
            return MQTT_CODE_ERROR_MEMORY;
        }
        XMEMCPY(m->topic, p, topic_len);
        m->topic[topic_len] = '\0';
        p += topic_len;

        payload_len = wmqb_r_u32(p); p += 4;
        if ((word32)(end - p) < payload_len) {
            wmqb_force_zero(m->topic, (word32)topic_len + 1);
            WOLFMQTT_FREE(m->topic);
            WOLFMQTT_FREE(m);
            return MQTT_CODE_ERROR_MALFORMED_DATA;
        }
        if (payload_len > 0) {
            m->payload = (byte*)WOLFMQTT_MALLOC(payload_len);
            if (m->payload == NULL) {
                wmqb_force_zero(m->topic, (word32)topic_len + 1);
                WOLFMQTT_FREE(m->topic);
                WOLFMQTT_FREE(m);
                return MQTT_CODE_ERROR_MEMORY;
            }
            XMEMCPY(m->payload, p, payload_len);
        }
        p += payload_len;
    #ifdef WOLFMQTT_V5
        rc = wmqb_retained_props(flags, p, end, &props, &props_len);
        if (rc == 0 && props_len > 0) {
            m->props = (byte*)WOLFMQTT_MALLOC(props_len);
            if (m->props == NULL) {
                rc = MQTT_CODE_ERROR_MEMORY;
            }
            else {
                XMEMCPY(m->props, props, props_len);
                m->props_len = props_len;
            }
        }
        if (rc != 0) {
            wmqb_force_zero(m->topic, (word32)topic_len + 1);
            WOLFMQTT_FREE(m->topic);
            if (m->payload != NULL) {
                wmqb_force_zero(m->payload, payload_len);
                WOLFMQTT_FREE(m->payload);
            }
            WOLFMQTT_FREE(m);
            return rc;
        }
    #else
        (void)flags;
    #endif
        m->payload_len = payload_len;
        m->qos = (MqttQoS)qos;
        m->store_time = (WOLFMQTT_BROKER_TIME_T)store_time;
        m->expiry_sec = expiry;
        m->next = broker->retained;
        broker->retained = m;
        broker->retained_count++;
    }
#endif
    return 0;
}

static int wmqb_iter_retained_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_restore_ctx* c = (struct wmqb_restore_ctx*)cb_ctx;
    int rc;
    (void)key; (void)key_len;
    rc = wmqb_decode_and_insert_retained(c->broker, blob, blob_len);
    if (rc == 0) {
        c->loaded++;
        return 0;
    }
    return wmqb_restore_record_failed(c, rc);
}


/* Expired keys staged from one scan, packed as [len_be16][key]... so short
 * topics pack densely. Fixed size in both memory modes: the sweep's footprint
 * must not scale with a stale-record count a publisher can influence. */
#ifndef WMQB_RETAINED_PURGE_BUF
#define WMQB_RETAINED_PURGE_BUF 256
#endif
/* Scans per restore. Bounds worst-case startup work on a pathological store;
 * anything still left drains on the next start. */
#ifndef WMQB_RETAINED_PURGE_PASSES
#define WMQB_RETAINED_PURGE_PASSES 32
#endif

struct wmqb_retained_purge_ctx {
    byte   buf[WMQB_RETAINED_PURGE_BUF];
    word16 used;
    word16 count;
    byte   more;      /* a key did not fit - another scan is needed */
    byte   oversized; /* key too long to ever stage */
};

static int wmqb_purge_expired_retained_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_retained_purge_ctx* c =
        (struct wmqb_retained_purge_ctx*)cb_ctx;

    if (key == NULL || key_len == 0 ||
            !wmqb_retained_expired(blob, blob_len)) {
        return 0;
    }
    if ((word32)key_len + 2 > (word32)sizeof(c->buf)) {
        /* Longer than any topic this build could have stored. Flagged so the
         * sweep does not report itself complete. */
        c->oversized = 1;
        return 0;
    }
    if ((word32)c->used + 2 + key_len > (word32)sizeof(c->buf)) {
        c->more = 1;
        return 1; /* leave the iterator; delete this batch, then rescan */
    }
    c->buf[c->used]     = (byte)(key_len >> 8);
    c->buf[c->used + 1] = (byte)(key_len & 0xFF);
    XMEMCPY(&c->buf[c->used + 2], key, key_len);
    c->used = (word16)(c->used + 2 + key_len);
    c->count++;
    return 0;
}

/* Drop NS_RETAINED records whose Message Expiry Interval elapsed while the
 * broker was down - restore only skips them, so without this they outlive
 * every live copy and nothing at runtime can reach them again. Stages a
 * bounded batch, leaves the iterator, then deletes: a backend is not required
 * to tolerate mutation under an active iterator. Repeats until a scan finds
 * nothing or WMQB_RETAINED_PURGE_PASSES scans have run, so a large backlog
 * can take more than one restore to drain. A key too long to stage is left
 * in place. */
static void wmqb_restore_purge_expired_retained(MqttBroker* broker)
{
    const MqttBrokerPersistHooks* h = broker->persist;
    struct wmqb_retained_purge_ctx c;
    word16 off;
    int deleted;
    int failed = 0;
    int oversized = 0;
    int total = 0;
    int pass;

    if (h->kv_iter == NULL || h->kv_del == NULL) {
        return;
    }
    for (pass = 0; pass < WMQB_RETAINED_PURGE_PASSES; pass++) {
        XMEMSET(&c, 0, sizeof(c));
        if (wmqb_kv_iter(broker, BROKER_PERSIST_NS_RETAINED,
                wmqb_purge_expired_retained_cb, &c) != 0) {
            break;
        }
        oversized |= c.oversized;
        if (c.count == 0) {
            break;
        }
        deleted = 0;
        off = 0;
        while ((word32)off + 2 <= (word32)c.used) {
            word16 klen = (word16)(((word16)c.buf[off] << 8) | c.buf[off + 1]);
            off = (word16)(off + 2);
            if (h->kv_del(h->ctx, BROKER_PERSIST_NS_RETAINED,
                    &c.buf[off], klen) == 0) {
                deleted++;
            }
            else {
                failed++;
            }
            off = (word16)(off + klen);
        }
        if (h->sync != NULL) {
            (void)h->sync(h->ctx);
        }
        total += deleted;
        /* Stop when the scan saw everything, or when a scan made no progress -
         * rescanning a set that will not delete would spin. */
        if (!c.more || deleted == 0) {
            break;
        }
    }
    if (total > 0) {
        WMQB_LOG_INFO(broker,
            "broker: persist purged %d expired retained record(s)", total);
    }
    if (failed > 0) {
        WMQB_LOG_ERR(broker,
            "broker: persist %d expired retained delete(s) failed - deferred "
            "to next restore", failed);
    }
    if (oversized) {
        WMQB_LOG_ERR(broker,
            "broker: persist expired retained key too long to purge - record "
            "left in store");
    }
}

#endif /* WOLFMQTT_BROKER_RETAINED */

/* Allocate orphan subs from a decoded NS_SUBS blob. The blob key carries
 * the client_id - subs created here have client=NULL, client_id set;
 * the existing BrokerSubs_ReassociateClient path on reconnect rebinds
 * them to the new BrokerClient.
 *
 * All-or-nothing: decode into a local working list (dynamic) or a
 * tracked slot-index array (static) first, then commit on success.
 * If any entry fails to decode or allocate, the partial work is rolled
 * back so broker->subs (and slot.in_use flags) end up exactly as they
 * were on entry. */
static int wmqb_decode_and_insert_subs(MqttBroker* broker,
    const byte* key, word16 key_len, const byte* blob, word32 blob_len)
{
    word32 body_len = 0;
    int rc;
    const byte* p;
    const byte* end;
    word16 count;
    word16 i;
#ifdef WOLFMQTT_STATIC_MEMORY
    /* Track slots we claimed in this call so we can release on failure.
     * BROKER_MAX_SUBS bounds the working set; allocating on the stack
     * keeps the failure path simple. */
    int claimed[BROKER_MAX_SUBS];
    int claimed_count = 0;
    int j;
#else
    BrokerSub* local_head = NULL;
    BrokerSub* local_tail = NULL;
#endif

    rc = wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_SUBS,
            &body_len);
    if (rc != 0) {
        return rc;
    }
    if (key == NULL || key_len == 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    if (wmqb_restore_find_orphan(broker, key, key_len) == NULL) {
        return MQTT_CODE_ERROR_NOT_FOUND;
    }
    p = &blob[WMQB_HDR_LEN];
    end = p + body_len;
    if ((word32)(end - p) < 2) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    count = wmqb_r_u16(p); p += 2;

    for (i = 0; i < count; i++) {
        byte qos;
        byte options;
        word16 flen;

        if ((word32)(end - p) < 4) {
            rc = MQTT_CODE_ERROR_MALFORMED_DATA;
            goto rollback;
        }
        qos = *p++;
    #ifdef WOLFMQTT_V5
        options = (byte)(*p & (MQTT_SUBSCRIBE_NO_LOCAL |
            MQTT_SUBSCRIBE_RETAIN_AS_PUBLISHED));
    #else
        options = 0;
    #endif
        p++;
        flen = wmqb_r_u16(p); p += 2;
        if ((word32)(end - p) < flen) {
            rc = MQTT_CODE_ERROR_MALFORMED_DATA;
            goto rollback;
        }

#ifdef WOLFMQTT_STATIC_MEMORY
        {
            BrokerSub* slot = NULL;
            int k;
            /* >= (not + 1 >) so a malformed flen / key_len == 0xFFFF
             * on a word16 cannot wrap to 0 and bypass this check. */
            if (flen >= BROKER_MAX_FILTER_LEN ||
                    key_len >= BROKER_MAX_CLIENT_ID_LEN) {
                rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
                goto rollback;
            }
            for (k = 0; k < BROKER_MAX_SUBS; k++) {
                if (!broker->subs[k].in_use) {
                    slot = &broker->subs[k];
                    claimed[claimed_count++] = k;
                    break;
                }
            }
            if (slot == NULL) {
                rc = MQTT_CODE_ERROR_OUT_OF_BUFFER;
                goto rollback;
            }
            XMEMSET(slot, 0, sizeof(*slot));
            slot->in_use = 1;
            XMEMCPY(slot->filter, p, flen);
            slot->filter[flen] = '\0';
            XMEMCPY(slot->client_id, key, key_len);
            slot->client_id[key_len] = '\0';
            slot->client = NULL; /* orphan until reconnect */
            slot->qos = (MqttQoS)qos;
            slot->options = options;
        }
        p += flen;
#else
        {
            BrokerSub* sub;
            char* cid;
            sub = (BrokerSub*)WOLFMQTT_MALLOC(sizeof(*sub));
            if (sub == NULL) {
                rc = MQTT_CODE_ERROR_MEMORY;
                goto rollback;
            }
            XMEMSET(sub, 0, sizeof(*sub));
            sub->filter = (char*)WOLFMQTT_MALLOC((size_t)flen + 1);
            if (sub->filter == NULL) {
                WOLFMQTT_FREE(sub);
                rc = MQTT_CODE_ERROR_MEMORY;
                goto rollback;
            }
            XMEMCPY(sub->filter, p, flen);
            sub->filter[flen] = '\0';
            p += flen;

            cid = (char*)WOLFMQTT_MALLOC((size_t)key_len + 1);
            if (cid == NULL) {
                WOLFMQTT_FREE(sub->filter);
                WOLFMQTT_FREE(sub);
                rc = MQTT_CODE_ERROR_MEMORY;
                goto rollback;
            }
            XMEMCPY(cid, key, key_len);
            cid[key_len] = '\0';
            sub->client_id = cid;
            sub->client = NULL; /* orphan until reconnect */
            sub->qos = (MqttQoS)qos;
            sub->options = options;
            sub->next = NULL;

            /* Append to local list (preserve decode order so the
             * eventual broker->subs walk sees the same order as a
             * shadow-write would have produced). */
            if (local_tail == NULL) {
                local_head = sub;
            }
            else {
                local_tail->next = sub;
            }
            local_tail = sub;
        }
#endif
    }

    /* All entries decoded - splice into broker->subs. For dynamic mode,
     * prepend the local list head-first to match the existing
     * shadow-write order; tail->next is set to the prior head. */
#ifndef WOLFMQTT_STATIC_MEMORY
    if (local_head != NULL) {
        local_tail->next = broker->subs;
        broker->subs = local_head;
    }
#else
    (void)j;
#endif
    return 0;

rollback:
#ifdef WOLFMQTT_STATIC_MEMORY
    for (j = 0; j < claimed_count; j++) {
        XMEMSET(&broker->subs[claimed[j]], 0, sizeof(BrokerSub));
    }
#else
    while (local_head != NULL) {
        BrokerSub* nxt = local_head->next;
        if (local_head->filter != NULL) {
            WOLFMQTT_FREE(local_head->filter);
        }
        if (local_head->client_id != NULL) {
            WOLFMQTT_FREE(local_head->client_id);
        }
        WOLFMQTT_FREE(local_head);
        local_head = nxt;
    }
#endif
    return rc;
}

static int wmqb_iter_subs_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_restore_ctx* c = (struct wmqb_restore_ctx*)cb_ctx;
    int rc;
    rc = wmqb_decode_and_insert_subs(c->broker, key, key_len, blob,
            blob_len);
    if (rc == 0) {
        c->loaded++;
        return 0;
    }
    return wmqb_restore_record_failed(c, rc);
}

/* Decode NS_SESSION record and create a matching orphan slot. */
static int wmqb_decode_and_insert_session(MqttBroker* broker,
    const byte* blob, word32 blob_len)
{
    word32 body_len = 0;
    int rc;
    byte proto_level;
    word32 session_expiry;
    word64 orphan_since;
    word16 cid_len;
    const byte* p;
    rc = wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_SESSION,
            &body_len);
    if (rc != 0) {
        return rc;
    }
    if (body_len < 1 + 1 + 4 + 8 + 2) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    p = &blob[WMQB_HDR_LEN];
#ifdef WOLFMQTT_STATIC_MEMORY
    if (p[1] != WMQB_SESSION_FLAG_EXPIRY_VALID) {
        return MQTT_CODE_ERROR_NOT_FOUND;
    }
#endif
    proto_level = p[0];
    /* p[1] flags */
    session_expiry = wmqb_r_u32(&p[2]);
    orphan_since = wmqb_r_u64(&p[6]);
    cid_len = wmqb_r_u16(&p[14]);
    if (body_len < (word32)(16 + cid_len)) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (session_expiry == 0) {
        /* Ended when its connection closed; nothing to resume */
        return MQTT_CODE_ERROR_NOT_FOUND;
    }
#ifdef WOLFMQTT_STATIC_MEMORY
    if (cid_len == 0 || cid_len >= BROKER_MAX_CLIENT_ID_LEN) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
    if (session_expiry != 0xFFFFFFFFu && orphan_since != 0) {
        WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
        /* [MQTT-3.1.2-23] Expired only once the whole-second elapsed count
         * exceeds the interval; a zero interval ended at disconnect. */
        if ((word64)now >= orphan_since &&
                (session_expiry == 0 ||
                 (word64)now - orphan_since > (word64)session_expiry)) {
            return MQTT_CODE_ERROR_NOT_FOUND;
        }
    }
#else
    /* An empty ClientId or a store holding more Sessions than the cap (the
     * cap is enforced on orphaning, not on every write) are records to skip,
     * not failures; only a NULL after these checks means memory ran out. */
    if (cid_len == 0) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (broker->orphan_session_count >= BROKER_MAX_PERSIST_SESSIONS) {
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
    }
#endif
    if (wmqb_restore_create_orphan(broker, &p[16], cid_len, proto_level,
            session_expiry, orphan_since) == NULL) {
#ifdef WOLFMQTT_STATIC_MEMORY
        return MQTT_CODE_ERROR_OUT_OF_BUFFER;
#else
        return MQTT_CODE_ERROR_MEMORY;
#endif
    }
    return 0;
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* The session key must be the record's own client_id, NUL-free, before it can
 * be used as a C string to delete that client's dependent records. */
static int wmqb_session_key_is_client_id(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len)
{
    word32 body_len = 0;
    word16 cid_len;
    word16 i;
    const byte* p;

    if (key == NULL || key_len == 0 || key_len == 0xFFFFu ||
            wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_SESSION,
                &body_len) != 0 || body_len < 16) {
        return 0;
    }
    p = &blob[WMQB_HDR_LEN];
    cid_len = wmqb_r_u16(&p[14]);
    if (cid_len != key_len || body_len < (word32)(16 + cid_len) ||
            XMEMCMP(key, &p[16], key_len) != 0) {
        return 0;
    }
    for (i = 0; i < key_len; i++) {
        if (key[i] == 0x00) {
            return 0;
        }
    }
    return 1;
}
#endif /* !WOLFMQTT_STATIC_MEMORY */

static int wmqb_iter_session_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_restore_ctx* c = (struct wmqb_restore_ctx*)cb_ctx;
    int rc;
#ifndef WOLFMQTT_STATIC_MEMORY
    struct wmqb_ended_session* node;
#else
    (void)key; (void)key_len;
#endif
    rc = wmqb_decode_and_insert_session(c->broker, blob, blob_len);
    if (rc == 0) {
        c->loaded++;
    }
    else if (rc == MQTT_CODE_ERROR_MEMORY) {
        return wmqb_restore_record_failed(c, rc);
    }
    else {
        c->skipped++;
#ifdef WOLFMQTT_STATIC_MEMORY
        if (rc == MQTT_CODE_ERROR_OUT_OF_BUFFER) {
            c->fatal_rc = rc;
            return 1;
        }
#else
        if (rc == MQTT_CODE_ERROR_NOT_FOUND &&
                c->ended_count < BROKER_MAX_PERSIST_SESSIONS &&
                wmqb_session_key_is_client_id(key, key_len, blob, blob_len)) {
            /* An ended Session's records are stale. Collect the key; the
             * backend iterator must not be mutated while it runs. */
            node = (struct wmqb_ended_session*)WOLFMQTT_MALLOC(sizeof(*node));
            if (node != NULL) {
                node->key = (byte*)WOLFMQTT_MALLOC(key_len);
                if (node->key == NULL) {
                    WOLFMQTT_FREE(node);
                }
                else {
                    XMEMCPY(node->key, key, key_len);
                    node->key_len = key_len;
                    node->outq_err = 0;
                    node->next = c->ended;
                    c->ended = node;
                    c->ended_count++;
                }
            }
        }
#endif
    }
    return 0;
}

#ifndef WOLFMQTT_STATIC_MEMORY
/* A collected NS_OUTQ key plus the ended Session that owns it. */
struct wmqb_ended_outq_node {
    word16 key_len;
    byte*  key;
    struct wmqb_ended_session* owner;
    struct wmqb_ended_outq_node* next;
};

/* Collects, in one pass over NS_OUTQ, every key owned by an ended session. */
struct wmqb_ended_outq_ctx {
    struct wmqb_ended_session* ended;
    struct wmqb_ended_outq_node* head;
    int oom;
};

static int wmqb_ended_outq_iter_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_ended_outq_ctx* c = (struct wmqb_ended_outq_ctx*)cb_ctx;
    struct wmqb_ended_session* e;
    struct wmqb_ended_outq_node* node;
    (void)blob; (void)blob_len;

    for (e = c->ended; e != NULL; e = e->next) {
        if ((word32)key_len >= (word32)e->key_len + 1u &&
                key[e->key_len] == 0x00 &&
                XMEMCMP(key, e->key, e->key_len) == 0) {
            break;
        }
    }
    if (e == NULL) {
        return 0;
    }
    node = (struct wmqb_ended_outq_node*)WOLFMQTT_MALLOC(sizeof(*node));
    if (node == NULL) {
        c->oom = 1;
        return 1;
    }
    node->key = (byte*)WOLFMQTT_MALLOC(key_len);
    if (node->key == NULL) {
        WOLFMQTT_FREE(node);
        c->oom = 1;
        return 1;
    }
    XMEMCPY(node->key, key, key_len);
    node->key_len = key_len;
    node->owner = e;
    node->next = c->head;
    c->head = node;
    return 0;
}

/* Free a collected ended-session list without deleting any persisted record.
 * Used when session restore fails and the whole restore is rolled back, so no
 * on-disk state is mutated on the abort path. */
static void wmqb_free_ended_list(struct wmqb_ended_session* head)
{
    struct wmqb_ended_session* cur = head;
    struct wmqb_ended_session* next;

    while (cur != NULL) {
        next = cur->next;
        wmqb_force_zero(cur->key, cur->key_len); /* key is the ClientId */
        WOLFMQTT_FREE(cur->key);
        WOLFMQTT_FREE(cur);
        cur = next;
    }
}

/* Drop the persisted records of Sessions that ended before this restart, the
 * same cascade the runtime expiry sweep applies through BrokerOrphan_DropFull.
 * OUTQ is scanned once for all of them. Each Session's SUBS and (last) SESSION
 * records are removed only when that client's own OUTQ entries were cleared, so
 * one client's transient failure is retried on the next restore without
 * blocking the others. An iterator or allocation failure leaves the whole OUTQ
 * set unknown, so it conservatively defers every ended Session that round. */
static void wmqb_restore_drop_ended(MqttBroker* broker,
    struct wmqb_ended_session* head)
{
    const MqttBrokerPersistHooks* h = broker->persist;
    struct wmqb_ended_outq_ctx oq;
    struct wmqb_ended_session* cur;
    struct wmqb_ended_session* next;
    struct wmqb_ended_outq_node* on;
    struct wmqb_ended_outq_node* on_next;
    char* cid;
    int rc;
    int outq_fatal = 0;
    int deferred = 0;

    if (head == NULL) {
        return;
    }
    XMEMSET(&oq, 0, sizeof(oq));
    oq.ended = head;
    if (h->kv_iter != NULL && h->kv_del != NULL) {
        rc = h->kv_iter(h->ctx, BROKER_PERSIST_NS_OUTQ,
            wmqb_ended_outq_iter_cb, &oq);
        if (rc != 0 || oq.oom) {
            outq_fatal = 1;
        }
        on = oq.head;
        while (on != NULL) {
            on_next = on->next;
            if (h->kv_del(h->ctx, BROKER_PERSIST_NS_OUTQ, on->key,
                    on->key_len) != 0) {
                on->owner->outq_err = 1;
            }
            /* OUTQ keys start with the ClientId */
            wmqb_force_zero(on->key, on->key_len);
            WOLFMQTT_FREE(on->key);
            WOLFMQTT_FREE(on);
            on = on_next;
        }
        if (h->sync != NULL) {
            (void)h->sync(h->ctx);
        }
    }

    cur = head;
    while (cur != NULL) {
        next = cur->next;
        if (outq_fatal || cur->outq_err) {
            deferred++;
        }
        else {
            cid = (char*)WOLFMQTT_MALLOC((size_t)cur->key_len + 1);
            if (cid != NULL) {
                XMEMCPY(cid, cur->key, cur->key_len);
                cid[cur->key_len] = '\0';
                rc = BrokerPersist_DelSubs(broker, cid);
                if (rc == 0) {
                    rc = wmqb_kv_del_commit(broker, BROKER_PERSIST_NS_SESSION,
                        cur->key, cur->key_len);
                }
                if (rc != 0) {
                    WMQB_LOG_ERR(broker,
                        "broker: persist drop ended session failed "
                        "client_id=%s rc=%d", BrokerLog_Sanitize(cid), rc);
                }
                wmqb_force_zero(cid, (word32)cur->key_len + 1);
                WOLFMQTT_FREE(cid);
            }
        }
        wmqb_force_zero(cur->key, cur->key_len);
        WOLFMQTT_FREE(cur->key);
        WOLFMQTT_FREE(cur);
        cur = next;
    }
    if (deferred > 0) {
        WMQB_LOG_ERR(broker,
            "broker: persist deferred %d ended-session drop(s) to next restore "
            "(outq backend error)", deferred);
    }
}
#endif /* !WOLFMQTT_STATIC_MEMORY */

#ifndef WOLFMQTT_STATIC_MEMORY
/* Decode NS_OUTQ record and insert it in persistent FIFO order. */
static int wmqb_decode_and_insert_outq(MqttBroker* broker,
    const byte* key, word16 key_len, const byte* blob, word32 blob_len)
{
    word32 body_len = 0;
    int rc;
    const byte* p;
    const byte* end;
    BrokerOrphanSession* o;
    BrokerOutPub* e;
    word16 cid_len;
    word16 topic_len;
    word32 payload_len;
    byte   state;
    byte   qos;
    byte   retain;
    byte   protocol_level;
    byte   retransmit_dup;
    byte   flags;
    word16 packet_id;
    word64 enq_time;
    word64 enqueue_seq;
    word32 expiry_sec;
    word32 props_len;
    BrokerOutPub** prev_link;
    BrokerOutPub*  iter;

    if (key == NULL || key_len < 3) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
    cid_len = key_len - 3; /* key = cid || 0x00 || pid_be(2) */
    if (key[cid_len] != 0x00) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    rc = wmqb_read_header(blob, blob_len, BROKER_PERSIST_NS_OUTQ,
            &body_len);
    if (rc != 0) {
        return rc;
    }
    if (body_len < 30) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    p = &blob[WMQB_HDR_LEN];
    end = p + body_len;
    state = *p++;
    qos = *p++;
    retain = *p++;
    protocol_level = *p++;
    retransmit_dup = *p++;
    flags = *p++;
    if (retransmit_dup > 1 || (flags & ~0x01) != 0) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    packet_id = wmqb_r_u16(p); p += 2;
    /* The key repeats the Packet Identifier; both copies must agree, and a
     * queued QoS > 0 message never has identifier 0 [MQTT-2.2.1-3]. */
    if (packet_id == 0 || packet_id != wmqb_r_u16(&key[cid_len + 1])) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    enq_time = wmqb_r_u64(p); p += 8;
    enqueue_seq = wmqb_r_u64(p); p += 8;
    if (enqueue_seq == 0) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    expiry_sec = wmqb_r_u32(p); p += 4;
    topic_len = wmqb_r_u16(p); p += 2;
    if ((word32)(end - p) < (word32)topic_len + 4) {
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }

    o = wmqb_restore_find_orphan(broker, key, cid_len);
    if (o == NULL) {
        /* OUTQ record without a matching session - orphan record
         * leakage. Skip but keep the on-disk record intact; a wipe
         * pass would clean these up. */
        return MQTT_CODE_ERROR_NOT_FOUND;
    }

    e = (BrokerOutPub*)WOLFMQTT_MALLOC(sizeof(*e));
    if (e == NULL) {
        return MQTT_CODE_ERROR_MEMORY;
    }
    XMEMSET(e, 0, sizeof(*e));
    e->topic = (char*)WOLFMQTT_MALLOC((size_t)topic_len + 1);
    if (e->topic == NULL) {
        WOLFMQTT_FREE(e);
        return MQTT_CODE_ERROR_MEMORY;
    }
    XMEMCPY(e->topic, p, topic_len);
    e->topic[topic_len] = '\0';
    p += topic_len;

    payload_len = wmqb_r_u32(p); p += 4;
    if ((word32)(end - p) < payload_len ||
            (word32)(end - p) - payload_len < 4) {
        wmqb_force_zero(e->topic, (word32)topic_len + 1);
        WOLFMQTT_FREE(e->topic);
        WOLFMQTT_FREE(e);
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    props_len = wmqb_r_u32(p + payload_len);
    if ((word32)(end - p) - payload_len - 4 != props_len) {
        wmqb_force_zero(e->topic, (word32)topic_len + 1);
        WOLFMQTT_FREE(e->topic);
        WOLFMQTT_FREE(e);
        return MQTT_CODE_ERROR_MALFORMED_DATA;
    }
    if (payload_len > 0) {
        e->payload = (byte*)WOLFMQTT_MALLOC(payload_len);
        if (e->payload == NULL) {
            wmqb_force_zero(e->topic, (word32)topic_len + 1);
            WOLFMQTT_FREE(e->topic);
            WOLFMQTT_FREE(e);
            return MQTT_CODE_ERROR_MEMORY;
        }
        XMEMCPY(e->payload, p, payload_len);
    }
    e->payload_len = payload_len;
    e->has_expiry = (byte)(flags & 0x01);
    p += payload_len + 4;
#ifdef WOLFMQTT_V5
    rc = BrokerOutPub_DecodeProps(e, p, props_len);
    if (rc != 0) {
        if (e->payload != NULL) {
            wmqb_force_zero(e->payload, payload_len);
            WOLFMQTT_FREE(e->payload);
        }
        wmqb_force_zero(e->topic, (word32)topic_len + 1);
        WOLFMQTT_FREE(e->topic);
        WOLFMQTT_FREE(e);
        return (rc == MQTT_CODE_ERROR_MEMORY) ? rc :
            MQTT_CODE_ERROR_MALFORMED_DATA;
    }
#endif
    e->qos = (MqttQoS)qos;
    e->packet_id = packet_id;
    e->retain = retain;
    e->state = state;
    e->enq_time = (WOLFMQTT_BROKER_TIME_T)enq_time;
    e->enqueue_seq = enqueue_seq;
    e->expiry_sec = expiry_sec;
    e->protocol_level = protocol_level;
    e->retransmit_dup = retransmit_dup;

    /* Packet Identifiers can wrap and timestamps can tie or move backward. */
    prev_link = &o->out_q_head;
    iter = o->out_q_head;
    while (iter != NULL) {
        if (iter->enqueue_seq < e->enqueue_seq) {
            prev_link = &iter->next;
            iter = iter->next;
            continue;
        }
        break;
    }
    e->next = iter;
    *prev_link = e;
    if (iter == NULL) {
        o->out_q_tail = e;
    }
    o->out_q_count++;
    if (state == BROKER_OUTQ_PUBLISH_SENT ||
            state == BROKER_OUTQ_PUBREL_SENT) {
        o->out_q_inflight++;
    }
    return 0;
}

static int wmqb_iter_outq_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_restore_ctx* c = (struct wmqb_restore_ctx*)cb_ctx;
    int rc;
    rc = wmqb_decode_and_insert_outq(c->broker, key, key_len, blob,
            blob_len);
    if (rc == 0) {
        c->loaded++;
        return 0;
    }
    return wmqb_restore_record_failed(c, rc);
}

/* Sweep orphans whose v5 Session Expiry has elapsed. Cascades to subs
 * and OUTQ records via the existing helpers. */
static void wmqb_restore_expiry_sweep(MqttBroker* broker)
{
    BrokerOrphanSession* cur = broker->orphan_sessions;
    WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
    while (cur != NULL) {
        BrokerOrphanSession* next = cur->next;
        /* Sign-safe elapsed-time check. The unsigned subtraction would
         * wrap to a huge positive value if the wall clock has stepped
         * backward since orphan_since was stamped (NTP step, RTC reset
         * on embedded targets); guard with the > test so a backward
         * jump never causes a spurious expiry. */
        if (cur->session_expiry_sec != 0xFFFFFFFFu &&
                now >= cur->orphan_since &&
                (cur->session_expiry_sec == 0 ||
                 (word64)(now - cur->orphan_since) >
                    (word64)cur->session_expiry_sec)) {
            WMQB_LOG_INFO(broker,
                "broker: persist expired session client_id=%s "
                "(expiry=%us)",
                BrokerLog_Sanitize(cur->client_id),
                (unsigned)cur->session_expiry_sec);
            /* Shared teardown lives in mqtt_broker.c so the eviction
             * path and this expiry-sweep path can't drift. Drops
             * persisted records, the orphan's still-NULL-bound subs,
             * and unlinks + frees the orphan slot. */
            BrokerOrphan_DropFull(broker, cur);
        }
        cur = next;
    }
}
#endif /* !WOLFMQTT_STATIC_MEMORY */

#ifdef WOLFMQTT_STATIC_MEMORY
static void wmqb_restore_expiry_sweep(MqttBroker* broker)
{
    WOLFMQTT_BROKER_TIME_T now = WOLFMQTT_BROKER_GET_TIME_S();
    int i;

    for (i = 0; i < BROKER_MAX_STATIC_ORPHAN_SESSIONS; i++) {
        BrokerStaticOrphanSession* orphan = &broker->static_orphans[i];
        if (!orphan->in_use || orphan->session_expiry_sec == 0xFFFFFFFFu ||
                now < orphan->orphan_since ||
                (orphan->session_expiry_sec != 0 &&
                 (word64)(now - orphan->orphan_since) <=
                    (word64)orphan->session_expiry_sec)) {
            continue;
        }
        BrokerStaticOrphan_DropFull(broker, orphan);
    }
}
#endif

/* -------------------------------------------------------------------------- */
/* Schema-mismatch wipe                                                       */
/*                                                                            */
/* Walks each namespace, collects every key into a heap-grown list, then      */
/* deletes them one by one. Two-pass to avoid mutating the backend during     */
/* iteration. Only attempts the wipe when the backend implements both         */
/* kv_iter and kv_del; otherwise it deletes nothing and logs no warning (the  */
/* caller still re-stamps META), so old records stay in place and new records */
/* overwrite by key as they arrive.                                           */
/* -------------------------------------------------------------------------- */
#ifndef WOLFMQTT_STATIC_MEMORY
/* wmqb_wipe_key struct defined above (shared with DelOutQueue). */

struct wmqb_wipe_ctx {
    struct wmqb_wipe_key* head;
    int collected;
    int alloc_failed;
};

static int wmqb_wipe_iter_cb(const byte* key, word16 key_len,
    const byte* blob, word32 blob_len, void* cb_ctx)
{
    struct wmqb_wipe_ctx* wc = (struct wmqb_wipe_ctx*)cb_ctx;
    struct wmqb_wipe_key* node;
    (void)blob; (void)blob_len;
    node = (struct wmqb_wipe_key*)WOLFMQTT_MALLOC(sizeof(*node));
    if (node == NULL) {
        wc->alloc_failed = 1;
        return 1; /* stop iteration; partial wipe is still useful */
    }
    node->key = (byte*)WOLFMQTT_MALLOC(key_len);
    if (node->key == NULL) {
        WOLFMQTT_FREE(node);
        wc->alloc_failed = 1;
        return 1;
    }
    XMEMCPY(node->key, key, key_len);
    node->key_len = key_len;
    node->next = wc->head;
    wc->head = node;
    wc->collected++;
    return 0;
}

/* Delete every record in one namespace. Returns the number deleted, or the
 * first iterator, allocation, deletion or sync failure. */
static int wmqb_wipe_ns(MqttBroker* broker, byte ns)
{
    const MqttBrokerPersistHooks* h = broker->persist;
    struct wmqb_wipe_ctx wc;
    struct wmqb_wipe_key* cur;
    int deleted = 0;
    int rc;
    int del_rc;
    int sync_rc;

    if (h->kv_iter == NULL || h->kv_del == NULL) {
        return 0;
    }
    XMEMSET(&wc, 0, sizeof(wc));
    rc = h->kv_iter(h->ctx, ns, wmqb_wipe_iter_cb, &wc);
    if (rc == 0 && wc.alloc_failed) {
        rc = MQTT_CODE_ERROR_MEMORY;
    }
    cur = wc.head;
    while (cur != NULL) {
        struct wmqb_wipe_key* next = cur->next;
        del_rc = h->kv_del(h->ctx, ns, cur->key, cur->key_len);
        if (del_rc == 0) {
            deleted++;
        }
        else if (rc == 0) {
            rc = del_rc;
        }
        WOLFMQTT_FREE(cur->key);
        WOLFMQTT_FREE(cur);
        cur = next;
    }
    if (h->sync != NULL) {
        sync_rc = h->sync(h->ctx);
        if (rc == 0) {
            rc = sync_rc;
        }
    }
    return (rc != 0) ? rc : deleted;
}
#endif /* !WOLFMQTT_STATIC_MEMORY */

static int wmqb_wipe_all(MqttBroker* broker)
{
#ifdef WOLFMQTT_STATIC_MEMORY
    /* Static-memory builds typically pair with backends that lack a
     * full kv_iter (e.g., raw flash). Skip the active wipe; new records
     * overwrite by key as they arrive, and orphan files linger
     * harmlessly. */
    WMQB_LOG_INFO(broker,
        "broker: persist wipe skipped (STATIC_MEMORY mode)");
    return 0;
#else
    /* META goes last: if the wipe stops early, the mismatched META is still
     * there and the next restore repeats the wipe instead of treating the
     * leftover records as a first run. */
    static const byte wipe_order[] = {
        BROKER_PERSIST_NS_SESSION, BROKER_PERSIST_NS_SUBS,
        BROKER_PERSIST_NS_RETAINED, BROKER_PERSIST_NS_OUTQ,
        BROKER_PERSIST_NS_META
    };
    int total = 0;
    int rc;
    size_t i;

    if (broker == NULL || broker->persist == NULL) {
        return 0;
    }
    for (i = 0; i < sizeof(wipe_order); i++) {
        rc = wmqb_wipe_ns(broker, wipe_order[i]);
        if (rc < 0) {
            WMQB_LOG_ERR(broker, "broker: persist wipe ns=%u failed rc=%d",
                (unsigned)wipe_order[i], rc);
            return rc;
        }
        total += rc;
    }
    WMQB_LOG_INFO(broker, "broker: persist wipe deleted=%d", total);
    return total;
#endif
}

/* Restore runs once for each initialized broker. */
int BrokerPersist_Restore(MqttBroker* broker)
{
    const MqttBrokerPersistHooks* h;
    int rc;
    int meta_present = 0;
    struct wmqb_restore_ctx ctx;

    if (broker == NULL || broker->persist == NULL) {
        return 0;
    }
    if (broker->persist_restored) {
        return 0;
    }
    h = broker->persist;

    /* A missing required hook is a configuration error. Reject it here:
     * wmqb_meta_check reports it as BAD_ARG, which below means a schema
     * mismatch and would wipe every valid record. */
    if (h->kv_get == NULL || h->kv_put == NULL
    #ifdef WOLFMQTT_BROKER_PERSIST_ENCRYPT
            || h->derive_key == NULL
    #endif
            ) {
        WMQB_LOG_ERR(broker,
            "broker: persist hooks incomplete - aborting restore");
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_BAD_ARG);
    }

    rc = wmqb_meta_check(broker, &meta_present);
    if (rc == MQTT_CODE_ERROR_MALFORMED_DATA ||
            rc == MQTT_CODE_ERROR_BAD_ARG) {
        /* Schema or magic mismatch. Wipe-and-restart per the chosen
         * policy: iterate every namespace, delete every record
         * (dynamic memory builds only; static builds skip the wipe
         * in wmqb_wipe_all), restamp META. New records get written
         * fresh as activity resumes. (MALFORMED_DATA = unreadable
         * header or META: short read, bad magic, body_len past the
         * buffer, or decrypt/size failure from wmqb_kv_get_decrypt_meta;
         * BAD_ARG = schema version, record kind or wrap_mode mismatch
         * from wmqb_read_header.) */
        WMQB_LOG_ERR(broker,
            "broker: persist schema mismatch - wiping all records");
        rc = wmqb_wipe_all(broker);
        if (rc < 0) {
            /* Leave the old META so the next start retries the wipe. */
            return rc;
        }
        rc = wmqb_meta_write(broker);
        if (rc == 0) {
            broker->persist_restored = 1;
        }
        return rc;
    }
    if (rc != 0) {
        /* Real backend error (I/O failure, permission denied, etc.).
         * Refuse to start so the operator sees the failure rather than
         * proceeding as if persistence were healthy. */
        WMQB_LOG_ERR(broker,
            "broker: persist META read failed rc=%d - aborting restore",
            rc);
        return rc;
    }
    if (!meta_present) {
        /* First run - no state to restore. Just stamp META. */
        rc = wmqb_meta_write(broker);
        if (rc == 0) {
            broker->persist_restored = 1;
        }
        return rc;
    }

#ifdef WOLFMQTT_STATIC_MEMORY
    rc = wmqb_static_prune_expired_sessions(broker);
    if (rc != 0) {
        WMQB_LOG_ERR(broker,
            "broker: persist expired-session cleanup failed rc=%d", rc);
        return rc;
    }
#endif

    XMEMSET(&ctx, 0, sizeof(ctx));
    ctx.broker = broker;
    /* Sessions first so subs and OUTQ entries can find their owner. */
    if (h->kv_iter != NULL) {
        rc = wmqb_kv_iter(broker, BROKER_PERSIST_NS_SESSION,
            wmqb_iter_session_cb, &ctx);
        if (rc == 0) {
            rc = ctx.fatal_rc;
        }
        if (rc != 0) {
            WMQB_LOG_ERR(broker,
                "broker: persist restore sessions failed rc=%d", rc);
#ifndef WOLFMQTT_STATIC_MEMORY
            wmqb_free_ended_list(ctx.ended);
            ctx.ended = NULL;
#endif
            BrokerPersist_RestoreRollback(broker);
            return rc;
        }
#ifndef WOLFMQTT_STATIC_MEMORY
        /* Session iteration succeeded; drop the persisted records of Sessions
         * that ended before this restart. Best-effort - a delete failure is
         * deferred to the next restore and must not fail startup. */
        wmqb_restore_drop_ended(broker, ctx.ended);
        ctx.ended = NULL;
#endif
        WMQB_LOG_INFO(broker,
            "broker: persist restore sessions loaded=%d skipped=%d",
            ctx.loaded, ctx.skipped);
        ctx.loaded = 0;
        ctx.skipped = 0;
    }
#ifdef WOLFMQTT_BROKER_RETAINED
    wmqb_restore_purge_expired_retained(broker);
    if (h->kv_iter != NULL) {
        rc = wmqb_kv_iter(broker, BROKER_PERSIST_NS_RETAINED,
            wmqb_iter_retained_cb, &ctx);
        if (rc == 0) {
            rc = ctx.fatal_rc;
        }
        if (rc != 0) {
            WMQB_LOG_ERR(broker,
                "broker: persist restore retained failed rc=%d", rc);
            BrokerPersist_RestoreRollback(broker);
            return rc;
        }
        WMQB_LOG_INFO(broker,
            "broker: persist restore retained loaded=%d skipped=%d",
            ctx.loaded, ctx.skipped);
        ctx.loaded = 0;
        ctx.skipped = 0;
    }
#endif
    if (h->kv_iter != NULL) {
        rc = wmqb_kv_iter(broker, BROKER_PERSIST_NS_SUBS,
            wmqb_iter_subs_cb, &ctx);
        if (rc == 0) {
            rc = ctx.fatal_rc;
        }
        if (rc != 0) {
            WMQB_LOG_ERR(broker,
                "broker: persist restore subs failed rc=%d", rc);
            BrokerPersist_RestoreRollback(broker);
            return rc;
        }
        WMQB_LOG_INFO(broker,
            "broker: persist restore subs loaded=%d skipped=%d",
            ctx.loaded, ctx.skipped);
        ctx.loaded = 0;
        ctx.skipped = 0;
    }
#ifndef WOLFMQTT_STATIC_MEMORY
    if (h->kv_iter != NULL) {
        rc = wmqb_kv_iter(broker, BROKER_PERSIST_NS_OUTQ,
            wmqb_iter_outq_cb, &ctx);
        if (rc == 0) {
            rc = ctx.fatal_rc;
        }
        if (rc != 0) {
            WMQB_LOG_ERR(broker,
                "broker: persist restore outq failed rc=%d", rc);
            BrokerPersist_RestoreRollback(broker);
            return rc;
        }
        WMQB_LOG_INFO(broker,
            "broker: persist restore outq loaded=%d skipped=%d",
            ctx.loaded, ctx.skipped);
    }
#endif
    /* v5 Session Expiry sweep: drop any orphan whose session_expiry has
     * elapsed since orphan_since was stamped. Cascades to its subs and
     * persisted OUTQ records via the existing helpers. */
    wmqb_restore_expiry_sweep(broker);
    broker->persist_restored = 1;
    return 0;
}

#endif /* WOLFMQTT_BROKER_PERSIST */
