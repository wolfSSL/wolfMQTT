/* mqtt_socket.c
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

#ifdef ENABLE_MQTT_CURL
    #include <curl/curl.h>
#endif

#include "wolfmqtt/mqtt_client.h"
#include "wolfmqtt/mqtt_socket.h"

/* Options */
#ifdef WOLFMQTT_NO_STDIO
    #undef WOLFMQTT_DEBUG_SOCKET
#endif

/* lwip */
#ifdef WOLFSSL_LWIP
    #undef read
    #undef write
    #undef connect
#endif


/* Public Functions */
#if defined(ENABLE_MQTT_TLS) && !defined(ENABLE_MQTT_CURL)
/* Return 1 for an IP literal, 0 for a DNS name, or -1 for an ambiguous
 * numeric address. Network resolvers accept legacy IPv4 spellings such as
 * 0x7f.0.0.1; these must not be authenticated as DNS names. */
static int MqttSocket_HostType(const char* host)
{
    const char* p = host;
    int numeric = 1;
    int has_colon = 0;
    int dots = 0;
    int digits = 0;
    int hex_address = 0;
    int hex_only = 1;
    unsigned int value = 0;

    if (host == NULL || *host == '\0') {
        return -1;
    }
    while (*p != '\0') {
        if (*p == '[' || *p == ']' || *p == '%') {
            return -1;
        }
        if (*p == ':') {
            has_colon = 1;
        }
        if (*p == '0' && (p == host || p[-1] == '.') &&
                (p[1] == 'x' || p[1] == 'X')) {
            hex_address = 1;
        }
        if (!((*p >= '0' && *p <= '9') ||
                (*p >= 'a' && *p <= 'f') ||
                (*p >= 'A' && *p <= 'F') ||
                *p == 'x' || *p == 'X' || *p == '.')) {
            hex_only = 0;
        }
        if ((*p < '0' || *p > '9') && *p != '.') {
            numeric = 0;
        }
        p++;
    }
    if (has_colon) {
        return 1;
    }
    if (hex_address && hex_only) {
        return -1;
    }
    if (!numeric) {
        return 0;
    }
    for (p = host; *p != '\0'; p++) {
        if (*p == '.') {
            if (digits == 0 || ++dots > 3) {
                return -1;
            }
            digits = 0;
            value = 0;
        }
        else {
            if (digits == 0 && *p == '0' && p[1] >= '0' && p[1] <= '9') {
                return -1;
            }
            value = value * 10U + (unsigned int)(*p - '0');
            if (++digits > 3 || value > 255U) {
                return -1;
            }
        }
    }
    return (dots == 3 && digits > 0) ? 1 : -1;
}

int MqttSocket_TlsSocketReceive(WOLFSSL* ssl, char *buf, int sz,
    void *ptr)
{
    int rc;
    MqttClient *client = (MqttClient*)ptr;
    (void)ssl; /* Not used */

    rc = client->net->read(client->net->context, (byte*)buf, sz,
        client->tls.timeout_ms_read);

    /* save network read response */
    client->tls.sockRcRead = rc;

    if (rc == 0 || rc == MQTT_CODE_ERROR_TIMEOUT || rc == MQTT_CODE_STDIN_WAKE
                                                 || rc == MQTT_CODE_CONTINUE) {
        rc = WOLFSSL_CBIO_ERR_WANT_READ;
    }
    else if (rc < 0) {
        rc = WOLFSSL_CBIO_ERR_GENERAL;
    }
    return rc;
}

int MqttSocket_TlsSocketSend(WOLFSSL* ssl, char *buf, int sz,
    void *ptr)
{
    int rc;
    MqttClient *client = (MqttClient*)ptr;
    (void)ssl; /* Not used */

    rc = client->net->write(client->net->context, (byte*)buf, sz,
        client->tls.timeout_ms_write);

    /* save network write response */
    client->tls.sockRcWrite = rc;

    if (rc == 0 || rc == MQTT_CODE_ERROR_TIMEOUT || rc == MQTT_CODE_CONTINUE) {
        rc = WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    else if (rc < 0) {
        rc = WOLFSSL_CBIO_ERR_GENERAL;
    }
    return rc;
}
#endif /* ENABLE_MQTT_TLS && !ENABLE_MQTT_CURL */

int MqttSocket_Init(MqttClient *client, MqttNet *net)
{
    int rc = MQTT_CODE_ERROR_BAD_ARG;
    if (client) {
        client->net = net;
        MqttClient_Flags(client, (MQTT_CLIENT_FLAG_IS_CONNECTED |
            MQTT_CLIENT_FLAG_IS_TLS), 0);;
    #if defined(ENABLE_MQTT_TLS) && !defined(ENABLE_MQTT_CURL)
        client->tls.ctx = NULL;
        client->tls.ssl = NULL;
        client->tls.timeout_ms_read = client->cmd_timeout_ms;
        client->tls.timeout_ms_write = client->cmd_timeout_ms;
    #endif

        /* Validate callbacks are not null! */
        if (net && net->connect && net->read && net->write && net->disconnect) {
        #ifdef ENABLE_MQTT_CURL
            if (!client->curl_initialized) {
                CURLcode curl_rc = curl_global_init(CURL_GLOBAL_DEFAULT);
                if (curl_rc != CURLE_OK) {
                    return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_CURL);
                }
                client->curl_initialized = 1;
            }
        #endif
            rc = MQTT_CODE_SUCCESS;
        }
    }
    return rc;
}

/* Saturate rather than overflow: the broker never resets its read total. */
static int MqttSocket_AddTotal(int total, int len)
{
    word32 sum = 0;

    if (total > 0) {
        sum = (word32)total;
    }
    /* both terms are non-negative ints, so this cannot wrap */
    sum += (word32)len;
    if (sum > (word32)0x7FFFFFFF) {
        sum = (word32)0x7FFFFFFF;
    }
    return (int)sum;
}

static int MqttSocket_WriteDo(MqttClient *client, const byte* buf, int buf_len,
    int timeout_ms)
{
    int rc;

#if defined(ENABLE_MQTT_TLS) && !defined(ENABLE_MQTT_CURL)
    if (MqttClient_Flags(client,0,0) & MQTT_CLIENT_FLAG_IS_TLS) {
        client->tls.timeout_ms_write = timeout_ms;
        client->tls.sockRcWrite = 0; /* init value */

        rc = wolfSSL_write(client->tls.ssl, (char*)buf, buf_len);
        if (rc <= 0) {
            int error = wolfSSL_get_error(client->tls.ssl, rc);
            client->tls.lastError = error;
        #ifdef WOLFMQTT_DEBUG_SOCKET
            if (error != WOLFSSL_ERROR_WANT_WRITE
            #ifdef WOLFSSL_ASYNC_CRYPT
                && error != WC_PENDING_E
            #endif
            ) {
                PRINTF("MqttSocket_WriteDo: SSL Error=%d (rc %d, sockrc %d)",
                    error, rc, client->tls.sockRcWrite);
            }
        #endif

            /* return code from net callback */
            rc = client->tls.sockRcWrite;
        #ifdef WOLFSSL_ASYNC_CRYPT
            if (error == WC_PENDING_E) {
                rc = MQTT_CODE_CONTINUE;
            }
            else
        #endif
            /* A closed or failed session must not look like a retryable
             * zero-byte write. */
            if (rc >= 0 && error != WOLFSSL_ERROR_WANT_WRITE &&
                    error != WOLFSSL_ERROR_WANT_READ) {
                rc = MQTT_CODE_ERROR_NETWORK;
            }
        }
    }
    else
#endif /* ENABLE_MQTT_TLS && !ENABLE_MQTT_CURL */
    {
        rc = client->net->write(client->net->context, buf, buf_len,
            timeout_ms);
    }

#ifdef WOLFMQTT_DEBUG_SOCKET
    if (rc != 0 && rc != MQTT_CODE_CONTINUE) { /* hide in non-blocking case */
        PRINTF("MqttSocket_Write: Len=%d, Rc=%d", buf_len, rc);
    }
#endif

    return rc;
}

int MqttSocket_Write(MqttClient *client, const byte* buf, int buf_len,
    int timeout_ms)
{
    int rc;
    int remain;

    /* Validate arguments */
    if (client == NULL || client->net == NULL || client->net->write == NULL ||
        buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    /* check for buffer position overflow */
    if (client->write.pos < 0 || client->write.pos >= buf_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    /* Track bytes left in a local the net callback cannot reach */
    remain = buf_len - client->write.pos;

#ifdef WOLFMQTT_NONBLOCK
    rc = MqttSocket_WriteDo(client, &buf[buf_len - remain], remain, timeout_ms);
    if (rc >= 0) {
        /* Clamp return value: write callback is user-provided and may
         * return more than the requested length */
        if (rc > remain) {
            rc = remain;
        }
        remain -= rc;
        client->write.pos = buf_len - remain;
        client->write.total = MqttSocket_AddTotal(client->write.total, rc);
        if (remain > 0) {
            rc = MQTT_CODE_CONTINUE;
        }
    }

#else
    do {
        rc = MqttSocket_WriteDo(client, &buf[buf_len - remain], remain,
            timeout_ms);
        if (rc <= 0) {
            break;
        }
        /* Clamp return value: write callback is user-provided and may
         * return more than the requested length */
        if (rc > remain) {
            rc = remain;
        }
        remain -= rc;
        client->write.pos = buf_len - remain;
        client->write.total = MqttSocket_AddTotal(client->write.total, rc);
    } while (remain > 0);
    /* A blocking write that makes no progress cannot finish the packet;
     * returning 0 would read as success to callers. */
    if (rc == 0) {
        rc = MQTT_TRACE_ERROR(MQTT_CODE_ERROR_NETWORK);
    }
#endif /* WOLFMQTT_NONBLOCK */

    /* handle return code */
    if (rc > 0) {
        /* return length write and reset position */
        rc = buf_len - remain;
        client->write.pos = 0;
    }

    return rc;
}

static int MqttSocket_ReadDo(MqttClient *client, byte* buf, int buf_len,
    int timeout_ms)
{
    int rc;

#if defined(ENABLE_MQTT_TLS) && !defined(ENABLE_MQTT_CURL)
    if (MqttClient_Flags(client,0,0) & MQTT_CLIENT_FLAG_IS_TLS) {
        client->tls.timeout_ms_read = timeout_ms;
        client->tls.sockRcRead = 0; /* init value */

        rc = wolfSSL_read(client->tls.ssl, (char*)buf, buf_len);
        if (rc <= 0) {
            int error = wolfSSL_get_error(client->tls.ssl, rc);
            client->tls.lastError = error;
        #ifdef WOLFMQTT_DEBUG_SOCKET
            if (error != WOLFSSL_ERROR_WANT_READ
            #ifdef WOLFSSL_ASYNC_CRYPT
                && error != WC_PENDING_E
            #endif
            ) {
                PRINTF("MqttSocket_ReadDo: SSL Error=%d (rc %d, sockrc %d)",
                    error, rc, client->tls.sockRcRead);
            }
        #endif

            /* return code from net callback */
            rc = client->tls.sockRcRead;
        #ifdef WOLFSSL_ASYNC_CRYPT
            if (error == WC_PENDING_E) {
                rc = MQTT_CODE_CONTINUE;
            }
            else
        #endif
            /* used with compatibility layer to communicate peer close */
            if (error == WOLFSSL_ERROR_ZERO_RETURN) {
                rc = MQTT_CODE_ERROR_NETWORK;
            }
            /* A closed or failed session must not look like a retryable
             * zero-byte read. */
            else if (rc >= 0 && error != WOLFSSL_ERROR_WANT_READ &&
                    error != WOLFSSL_ERROR_WANT_WRITE) {
                rc = MQTT_CODE_ERROR_NETWORK;
            }
        }
    }
    else
#endif /* ENABLE_MQTT_TLS && !ENABLE_MQTT_CURL */
    {
        rc = client->net->read(client->net->context, buf, buf_len, timeout_ms);
    }

#ifdef WOLFMQTT_DEBUG_SOCKET
    if (rc != 0 && rc != MQTT_CODE_CONTINUE) { /* hide in non-blocking case */
        PRINTF("MqttSocket_ReadDo: Len=%d, Rc=%d", buf_len, rc);
    }
#endif

    return rc;
}

int MqttSocket_Read(MqttClient *client, byte* buf, int buf_len, int timeout_ms)
{
    int rc;
    int remain;

    /* Validate arguments */
    if (client == NULL || client->net == NULL || client->net->read == NULL ||
        buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    /* check for buffer position overflow */
    if (client->read.pos < 0 || client->read.pos >= buf_len) {
        return MQTT_TRACE_ERROR(MQTT_CODE_ERROR_OUT_OF_BUFFER);
    }
    /* Track bytes left in a local the net callback cannot reach */
    remain = buf_len - client->read.pos;

#ifdef WOLFMQTT_NONBLOCK
    rc = MqttSocket_ReadDo(client, &buf[buf_len - remain], remain, timeout_ms);
    if (rc >= 0) {
        /* Clamp return value: read callback is user-provided and may
         * return more than the requested length */
        if (rc > remain) {
            rc = remain;
        }
        remain -= rc;
        client->read.pos = buf_len - remain;
        client->read.total = MqttSocket_AddTotal(client->read.total, rc);
        if (remain > 0) {
            rc = MQTT_CODE_CONTINUE;
        }
    }

#else
    do {
        rc = MqttSocket_ReadDo(client, &buf[buf_len - remain], remain,
            timeout_ms);
        if (rc <= 0) {
            break;
        }
        /* Clamp return value: read callback is user-provided and may
         * return more than the requested length */
        if (rc > remain) {
            rc = remain;
        }
        remain -= rc;
        client->read.pos = buf_len - remain;
        client->read.total = MqttSocket_AddTotal(client->read.total, rc);
    } while (remain > 0);
#endif /* WOLFMQTT_NONBLOCK */

    /* handle return code */
    if (rc > 0) {
        /* return length read and reset position */
        rc = buf_len - remain;
        client->read.pos = 0;
    }

    return rc;
}

#ifdef WOLFMQTT_SN
int MqttSocket_Peek(MqttClient *client, byte* buf, int buf_len, int timeout_ms)
{
    int rc;

    /* Validate arguments */
    if (client == NULL || client->net == NULL || client->net->peek == NULL ||
        buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    /* A peek always fills buf from offset 0 and starts a new packet, so
     * read.pos does not bound it; it is reset below. */
    rc = client->net->peek(client->net->context, buf, buf_len, timeout_ms);
    if (rc > 0) {
    #ifdef WOLFMQTT_DEBUG_SOCKET
        PRINTF("MqttSocket_Peek: Len=%d, Rc=%d", buf_len, rc);
    #endif

        /* return length read and reset position */
        client->read.pos = 0;
    }

    return rc;
}
#endif /* WOLFMQTT_SN */

int MqttSocket_Connect(MqttClient *client, const char* host, word16 port,
    int timeout_ms, int use_tls, MqttTlsCb cb)
{
    int rc = MQTT_CODE_SUCCESS;

    /* Validate arguments */
    if (client == NULL || client->net == NULL ||
        client->net->connect == NULL) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

#ifndef ENABLE_MQTT_TLS
    /* cannot use TLS unless ENABLE_MQTT_TLS is defined */
    if (use_tls) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }
#endif

    if ((MqttClient_Flags(client, 0, 0) & MQTT_CLIENT_FLAG_IS_CONNECTED) == 0) {
        /* Validate port */
        if (port == 0) {
            port = (use_tls) ? MQTT_SECURE_PORT : MQTT_DEFAULT_PORT;
        }

        /* Connect to host */
        rc = client->net->connect(client->net->context, host, port, timeout_ms);
        if (rc != MQTT_CODE_SUCCESS) {
            return rc;
        }
        /* A fresh Network Connection has sent no CONNECT yet, so the
         * [MQTT-3.1.0-2] once-per-connection guard starts over here. Clearing
         * on connect as well as on disconnect keeps the handshake state
         * correct for an application that reconnects without routing through
         * MqttClient_NetDisconnect. */
        MqttClient_Flags(client,
            (MQTT_CLIENT_FLAG_CONNECT_SENT |
             MQTT_CLIENT_FLAG_DISCONNECT_SENT |
             MQTT_CLIENT_FLAG_AUTH_PENDING |
             MQTT_CLIENT_FLAG_STREAM_LOST),
            MQTT_CLIENT_FLAG_IS_CONNECTED);
    }

#if defined(ENABLE_MQTT_TLS) && !defined(ENABLE_MQTT_CURL)
    if (use_tls) {
        /* Clear any previous TLS error */
        client->tls.lastError = 0;

        if (client->tls.ctx == NULL) {
        #ifdef DEBUG_WOLFSSL
            wolfSSL_Debugging_ON();
        #endif

            /* Setup the WolfSSL library */
            rc = wolfSSL_Init();
            if (rc == WOLFSSL_SUCCESS) {
                /* Record that this client incremented wolfSSL's global init
                 * refcount so only it calls wolfSSL_Cleanup() on disconnect,
                 * never tearing down wolfSSL for sibling clients. */
                MqttClient_Flags(client, 0, MQTT_CLIENT_FLAG_WOLFSSL_INIT);
            }

            /* Issue callback to allow setup of the wolfSSL_CTX and cert
               verification settings */
            if ((rc == WOLFSSL_SUCCESS) && (cb != NULL)) {
                rc = cb(client);
            }
            if (rc != WOLFSSL_SUCCESS) {
                rc = MQTT_CODE_ERROR_TLS_CONNECT;
                goto exit;
            }
        }

        /* Create and initialize the WOLFSSL_CTX structure */
        if (client->tls.ctx == NULL) {
            /* Use defaults */
            /* Use highest available and allow downgrade. If wolfSSL is built
             *  with old TLS support, it is possible for a server to force a
             *  downgrade to an insecure version. */
            if (!(MqttClient_Flags(client,0,0) & MQTT_CLIENT_FLAG_IS_DTLS)) {
                client->tls.ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
            }
    #ifdef WOLFSSL_DTLS
            else {
                client->tls.ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
            }
    #endif
            if (client->tls.ctx == NULL) {
                rc = MQTT_CODE_ERROR_TLS_CONNECT;
                goto exit;
            }
            wolfSSL_CTX_set_verify(client->tls.ctx, WOLFSSL_VERIFY_NONE, 0);
            MqttClient_Flags(client, 0, MQTT_CLIENT_FLAG_TLS_DEFAULT_CTX);
        #ifdef WOLFMQTT_DEBUG_SOCKET
            PRINTF("Warning: TLS set to VERIFY_NONE. Use MqttClient_SetTlsCb "
                "to set peer verification in production");
        #endif
        #ifndef NO_DH
            /* Only for the library's own context: a context the TLS callback
             * built keeps its own minimum DH key size rather than having it
             * lowered to this default. */
            if (wolfSSL_CTX_SetMinDhKey_Sz(client->tls.ctx,
                    WOLF_TLS_DHKEY_BITS_MIN) != WOLFSSL_SUCCESS) {
                rc = MQTT_CODE_ERROR_TLS_CONNECT;
                goto exit;
            }
        #endif
        }

        /* Setup the IO callbacks */
        wolfSSL_CTX_SetIORecv(client->tls.ctx, MqttSocket_TlsSocketReceive);
        wolfSSL_CTX_SetIOSend(client->tls.ctx, MqttSocket_TlsSocketSend);

        if (client->tls.ssl == NULL) {
            client->tls.ssl = wolfSSL_new(client->tls.ctx);

            if (client->tls.ssl == NULL) {
                rc = MQTT_CODE_ERROR_TLS_CONNECT;
                goto exit;
            }
        } else {
            /* Since the user setup client->tls.ssl the IO callbacks didn't get
             * associated with this wolfSSL struct */
            wolfSSL_SSLSetIORecv(client->tls.ssl, MqttSocket_TlsSocketReceive);
            wolfSSL_SSLSetIOSend(client->tls.ssl, MqttSocket_TlsSocketSend);
        }
        /* Set the IO callback context */
        wolfSSL_SetIOReadCtx(client->tls.ssl, (void *)client);
        wolfSSL_SetIOWriteCtx(client->tls.ssl, (void *)client);

        if (client->ctx != NULL) {
            /* Store any app data for use by the tls verify callback*/
            wolfSSL_SetCertCbCtx(client->tls.ssl, client->ctx);
        }

        /* Verify the server identity against the destination before sending
         * MQTT credentials over the TLS connection. */
        if (!(MqttClient_Flags(client, 0, 0) &
                (MQTT_CLIENT_FLAG_TLS_CUSTOM_PEER_NAME |
                 MQTT_CLIENT_FLAG_TLS_DEFAULT_CTX |
                 MQTT_CLIENT_FLAG_TLS_SKIP_HOST_CHECK))) {
            int host_type = MqttSocket_HostType(host);

            if (host_type < 0) {
                rc = BAD_FUNC_ARG;
            }
            else if (host_type > 0) {
#if defined(WOLFSSL_IP_ALT_NAME) && defined(LIBWOLFSSL_VERSION_HEX) && \
    LIBWOLFSSL_VERSION_HEX >= 0x05009001
                rc = wolfSSL_check_ip_address(client->tls.ssl, host);
#else
                /* This wolfSSL build cannot verify an IP address SAN. */
                rc = NOT_COMPILED_IN;
#endif
            }
            else {
                rc = wolfSSL_check_domain_name(client->tls.ssl, host);
            }
            if (rc != WOLFSSL_SUCCESS) {
                client->tls.lastError = rc < 0 ? rc : BAD_FUNC_ARG;
                rc = MQTT_CODE_ERROR_TLS_CONNECT;
                goto exit;
            }
        }

        MqttClient_Flags(client, 0, MQTT_CLIENT_FLAG_IS_TLS);
        rc = wolfSSL_connect(client->tls.ssl);
        if (rc != WOLFSSL_SUCCESS) {
            /* Keep IS_TLS while the handshake is only paused (WANT_READ or
             * WANT_WRITE) so nothing written meanwhile goes out in plaintext
             * on the connected socket. A hard failure clears it in
             * MqttSocket_Disconnect below. */
            rc = MQTT_CODE_ERROR_TLS_CONNECT;
            goto exit;
        }

        rc = MQTT_CODE_SUCCESS;
  }

exit:
    /* Handle error case */
    if (rc != MQTT_CODE_SUCCESS) {
    #ifdef WOLFMQTT_DEBUG_SOCKET
        const char* errstr = "";
    #endif
        int errnum = 0;
        if (client->tls.ssl) {
            errnum = client->tls.lastError;
            if (errnum == 0) {
                errnum = wolfSSL_get_error(client->tls.ssl, 0);
            }
            if (   errnum == WOLFSSL_ERROR_WANT_READ
                || errnum == WOLFSSL_ERROR_WANT_WRITE
            #ifdef WOLFSSL_ASYNC_CRYPT
                || errnum == WC_PENDING_E
            #endif
            ) {
                return MQTT_CODE_CONTINUE;
            }
            /* Preserve the error to be used later, e.g. in net callback */
            client->tls.lastError = errnum;
        #ifdef WOLFMQTT_DEBUG_SOCKET
            errstr = wolfSSL_ERR_reason_error_string(errnum);
        #endif
        }

    #ifdef WOLFMQTT_DEBUG_SOCKET
        PRINTF("MqttSocket_TlsConnect Error %d: Num %d, %s",
            rc, errnum, errstr);
    #endif /* WOLFMQTT_DEBUG_SOCKET */

        /* Make sure we cleanup on error */
        MqttSocket_Disconnect(client);
    }

#else
    (void)cb;
#endif /* ENABLE_MQTT_TLS && !ENABLE_MQTT_CURL */

#ifdef WOLFMQTT_DEBUG_SOCKET
    PRINTF("MqttSocket_Connect: Rc=%d", rc);
#endif

    return rc;
}

int MqttSocket_Disconnect(MqttClient *client)
{
    int rc = MQTT_CODE_SUCCESS;
    if (client) {
    #if defined(ENABLE_MQTT_TLS)
        #if !defined(ENABLE_MQTT_CURL)
        if (client->tls.ssl) {
            wolfSSL_free(client->tls.ssl);
            client->tls.ssl = NULL;
        }
        if (client->tls.ctx) {
            wolfSSL_CTX_free(client->tls.ctx);
            client->tls.ctx = NULL;
        }
        /* Only balance a wolfSSL_Init() this client actually made; otherwise a
         * non-TLS disconnect could drive the global refcount to 0 and tear
         * wolfSSL down for other live clients in the same process. */
        if (MqttClient_Flags(client, 0, 0) & MQTT_CLIENT_FLAG_WOLFSSL_INIT) {
            wolfSSL_Cleanup();
            MqttClient_Flags(client, MQTT_CLIENT_FLAG_WOLFSSL_INIT, 0);
        }
        #endif
        MqttClient_Flags(client,
                (MQTT_CLIENT_FLAG_IS_TLS | MQTT_CLIENT_FLAG_IS_DTLS |
                 MQTT_CLIENT_FLAG_TLS_CUSTOM_PEER_NAME |
                 MQTT_CLIENT_FLAG_TLS_DEFAULT_CTX |
                 MQTT_CLIENT_FLAG_TLS_SKIP_HOST_CHECK), 0);
    #endif

        /* Make sure socket is closed */
        if (client->net && client->net->disconnect) {
            rc = client->net->disconnect(client->net->context);
        }
        /* The MQTT handshake belongs to the Network Connection being closed;
         * the next one must start with its own CONNECT [MQTT-3.1.0-1]. */
        MqttClient_Flags(client,
            (MQTT_CLIENT_FLAG_IS_CONNECTED | MQTT_CLIENT_FLAG_CONNECT_SENT |
             MQTT_CLIENT_FLAG_DISCONNECT_SENT |
             MQTT_CLIENT_FLAG_AUTH_PENDING |
             MQTT_CLIENT_FLAG_STREAM_LOST), 0);

    #ifdef ENABLE_MQTT_CURL
        if (client->curl_initialized) {
            curl_global_cleanup();
            client->curl_initialized = 0;
        }
    #endif
    }
#ifdef WOLFMQTT_DEBUG_SOCKET
    PRINTF("MqttSocket_Disconnect: Rc=%d", rc);
#endif

    /* Check for error */
    if (rc < 0) {
        rc = MQTT_CODE_ERROR_NETWORK;
    }

    return rc;
}
