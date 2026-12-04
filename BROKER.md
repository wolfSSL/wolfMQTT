# wolfMQTT Broker

wolfMQTT includes a lightweight MQTT broker suitable for embedded and resource-constrained environments. It serves both MQTT v3.1.1 and v5.0 clients, with optional TLS via wolfSSL, optional WebSocket transport, and optional encrypted persistence. The broker uses non-blocking sockets driven by a single `select()` loop, so it runs without threads.

## Features

* QoS 0, QoS 1, and QoS 2 publish/subscribe (full QoS 2 flow with PUBREC/PUBREL/PUBCOMP)
* Retained messages
* Last Will and Testament (LWT), including v5 Will Delay Interval
* Wildcard subscriptions (`+` and `#`)
* Username/password authentication
* MQTT v5 ordering and Receive Maximum (per-subscriber inflight shaping)
* TLS support (requires wolfSSL with `--enable-tls`)
* WebSocket / secure WebSocket transport (requires libwebsockets; see the WebSocket section of the main [README.md](README.md))
* Clean session handling with subscription persistence
* Keep-alive monitoring with automatic client disconnect
* Unique client ID enforcement (existing session takeover)
* Optional on-disk persistence of sessions, subscriptions, retained messages, and offline queues, with optional AES-GCM encryption-at-rest
* Static memory mode (`WOLFMQTT_STATIC_MEMORY`) for zero-malloc operation

## Quick start

With autotools:

```sh
./configure --enable-broker
make
./src/mqtt_broker -p 1883
```

With CMake:

```sh
cmake .. -DWOLFMQTT_BROKER=yes
cmake --build .
```

For TLS:

```sh
./configure --enable-broker --enable-tls
make
./src/mqtt_broker -p 8883 -t -A ca-cert.pem -K server-key.pem -c server-cert.pem
```

Run `./src/mqtt_broker -h` to see the options compiled into your build.

## Command-line options

```
usage: mqtt_broker [-p port] [-v level] [-u user] [-P pass]
                   [-t] [-s port] [-V ver] [-c cert] [-K key] [-A ca]
                   [-w port] [-wc cert] [-wK key] [-wA ca] [-D dir] [-E source]
```

| Option | Available when | Description |
|---|---|---|
| `-p <port>` | always | Plain (non-TLS) port (default: 1883) |
| `-v <level>` | always | Log level: 1=error, 2=info (default), 3=debug |
| `-u <user>` | auth build | Username for authentication |
| `-P <pass>` | auth build | Password for authentication |
| `-t` | TLS build | Enable the TLS listener |
| `-s <port>` | TLS build | TLS port (default: 8883) |
| `-V <ver>` | TLS build | TLS version: 12=TLS 1.2, 13=TLS 1.3 (default: auto) |
| `-c <file>` | TLS build | Server certificate file (PEM) |
| `-K <file>` | TLS build | Server private key file (PEM) |
| `-A <file>` | TLS build | CA certificate for mutual TLS (PEM) |
| `-w <port>` | WebSocket build | WebSocket listen port (enables WebSocket) |
| `-wc <file>` | WebSocket build | WSS server certificate file (PEM, enables WSS; requires `-wK`) |
| `-wK <file>` | WebSocket build | WSS server private key file (PEM; requires `-wc`) |
| `-wA <file>` | WebSocket build | CA certificate for WSS mutual TLS (PEM); clients without a certificate chaining to it are refused |
| `-D <dir>` | persist build | Persistent storage directory (enables persistence; default `/var/lib/wolfmqtt` on Linux or `/private/var/lib/wolfmqtt` on macOS) |
| `-E <source>` | encrypt + dev-key build | Encryption key source. Only `dev` is recognized, selecting the development hard-coded key. NOT FOR PRODUCTION. |

## Build options

All broker features are enabled by default and can be disabled at build time to reduce code and memory footprint on constrained platforms.

| Feature | Autotools | CMake | Define |
|---|---|---|---|
| Broker support | `--enable-broker` | `-DWOLFMQTT_BROKER=yes` | `WOLFMQTT_BROKER` |
| Retained messages | `--disable-broker-retained` | `-DWOLFMQTT_BROKER_RETAINED=no` | `WOLFMQTT_BROKER_NO_RETAINED` |
| Last Will and Testament | `--disable-broker-will` | `-DWOLFMQTT_BROKER_WILL=no` | `WOLFMQTT_BROKER_NO_WILL` |
| Wildcard subscriptions | `--disable-broker-wildcards` | `-DWOLFMQTT_BROKER_WILDCARDS=no` | `WOLFMQTT_BROKER_NO_WILDCARDS` |
| Authentication | `--disable-broker-auth` | `-DWOLFMQTT_BROKER_AUTH=no` | `WOLFMQTT_BROKER_NO_AUTH` |
| Logging | `--disable-broker-log` | `-DWOLFMQTT_BROKER_LOG=no` | `WOLFMQTT_BROKER_NO_LOG` |
| Plain-text listener | `--disable-broker-insecure` | `-DWOLFMQTT_BROKER_INSECURE=no` | `WOLFMQTT_BROKER_NO_INSECURE` |

The maximum QoS the broker negotiates is capped by `--enable-max-qos=<0,1,2>` (default 2). Setting it to 1 or 0 compiles out the QoS 2 state machine and shrinks the broker.

Clients may not publish to Topic Names that begin with `$`, which MQTT reserves for the server (section 4.7.2): an MQTT v5 QoS 1/2 PUBLISH is answered with Reason Code 0x90 (Topic Name invalid), a v5 QoS 0 PUBLISH is dropped, and an MQTT v3.1.1 client is disconnected. A CONNECT whose Will Topic begins with `$` is refused (MQTT v5 CONNACK 0x90, MQTT v3.1.1 CONNACK 0x03). Define `BROKER_ALLOW_CLIENT_DOLLAR_TOPICS` to forward them like any other topic.

In dynamic-memory builds the number of allocated clients, including connections that have not sent CONNECT yet, is capped by `BROKER_MAX_DYN_CLIENTS` (default 1024); further connections are closed on accept.

`WOLFMQTT_NO_STDIO` turns `PRINTF` into a no-op, so it implies `WOLFMQTT_BROKER_NO_LOG` and the broker log calls are stripped. A port that supplies its own `PRINTF` through `WOLFMQTT_CUSTOM_PRINTF` keeps its logging.

## Static memory tuning

When built with `WOLFMQTT_STATIC_MEMORY`, the broker uses fixed-size arrays instead of dynamic allocation. The limits below can be overridden via CFLAGS at build time.

| Macro | Default | Description |
|---|---|---|
| `BROKER_MAX_CLIENTS` | 8 | Maximum concurrent client connections |
| `BROKER_MAX_SUBS` | 32 | Maximum total subscriptions across all clients |
| `BROKER_MAX_RETAINED` | 16 | Maximum retained messages |
| `BROKER_MAX_CLIENT_ID_LEN` | 64 | Maximum client ID length |
| `BROKER_MAX_USERNAME_LEN` | 64 | Maximum username length |
| `BROKER_MAX_PASSWORD_LEN` | 64 | Maximum password length |
| `BROKER_MAX_FILTER_LEN` | 128 | Maximum subscription filter length |
| `BROKER_MAX_TOPIC_LEN` | 128 | Maximum topic name length |
| `BROKER_MAX_PAYLOAD_LEN` | 4096 | Maximum retained message payload |
| `BROKER_MAX_WILL_PAYLOAD_LEN` | 256 | Maximum LWT payload |
| `BROKER_MAX_PENDING_WILLS` | 4 | Maximum delayed (v5 Will Delay Interval) Wills, pending or held by connected clients; a further CONNECT with a delayed Will is refused with CONNACK 0x97. Without `WOLFMQTT_STATIC_MEMORY` the pending record is allocated at CONNECT, which is also refused with 0x97 if that allocation fails |
| `BROKER_MAX_INBOUND_QOS2` | 16 | Concurrent inbound QoS 2 packet IDs per client |
| `BROKER_MAX_STATIC_ORPHAN_SESSIONS` | `BROKER_MAX_CLIENTS` | Persistent sessions with a bounded offline queue |
| `BROKER_MAX_STATIC_OFFLINE_MSGS_PER_SUB` | 8 | Queued QoS 1/2 messages per static persistent session |
| `BROKER_MAX_STATIC_OFFLINE_DATA_LEN` | 256 | Maximum property and payload bytes per queued message |
| `BROKER_MAX_STATIC_LIVE_MSGS` | 4 | QoS 1/2 deliveries a connected static non-persistent session can hold while its inflight window is full |
| `BROKER_RX_BUF_SZ` | 4096 | Per-client receive buffer size |
| `BROKER_TX_BUF_SZ` | 4096 | Per-client transmit buffer size |
| `BROKER_TIMEOUT_MS` | 1000 | `select()` timeout |
| `BROKER_LISTEN_BACKLOG` | 128 | Listen queue depth |

Retaining a message is best-effort. A `RETAIN=1` PUBLISH whose retained copy
cannot be stored (the retained table is full at `BROKER_MAX_RETAINED`, the
payload exceeds `BROKER_MAX_PAYLOAD_LEN`, or an allocation fails) is still
delivered to every current subscriber. An MQTT v5 QoS 1 or QoS 2 publisher
receives its PUBACK or PUBREC with Reason Code 0x97 (Quota exceeded) so it knows
the message was not retained; MQTT v3.1.1 has no failure acknowledgement, so a
v3.1.1 publisher is acknowledged as usual. Only the retained copy is skipped, so a later subscriber will
not receive that message until the topic is published again with room to store
it. The skipped retained copy is logged broker-side. This matches how servers
such as Mosquitto treat a full retained store: live delivery is never sacrificed
to retention. Raise `BROKER_MAX_RETAINED` (or `BROKER_MAX_PAYLOAD_LEN`) if
retained-topic capacity matters for your deployment.

The static offline queue is broker-owned fixed storage. Its dominant RAM cost
is approximately `sessions * messages * (topic length + data length)` bytes,
plus queue metadata. A new persistent CONNECT is refused when all session slots
are occupied; existing persistent sessions are never evicted to admit it. An
MQTT v3.1.1 CleanSession=0 Session reserves its slot until that Client Identifier
reconnects with CleanSession=1. With the default limits, the static Session
queues add approximately 27 KB to `MqttBroker`. If a matching QoS 1/2
publication cannot fit in a Session queue, the broker preserves the existing
backlog and drops that Session's new delivery without disconnecting it. A
connected client whose Session queue is already full is disconnected so it can
resume the preserved backlog later. Capacity for one Session does not change
the publisher's ACK. Increase `BROKER_MAX_STATIC_OFFLINE_DATA_LEN` when durable
Sessions must retain messages whose property and payload bytes exceed 256.

The per-subscriber inflight window is bounded by `BROKER_MAX_INFLIGHT_PER_SUB`
and, for MQTT v5, the client's Receive Maximum. Define
`BROKER_MAX_INFLIGHT_PER_SUB=1` to force strict serial delivery.

In static-memory builds a connected Session without a persistent carrier
holds deliveries that do not fit its inflight window in a fixed live queue of
`BROKER_MAX_STATIC_LIVE_MSGS` entries per client, each limited to
`BROKER_MAX_STATIC_OFFLINE_DATA_LEN` bytes of properties and payload. The queue
drains in order as PUBACK and PUBCOMP free the window. A delivery that finds
the queue full disconnects that subscriber (MQTT v5: DISCONNECT with Quota
Exceeded 0x97) so it can resume the backlog later. A delivery too large for an
entry is dropped and logged instead, and the subscriber stays connected. A
retained copy sent in response to a SUBSCRIBE is the exception: one that cannot
be queued is skipped and logged, and the SUBACK is still sent. The queue adds approximately `BROKER_MAX_CLIENTS * BROKER_MAX_STATIC_LIVE_MSGS *
(topic length + data length)` bytes, about 14 KB with the default limits.

## Persistence

Build with `--enable-broker-persist` to persist sessions, subscriptions,
retained messages, and dynamic-memory offline queues across restarts. Static
Session queues are RAM-only, so their queued QoS 1/2 publications do not
survive a broker restart. The persistence layer is hook-based: a default POSIX
backend stores records as files under the directory given with `-D` (default
`/var/lib/wolfmqtt` on Linux or `/private/var/lib/wolfmqtt` on macOS). Embedded
targets can supply their own storage backend
through `MqttBroker_SetPersistHooks()`.

The POSIX backend validates the store before using it and refuses to start
otherwise. The directory given with `-D`, and each namespace directory beneath
it, must be owned by the broker's effective user and must not be group- or
other-writable; no component of the path may be a symlink. A directory the
broker creates itself satisfies this (mode `0700`), but one pre-created by a
script or installer inherits the ambient umask - under a relaxed umask such as
`002` it comes out `0775` and is rejected. Create it explicitly:

```sh
mkdir -p /var/lib/wolfmqtt && chmod 0700 /var/lib/wolfmqtt
```

The POSIX backend names each record after its key in hex, so a key can be at
most `(NAME_MAX - 8) / 2` bytes: 123 on filesystems with the usual 255-byte
`NAME_MAX`. Sessions and subscriptions are keyed by client ID, retained
messages by topic, and offline-queue entries by client ID plus 3 bytes. With
this backend a client ID longer than 120 bytes loses its queued messages across
a restart, one longer than 123 bytes loses its whole session, and a retained
message whose topic is longer than 123 bytes is not kept. The broker still
serves them from memory while it runs. Use a custom backend through
`MqttBroker_SetPersistHooks()` if longer identifiers must persist.

A custom backend must follow the same contract as the POSIX one. `kv_get`
treats `*inout_len` as the buffer capacity on input and sets the record length
on success, returns `MQTT_CODE_ERROR_NOT_FOUND` for a missing key, and returns
`MQTT_CODE_ERROR_OUT_OF_BUFFER` - never a truncated success - for a record
larger than the buffer. Every key `kv_iter` hands to its callback must be
accepted unchanged by `kv_get` and `kv_del`; the broker deletes records it
finds while iterating and repeats until none match.

| Macro | Default | Description |
|---|---|---|
| `BROKER_MAX_PERSIST_SESSIONS` | 64 | Dynamic-memory persistent sessions (connected and offline); a new persistent CONNECT beyond it is refused, existing sessions are never evicted |
| `BROKER_MAX_OFFLINE_MSGS_PER_SUB` | 32 | Offline queue depth per session |
| `WOLFMQTT_BROKER_PERSIST_SCHEMA_VER` | 6 | On-disk record schema version |

Because existing persistent sessions are never evicted, any client allowed to
connect can use up `BROKER_MAX_PERSIST_SESSIONS` by opening persistent sessions
under fresh client IDs (a v3.1.1 CleanSession 0 session never expires); after
that, persistent CONNECTs with new client IDs are refused until sessions end,
and with persistence enabled the sessions survive a restart. Clients that
resume their own session are unaffected. Configure broker credentials
(`-u`/`-P`), size the cap for the deployment, and prefer bounded v5 Session
Expiry Intervals where this matters. The previous drop-oldest
policy let the same client destroy other clients' saved sessions instead.

### Encryption at rest

Add `--enable-broker-persist-encrypt` (requires `--enable-broker-persist`) to wrap persisted records with wolfCrypt AES-GCM. The key is provided by a `derive_key` callback that real deployments install via `MqttBroker_SetPersistHooks()` before starting the broker.

For development and CI only, the CLI can link a fixed-pattern `derive_key` hook so the AES-GCM round-trip can be exercised without external key management. This is NOT a configure option -- define the macro through CFLAGS:

```sh
CFLAGS="-DWOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY" \
  ./configure --enable-broker --enable-broker-persist --enable-broker-persist-encrypt
make
./src/mqtt_broker -p 1883 -D ./state -E dev
```

The dev key is a trivially-recoverable hard-coded pattern. Never define `WOLFMQTT_BROKER_PERSIST_ENCRYPT_DEV_KEY` in a production build, and never pass `-E dev` in production -- doing so substitutes the fixed key for real key management. Production builds omit the macro entirely, so the `-E` option and the dev hook are not present in the binary.

## Testing

The repository ships an end-to-end broker test harness:

```sh
./scripts/broker.test
```

It builds the client examples (`examples/pub-sub/mqtt-pub`, `examples/pub-sub/mqtt-sub`) and `mosquitto`-based checks against the wolfMQTT broker, covering QoS flows, retained messages, wildcards, persistence round-trips, and AES-GCM encryption (when the dev-key hook is linked). Tests that depend on features not present in the current build are reported as `SKIP`.

The CONNECT-handler unit test (`tests/test_broker_connect`) is part of `make check` and exercises the broker packet path with a mock network layer.

## Limitations

The wolfMQTT broker targets embedded and edge use cases. It is intentionally smaller in scope than full-featured server brokers such as Mosquitto or EMQX: there is no clustering, no bridging, no plugin/ACL framework, and no dynamic configuration reload. For large-scale or feature-rich deployments use a dedicated server broker; for a small, auditable, optionally-TLS broker that runs without threads or a heap, wolfMQTT is a good fit.

Fan-out of a PUBLISH to its subscribers is not atomic. If the broker runs out of memory part-way through queueing copies of a QoS 1 or QoS 2 message, subscribers already served keep their copy and the publisher is not told the message was accepted: an MQTT v5 publisher receives a PUBACK or PUBREC with Reason Code 0x80, and an MQTT v3.1.1 publisher is disconnected. The publisher's retransmission is then delivered as a new message, so subscribers that missed the original fan-out receive it and subscribers already served may receive it twice, even at QoS 2.

MQTT v5 Shared Subscriptions and Subscription Identifiers are not supported. The CONNACK advertises both as unavailable; a SUBSCRIBE carrying a Subscription Identifier or a `$share/` Topic Filter is a Protocol Error and the client is disconnected with Reason Code 0xA1 or 0x9E. In a build without wildcard support (`--disable-broker-wildcards`), a v5 SUBSCRIBE with a wildcard filter is likewise disconnected with 0xA2.

A single MQTT v5 packet may carry at most `MQTT_MAX_PROPS` (default 30) properties. The MQTT specification sets no such limit, but the broker rejects a packet with more properties as it would a malformed one. The exception is DISCONNECT: one that is well formed apart from its property count, or whose properties cannot be allocated because the broker is out of memory, is still handled according to its Reason Code.

A SUBSCRIBE registers at most `MAX_MQTT_TOPICS` (default 12) Topic Filters. Further filters in the same packet are refused one by one in the SUBACK (0x80, or 0x97 Quota exceeded in MQTT v5) and the connection stays open. An UNSUBSCRIBE is processed for all of its filters.
