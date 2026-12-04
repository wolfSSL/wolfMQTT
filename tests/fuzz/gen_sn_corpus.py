#!/usr/bin/env python3
"""Generate the MQTT-SN client fuzzer seed corpus (sn_client_fuzz.c grammar).

Each seed is a sequence of records:
  gateway frame record: [0x01][u16 LE len][raw MQTT-SN datagram]
  op record:            [0x02][u16 LE len][opcode][payload...]
  control record:       [0xF0][u16 LE 2][op][arg]

Datagrams use the MQTT-SN 1.2 one-octet length form (length counts itself),
matching the raw frames in tests/test_mqtt_sn_client.c. The seeds drive full
handshakes - connect/connack, subscribe/suback, publish/puback(+pubrec/
pubcomp), register/regack, searchgw/gwinfo, the connect Will handshake
(CONNECT -> WILLTOPICREQ -> WILLTOPIC -> WILLMSGREQ -> WILLMSG -> CONNACK),
the standalone Will updates (WILLTOPICUPD -> WILLTOPICRESP, WILLMSGUPD ->
WILLMSGRESP), disconnect, ping - plus transport faults and malformed frames,
so the fuzzer starts inside the SN client state machines instead of before
them.
"""

import os
import struct
import sys

# MQTT-SN 1.2 message types (wolfmqtt/mqtt_sn_packet.h SN_MSG_TYPE_*)
T_ADVERTISE = 0x00
T_GWINFO = 0x02
T_CONNACK = 0x05
T_WILLTOPICREQ = 0x06
T_WILLMSGREQ = 0x08
T_REGACK = 0x0B
T_PUBACK = 0x0D
T_PUBCOMP = 0x0E
T_PUBREC = 0x0F
T_SUBACK = 0x13
T_UNSUBACK = 0x15
T_PING_RESP = 0x17
T_DISCONNECT = 0x18
T_WILLTOPICRESP = 0x1B
T_WILLMSGRESP = 0x1D


def dg(*body):
    """One-octet-length MQTT-SN datagram (len counts itself)."""
    frame = bytes(body)
    if len(frame) >= 0xFF or len(frame) < 1:
        raise ValueError("one-octet length form requires 1..254 bytes")
    return bytes([len(frame) + 1]) + frame


def rec(sel, payload):
    return bytes([sel]) + struct.pack("<H", len(payload)) + payload


def gw(datagram):
    return rec(0x01, datagram)


def op(opcode, payload=b""):
    return rec(0x02, bytes([opcode]) + payload)


def ctrl(cop, arg):
    return bytes([0xF0]) + struct.pack("<H", 2) + bytes([cop, arg])


def u16(v):
    return struct.pack("<H", v)


def connect_op(client_id=b"fuzz-sn", lwt=False, will_topic=b"wt",
               will_msg=b"off", clean=1, qos=0, keep_alive=60):
    payload = bytes([qos, clean, 1 if lwt else 0]) + u16(keep_alive)
    payload += bytes([len(client_id)]) + client_id
    payload += bytes([len(will_topic)]) + will_topic
    payload += bytes([len(will_msg)]) + will_msg
    return op(0, payload)


def sub_op(topic=b"a/b", qos=0, topic_type=0, packet_id=1):
    return op(1, bytes([qos, topic_type]) + u16(packet_id) +
              bytes([len(topic)]) + topic)


def pub_op(topic=b"a/b", payload=b"hi", qos=0, topic_type=0, packet_id=1,
           retain=0):
    return op(2, bytes([qos, retain, topic_type]) + u16(packet_id) +
              bytes([len(topic)]) + topic + u16(len(payload)) + payload)


def unsub_op(topic=b"a/b", qos=0, topic_type=0, packet_id=1):
    return op(3, bytes([qos, topic_type]) + u16(packet_id) +
              bytes([len(topic)]) + topic)


def ping_op(client_id=b""):
    return op(4, bytes([len(client_id)]) + client_id)


def disconnect_op(sleep=0):
    return op(5, u16(sleep))


def register_op(topic=b"reg/t", packet_id=2):
    return op(6, u16(packet_id) + bytes([len(topic)]) + topic)


def searchgw_op(radius=2):
    return op(7, bytes([radius]))


def willtopic_op(topic=b"wt", qos=0, retain=0):
    return op(8, bytes([qos, retain]) + bytes([len(topic)]) + topic)


def willmsg_op(msg=b"off"):
    return op(9, bytes([len(msg)]) + msg)


def flow(datagrams, operations):
    """Seed = all gateway datagrams queued first (they are consumed strictly
    in order by the client's sequential reads), then the ops in protocol
    order; each op's pump consumes exactly the datagrams of its exchange."""
    return b"".join(gw(d) for d in datagrams) + b"".join(operations)


CONNACK_OK = dg(T_CONNACK, 0x00)
CONNACK_REJ = dg(T_CONNACK, 0x03)          # congestion
# SUBACK: flags, topic-id (2), msg-id (2), return code -> 8-byte frame
SUBACK_OK = dg(T_SUBACK, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00)
# PUBACK/PUBREC: topic-id (2), msg-id (2), return code -> 7-byte frame
PUBACK_QOS1 = dg(T_PUBACK, 0x00, 0x01, 0x00, 0x01, 0x00)   # topic id 1, pid 1
PUBREC = dg(T_PUBREC, 0x00, 0x01, 0x00, 0x01, 0x00)        # qos2: topic id 1, pid 1
PUBCOMP = dg(T_PUBCOMP, 0x00, 0x01)
REGACK = dg(T_REGACK, 0x00, 0x02, 0x00, 0x02, 0x00)
UNSUBACK = dg(T_UNSUBACK, 0x00, 0x01)
PINGRESP = dg(T_PING_RESP)
GWINFO = dg(T_GWINFO, 0x01, 0xAA, 0xBB)
DISCONNECT_D = dg(T_DISCONNECT, 0x00, 0x05)
ADVERTISE = dg(T_ADVERTISE, 0x01, 0x00, 0x0A)
WILLTOPICRESP_OK = dg(T_WILLTOPICRESP, 0x00)
WILLMSGRESP_OK = dg(T_WILLMSGRESP, 0x00)
WILLTOPICREQ = dg(T_WILLTOPICREQ)
WILLMSGREQ = dg(T_WILLMSGREQ)
# malformed datagrams: short body, length crossing its own end, unknown type,
# truncated publish
BAD_SHORT = dg(T_SUBACK, 0x00, 0x00)
BAD_LEN_OVER = bytes([0x02, T_CONNACK, 0x00, 0xFF])
BAD_UNKNOWN_TYPE = dg(0x7F, 0x00, 0x01, 0x02)
BAD_PUBLISH_TRUNC = dg(0x0C, 0x00, 0x00, 0x01)


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    seeds = {
        "connect_connack": flow([CONNACK_OK], [connect_op()]),
        "connect_reject": flow([CONNACK_REJ], [connect_op()]),
        # Connect Will handshake: inside the CONNECT pump the client
        # consumes WILLTOPICREQ (sending WILLTOPIC) and WILLMSGREQ (sending
        # WILLMSG), then CONNACK completes the handshake.
        "connect_lwt_handshake": flow(
            [WILLTOPICREQ, WILLMSGREQ, CONNACK_OK],
            [connect_op(lwt=True)]),
        "connect_willtopicreq_only": flow(
            [WILLTOPICREQ], [connect_op(lwt=True)]),
        # Standalone Will updates: WILLTOPICUPD -> WILLTOPICRESP and
        # WILLMSGUPD -> WILLMSGRESP (each response queued right before the
        # update operation that consumes it).
        "willtopic_update": flow(
            [CONNACK_OK, WILLTOPICRESP_OK],
            [connect_op(), willtopic_op()]),
        "willmsg_update": flow(
            [CONNACK_OK, WILLMSGRESP_OK],
            [connect_op(), willmsg_op()]),
        "will_update_both": flow(
            [CONNACK_OK, WILLTOPICRESP_OK, WILLMSGRESP_OK],
            [connect_op(), willtopic_op(), willmsg_op()]),
        "sub_qos0": flow([CONNACK_OK, SUBACK_OK], [connect_op(), sub_op()]),
        "sub_qos1": flow([CONNACK_OK, SUBACK_OK],
                         [connect_op(), sub_op(topic=b"x/y", qos=1)]),
        "sub_predef_id": flow([CONNACK_OK, SUBACK_OK],
                              [connect_op(), sub_op(topic=u16(42),
                                                    topic_type=1)]),
        "sub_short_name": flow([CONNACK_OK, SUBACK_OK],
                               [connect_op(), sub_op(topic=b"sn",
                                                     topic_type=2)]),
        "suback_reject": flow(
            [CONNACK_OK,
             dg(T_SUBACK, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02)],  # rc: not supported
            [connect_op(), sub_op()]),
        "pub_qos0": flow([CONNACK_OK], [connect_op(), pub_op()]),
        "pub_qos1": flow([CONNACK_OK, PUBACK_QOS1],
                         [connect_op(), pub_op(qos=1)]),
        # QoS 2: PUBLISH -> PUBREC (client sends PUBREL) -> PUBCOMP
        "pub_qos2": flow([CONNACK_OK, PUBREC, PUBCOMP],
                         [connect_op(), pub_op(qos=2)]),
        "pub_topicid_short": flow(
            [CONNACK_OK], [connect_op(), pub_op(topic=u16(7), topic_type=2)]),
        "pub_empty_payload": flow(
            [CONNACK_OK], [connect_op(), pub_op(payload=b"")]),
        "unsub_flow": flow([CONNACK_OK, SUBACK_OK, UNSUBACK],
                           [connect_op(), sub_op(), unsub_op()]),
        "register_flow": flow([CONNACK_OK, REGACK],
                              [connect_op(), register_op()]),
        "searchgw_gwinfo": flow([GWINFO], [searchgw_op()]),
        "ping_pong": flow([CONNACK_OK, PINGRESP],
                          [connect_op(), ping_op()]),
        "ping_with_id": flow([PINGRESP], [ping_op(client_id=b"fuzz-sn")]),
        "disconnect_flow": flow([CONNACK_OK, DISCONNECT_D],
                                [connect_op(), disconnect_op()]),
        "disconnect_sleep": flow([CONNACK_OK, dg(T_DISCONNECT)],
                                 [connect_op(), disconnect_op(sleep=30)]),
        "wait_advertise": flow([ADVERTISE], [op(10)]),
        "wait_malformed": flow([BAD_SHORT, BAD_LEN_OVER, BAD_UNKNOWN_TYPE,
                                BAD_PUBLISH_TRUNC, ADVERTISE], [op(10)]),
        "write_faults": flow([CONNACK_OK, SUBACK_OK],
                             [connect_op(), ctrl(1, 0), ctrl(0, 2), sub_op(),
                              ctrl(4, 3), pub_op()]),
        "read_faults": flow([CONNACK_OK, SUBACK_OK, PINGRESP],
                            [connect_op(), ctrl(2, 0), ctrl(3, 2), ctrl(5, 1),
                             sub_op(), op(10)]),
        "mixed_sequence": flow(
            [CONNACK_OK, SUBACK_OK, PUBACK_QOS1, PINGRESP, REGACK, UNSUBACK,
             DISCONNECT_D],
            [connect_op(), sub_op(), pub_op(), ping_op(), register_op(),
             unsub_op(), disconnect_op()]),
        "no_gateway": flow([], [connect_op(), sub_op(), pub_op(), ping_op()]),
    }
    for name, blob in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(blob)
    print(f"wrote {len(seeds)} seed files to {out_dir}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: gen_sn_corpus.py OUT_DIR", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
