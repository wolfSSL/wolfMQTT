#!/usr/bin/env python3
# gen_corpus.py - Generate seed corpus for the wolfMQTT broker fuzzer
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# Creates broker_fuzz.c-format seed files (record stream:
# [u8 slot][u16 LE len][payload], control records [0xF0][u16 2][op][arg]) in
# the output directory. Seeds cover single- and multi-client sequences,
# v3.1.1 and v5 (properties, will, auth), QoS 0/1/2 flows, retained
# messages, session takeover, subscriptions with wildcards, and malformed
# packets, so the fuzzer starts deep inside the broker's packet handling.
#
# Usage: python3 tests/fuzz/gen_corpus.py [out_dir]
#        (default out_dir: tests/fuzz/corpus next to this script)

import os
import struct
import sys

def varint(n):
    out = b""
    while True:
        b = n % 128
        n //= 128
        if n:
            out += bytes([b | 0x80])
        else:
            out += bytes([b])
            break
    return out

def mqtt_str(s):
    if isinstance(s, str):
        s = s.encode()
    return struct.pack(">H", len(s)) + s

def packet(first_byte, body):
    return bytes([first_byte]) + varint(len(body)) + body

def rec(slot, payload):
    return bytes([slot]) + struct.pack("<H", len(payload)) + payload

def ctrl(op, arg=0):
    return bytes([0xF0]) + struct.pack("<H", 2) + bytes([op, arg])

def connect(client_id=b"c0", level=4, flags=0x02, keepalive=60, props=None,
            will=None, username=None, password=None):
    body = mqtt_str("MQTT") + bytes([level, flags]) + struct.pack(">H", keepalive)
    if level >= 5:
        if props is None:
            props = b""  # empty property list: single zero length byte
        body += varint(len(props)) + props
    body += mqtt_str(client_id)
    if will is not None:
        will_props, will_topic, will_msg = will
        if level >= 5:
            body += varint(len(will_props)) + will_props
        body += mqtt_str(will_topic) + mqtt_str(will_msg)
    if username is not None:
        body += mqtt_str(username)
    if password is not None:
        body += mqtt_str(password)
    return packet(0x10, body)

def subscribe(pid, filters, level=4):
    body = struct.pack(">H", pid)
    if level >= 5:
        body += b"\x00"  # empty property length
    for topic, qos in filters:
        body += mqtt_str(topic) + bytes([qos])
    return packet(0x82, body)

def unsubscribe(pid, topics, level=4):
    body = struct.pack(">H", pid)
    if level >= 5:
        body += b"\x00"
    for topic in topics:
        body += mqtt_str(topic)
    return packet(0xA2, body)

def publish(topic, payload=b"x", qos=0, retain=False, dup=False, pid=None,
            level=4, props=None):
    first = 0x30 | (0x08 if dup else 0) | (qos << 1) | (0x01 if retain else 0)
    body = mqtt_str(topic)
    if qos > 0:
        body += struct.pack(">H", pid if pid is not None else 1)
    if level >= 5:
        if props is None:
            props = b""  # empty property list: single zero length byte
        body += varint(len(props)) + props
    body += payload if isinstance(payload, bytes) else payload.encode()
    return packet(first, body)

def puback(pid, level=4):
    return packet(0x40, struct.pack(">H", pid))

def pubrel(pid, level=4):
    return packet(0x62, struct.pack(">H", pid))

def pingreq():
    return packet(0xC0, b"")

def disconnect(level=4, reason=None):
    if level >= 5 and reason is not None:
        return packet(0xE0, bytes([reason]) + b"\x00")
    return packet(0xE0, b"")

def auth_v5(props):
    return packet(0xF0, varint(len(props)) + props)

def seeds():
    s = {}

    s["connect_v311"] = rec(0, connect(b"c0"))
    s["connect_v5"] = rec(0, connect(b"c5", level=5, props=(
        b"\x11\x00\x00\x00\x3c"          # session expiry 60
        b"\x26\x00\x03k_v\x00\x03val"    # user property k_v=val
    )))
    s["connect_will_v5"] = rec(0, connect(b"cw", level=5, flags=0x36,
        props=b"",
        will=(b"\x18\x00\x00\x00\x20", b"w/t", b"bye")))
    s["connect_userpass"] = rec(0, connect(b"cu", flags=0xC2,
        username=b"u", password=b"p"))

    s["connect_sub_publish_retain"] = (
        rec(0, connect(b"c0")) +
        rec(0, subscribe(1, [("#", 0)])) +
        rec(0, publish("r/1", b"retained-payload", retain=True)) +
        rec(0, disconnect()))

    s["two_clients_pub_sub"] = (
        rec(0, connect(b"pub")) +
        rec(1, connect(b"sub")) +
        rec(1, subscribe(1, [("a/+", 1)])) +
        rec(0, publish("a/b", b"hello", qos=1, pid=1)) +
        rec(1, pingreq()))

    s["qos2_flow"] = (
        rec(0, connect(b"p2")) +
        rec(1, connect(b"s2")) +
        rec(1, subscribe(1, [("q", 2)])) +
        rec(0, publish("q", b"q2payload", qos=2, pid=2)) +
        rec(0, pubrel(2)))

    s["qos1_ack_back"] = (
        rec(0, connect(b"p1")) +
        rec(1, connect(b"s1")) +
        rec(1, subscribe(1, [("t", 1)])) +
        rec(0, publish("t", b"m", qos=1, pid=3)) +
        rec(1, puback(7)))

    s["session_takeover"] = (
        rec(0, connect(b"dup")) +
        rec(0, subscribe(1, [("x", 0)])) +
        rec(1, connect(b"dup")))

    s["retained_new_subscriber"] = (
        rec(0, connect(b"rp")) +
        rec(0, publish("r/2", b"keep", retain=True)) +
        rec(0, disconnect()) +
        rec(1, connect(b"rs")) +
        rec(1, subscribe(1, [("r/#", 0)])))

    s["v311_empty_id_clean"] = rec(0, connect(b"", flags=0x02))
    s["v311_empty_id_persist"] = rec(0, connect(b"", flags=0x00))

    s["malformed_remaining_len"] = bytes([0]) + struct.pack("<H", 6) + \
        b"\x10\xC8\x00\x04MQ"  # claims 200-byte body, 4 bytes follow

    s["wildcard_publish_topic"] = (
        rec(0, connect(b"wp")) +
        rec(0, publish("a/#", b"bad")))

    s["dollar_sys_publish"] = (
        rec(0, connect(b"ds")) +
        rec(0, publish("$SYS/broker/load", b"1")))

    s["write_partial_ctrl"] = (
        rec(0, connect(b"cs")) +
        ctrl(0, 3) +
        rec(0, subscribe(1, [("p", 1)])))

    s["write_err_ctrl"] = (
        rec(0, connect(b"ce")) +
        ctrl(1) +
        rec(0, publish("e", b"m", qos=1, pid=4)))

    s["read_err_ctrl"] = (
        rec(0, connect(b"cr")) +
        ctrl(2) +
        rec(0, publish("rd", b"after-read-error")))

    s["unsub_flow"] = (
        rec(0, connect(b"us")) +
        rec(0, subscribe(1, [("u/1", 0), ("u/2", 1)])) +
        rec(0, unsubscribe(2, ["u/1"])) +
        rec(0, disconnect()))

    s["auth_flow_v5"] = (
        rec(0, connect(b"ca", level=5, flags=0x80, username=b"",
            props=b"\x15\x00\x05SCRAM")) +
        rec(0, auth_v5(b"\x15\x00\x05SCRAM\x16\x00\x04data")))

    s["long_topic"] = (
        rec(0, connect(b"lt")) +
        rec(0, publish("L/" * 80 + "end", b"long-topic-payload")))

    s["many_subs_overlap"] = (
        rec(0, connect(b"ms")) +
        rec(0, subscribe(1, [("m", 0), ("m/#", 1), ("m/+", 2),
                             ("+/+", 0), ("#", 2), ("$SYS/#", 1),
                             ("a/b/c/d", 0), ("a/b/c/e", 1)])))

    s["four_clients"] = (
        rec(0, connect(b"k0")) + rec(1, connect(b"k1")) +
        rec(2, connect(b"k2")) + rec(3, connect(b"k3")) +
        rec(0, subscribe(1, [("f", 0)])) +
        rec(2, subscribe(1, [("f", 1)])) +
        rec(3, publish("f", b"fanout", qos=1, pid=5)) +
        rec(1, pingreq()))

    s["v5_disconnect_reason"] = (
        rec(0, connect(b"vd", level=5)) +
        rec(0, disconnect(level=5, reason=0x04)))

    s["will_fire_disconnect"] = (
        rec(0, connect(b"wf", level=5, flags=0x36,
            props=b"", will=(b"", b"wf/last", b"gone"))) +
        rec(1, connect(b"wo")) +
        rec(1, subscribe(1, [("wf/last", 0)])) +
        rec(0, disconnect(level=5, reason=0x04)))

    return s

def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "corpus")
    os.makedirs(out_dir, exist_ok=True)
    s = seeds()
    for name, blob in s.items():
        with open(os.path.join(out_dir, name + ".bin"), "wb") as f:
            f.write(blob)
    print(f"wrote {len(s)} seed files to {out_dir}")

if __name__ == "__main__":
    main()
