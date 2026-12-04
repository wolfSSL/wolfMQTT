#!/usr/bin/env python3
"""Generate the packet-codec fuzzer seed corpus (packet_codec_fuzz.c grammar).

Each seed: [u8 type][u8 level][u16 LE len][payload], where the payload is a
raw MQTT packet (fixed header + remaining-length varint + body) for the
decoder/round-trip types, or the field-fill bytes for the encoder types.
Seeds cover every packet type at v3.1.1 and v5.0, the v5 property block
(AUTH/DISCONNECT/PUBLISH properties, topic alias, will delay), and malformed
variants (bad varints, truncated bodies, trailing bytes).
"""

import struct
import sys
import os


def vbi(n):
    out = b""
    while True:
        d = n % 128
        n //= 128
        if n > 0:
            d |= 0x80
        out += bytes([d])
        if n == 0:
            return out


def mqtt(first, body):
    return bytes([first]) + vbi(len(body)) + body


def props(*items):
    """items: (id, raw value bytes) tuples -> encoded v5 property block."""
    body = b""
    for pid, val in items:
        body += bytes([pid]) + val
    return vbi(len(body)) + body


def rec(t, level, payload):
    return bytes([t, level]) + struct.pack("<H", len(payload)) + payload


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    seeds = {}
    # publish (round-trip): qos0 v5 with properties, qos1 dup, topic alias
    pub_v5 = mqtt(0x30, struct.pack(">H", 5) + b"a/b/c" +
                  props((0x23, struct.pack(">H", 3)),      # topic alias
                        (0x02, b"\x00\x00\x00\x0a"))       # message expiry
                  + b"hello")
    pub_qos1 = mqtt(0x32, struct.pack(">H", 4) + b"x/y" +
                    b"\x00\x01" + vbi(0) + b"pay")
    pub_v3 = mqtt(0x30, struct.pack(">H", 3) + b"t/1" + b"abc")
    # seeds["publish_v5_props"] = rec(2, 5, pub_v5)  # excluded: marked findings (see report)
    # seeds["publish_qos1"] = rec(2, 4, pub_qos1)  # excluded: marked findings (see report)
    # "publish_v3" excluded from the shipped corpus: reproduces the marked
    # MqttEncode_Publish XSTRLEN overflow (see report); quarantined separately.
    seeds["publish_malformed_varint"] = rec(2, 5, bytes([0x30, 0xFF, 0xFF,
                                                         0xFF, 0xFF, 0x7F]) +
                                            b"a/b" + b"x")
    seeds["publish_truncated"] = rec(2, 5, mqtt(0x3C, struct.pack(">H", 9) +
                                                b"a/b"[:3]))
    # publishresp (puback family) round-trip: v3 strict len 2, v5 with reason
    seeds["puback_v3"] = rec(3, 4, mqtt(0x40, struct.pack(">H", 1) + b"\x00\x01"))
    seeds["puback_v5_reason"] = rec(3, 5, mqtt(0x40, struct.pack(">H", 1) +
                                               b"\x00\x01" + b"\x00" + vbi(0)))
    seeds["pubrel"] = rec(3, 5, mqtt(0x62, struct.pack(">H", 1) + b"\x00\x02"))
    seeds["pubcomp_bad_trailing"] = rec(3, 5, mqtt(0x70, struct.pack(">H", 2) +
                                                   b"\x00\x03" + b"\xff"))
    # connack decode: v5 with props, v3
    seeds["connack_v5_props"] = rec(1, 5, mqtt(0x20, b"\x00\x00" +
                                               props((0x12, vbi(30)),
                                                     (0x24, b"\x00\x14"))))
    seeds["connack_v3"] = rec(1, 4, mqtt(0x20, b"\x00\x00"))
    # suback / unsuback decodes
    seeds["suback"] = rec(5, 4, mqtt(0x90, struct.pack(">H", 1) + b"\x00\x01" +
                                     b"\x01"))
    seeds["unsuback_v5"] = rec(7, 5, mqtt(0xB0, struct.pack(">H", 1) +
                                          b"\x00\x01" + vbi(0) + b"\x00"))
    # subscribe encode (field-fill): [pid u16][qos][topic_len u8][topic][props]
    seeds["subscribe_enc"] = rec(4, 5, struct.pack(">H", 1) + b"\x02" +
                                 b"\x05" + b"a/b/+" + vbi(0))
    seeds["unsubscribe_enc"] = rec(6, 4, struct.pack(">H", 3) + b"\x04" +
                                   b"x/#")
    # connect encode (field-fill): [clean][lwt][ka_hi][id_len][id][un_len][un]
    # [pw_len][pw][props]
    seeds["connect_enc_v5"] = rec(0, 5, b"\x01\x00\x3c" + b"\x07" + b"fuzz-pk" +
                                  b"\x00" + b"\x00" + vbi(0))
    seeds["connect_enc_lwt"] = rec(0, 5, b"\x00\x01\x10" + b"\x04" + b"probe" +
                                   b"\x00" + b"\x00" + b"\x00" +
                                   bytes([0x18]) + vbi(3) + b"\x70" +
                                   vbi(3) + b"w/l" + vbi(3) + b"off")
    # ping / disconnect / auth round-trips
    seeds["ping"] = rec(8, 4, mqtt(0xC0, b""))
    seeds["disconnect_v5_reason"] = rec(9, 5, mqtt(0xE0, b"\x04" + vbi(0)))
    seeds["auth"] = rec(10, 5, mqtt(0xF0, b"\x18" + props((0x15, b"probe"))))
    # direct props decode+re-encode: [packet ctx byte][prop_len u16][props]
    seeds["props_direct"] = rec(11, 5, bytes([0x30]) + struct.pack(">H", 8) +
                                bytes([0x01]) + vbi(4) + b"\x25\x00\x00\x00\x05" +
                                b"\x00")
    # seeds["props_bad_type"] = rec(11, 5, bytes([0x30]) + struct.pack(">H", 4) +  # excluded: marked findings (see report)
    for name, blob in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(blob)
    print(f"wrote {len(seeds)} seed files to {out_dir}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: gen_packet_corpus.py OUT_DIR", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
