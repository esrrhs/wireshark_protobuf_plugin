#!/usr/bin/env python3
# Copyright notice is unnecessary; this is a small test helper.
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build synthetic TCP pcaps for the myname protobuf framing tests.

Frame layout (big-endian):
    [4-byte datasize][2-byte packet-id][datasize-2 bytes body]

Default destination port is 12345, matching libecho/test/config.xml.

TCP segments that belong to the same stream use continuous sequence
numbers (seq advances by len(payload)).  Using a fixed stride such as
seq=1000+i*100 would break reassembly for split / multi-segment cases.
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys


# LoginRequest { username="alice", password="secret123", client_version=42 }
LOGIN_REQUEST_BODY = bytes(
    [
        0x0A,
        0x05,
        0x61,
        0x6C,
        0x69,
        0x63,
        0x65,
        0x12,
        0x09,
        0x73,
        0x65,
        0x63,
        0x72,
        0x65,
        0x74,
        0x31,
        0x32,
        0x33,
        0x18,
        0x2A,
    ]
)

DEFAULT_DST_PORT = 12345
HAPPY_PACKET_ID = 1001
UNKNOWN_PACKET_ID = 9999


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def make_ip_tcp(src_ip, dst_ip, src_port, dst_port, payload, seq=1000) -> bytes:
    total_len = 20 + 20 + len(payload)
    ip_src = socket.inet_aton(src_ip)
    ip_dst = socket.inet_aton(dst_ip)
    ip_hdr_no_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        54321,
        0x4000,
        64,
        socket.IPPROTO_TCP,
        0,
        ip_src,
        ip_dst,
    )
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        54321,
        0x4000,
        64,
        socket.IPPROTO_TCP,
        checksum(ip_hdr_no_cksum),
        ip_src,
        ip_dst,
    )

    tcp_hdr_no_cksum = struct.pack(
        "!HHIIHHHH", src_port, dst_port, seq, 0, 0x5018, 8192, 0, 0
    )
    pseudo_hdr = struct.pack(
        "!4s4sBBH", ip_src, ip_dst, 0, socket.IPPROTO_TCP, 20 + len(payload)
    )
    tcp_hdr = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq,
        0,
        0x5018,
        8192,
        checksum(pseudo_hdr + tcp_hdr_no_cksum + payload),
        0,
    )
    return ip_hdr + tcp_hdr + payload


def app_frame(packet_id: int, body: bytes) -> bytes:
    return struct.pack("!IH", 2 + len(body), packet_id) + body


def write_pcap(
    path: str,
    payloads: list[bytes],
    dst_port: int = DEFAULT_DST_PORT,
    start_seq: int = 1000,
) -> None:
    """Write one TCP stream. Sequence numbers advance by len(payload)."""
    gh = struct.pack("=IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packets = b""
    seq = start_seq
    for i, payload in enumerate(payloads):
        ip_pkt = make_ip_tcp(
            "192.168.1.10",
            "192.168.1.20",
            50000,
            dst_port,
            payload,
            seq=seq,
        )
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip_pkt
        ph = struct.pack("=IIII", 1700000000 + i, 0, len(eth), len(eth))
        packets += ph + eth
        seq += len(payload)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(gh + packets)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        default="run_test",
        help="directory for generated pcaps (default: run_test)",
    )
    parser.add_argument("--dst-port", type=int, default=DEFAULT_DST_PORT)
    args = parser.parse_args(argv)

    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)

    happy_frame = app_frame(HAPPY_PACKET_ID, LOGIN_REQUEST_BODY)

    happy = os.path.join(out_dir, "test.pcap")
    write_pcap(happy, [happy_frame], args.dst_port)

    unknown = os.path.join(out_dir, "unknown_id.pcap")
    write_pcap(
        unknown,
        [app_frame(UNKNOWN_PACKET_ID, LOGIN_REQUEST_BODY)],
        args.dst_port,
    )

    # One PDU split across two TCP segments (forces desegmentation).
    mid = max(1, len(happy_frame) // 2)
    split = os.path.join(out_dir, "split.pcap")
    write_pcap(split, [happy_frame[:mid], happy_frame[mid:]], args.dst_port)

    # Two complete PDUs in one TCP segment (sticky / coalesced).
    sticky = os.path.join(out_dir, "sticky.pcap")
    write_pcap(sticky, [happy_frame + happy_frame], args.dst_port)

    # Illegal datasize=1 (below minimum of 2). Reject without reassembly.
    bad_length = os.path.join(out_dir, "bad_length.pcap")
    write_pcap(
        bad_length,
        [struct.pack("!I", 1) + b"\x03\xe9" + b"\x00\x00\x00\x00"],
        args.dst_port,
    )

    for path in (happy, unknown, split, sticky, bad_length):
        print("wrote", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
