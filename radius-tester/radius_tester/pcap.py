"""
Minimal libpcap (.pcap) writer.

Wraps RADIUS UDP payloads in Ethernet/IPv4/UDP headers so the capture opens
directly in Wireshark with full RADIUS dissection. No third-party deps.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import List

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_frame(src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                 payload: bytes) -> bytes:
    # Ethernet header (dummy MACs, IPv4 ethertype)
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"

    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload

    try:
        src = socket.inet_aton(src_ip)
    except OSError:
        src = socket.inet_aton("127.0.0.1")
    try:
        dst = socket.inet_aton(dst_ip)
    except OSError:
        dst = socket.inet_aton("127.0.0.1")

    total_len = 20 + udp_len
    ip = struct.pack("!BBHHHBBH", 0x45, 0, total_len, 0, 0, 64, 17, 0) + src + dst
    chk = _ip_checksum(ip)
    ip = ip[:10] + struct.pack("!H", chk) + ip[12:]
    return eth + ip + udp


class PcapWriter:
    """Collect UDP packets and write them to a .pcap file."""

    def __init__(self) -> None:
        self._records: List[bytes] = []

    def add_udp(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                payload: bytes) -> None:
        frame = _build_frame(src_ip, src_port, dst_ip, dst_port, payload)
        ts = time.time()
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        rec = struct.pack("!IIII", sec, usec, len(frame), len(frame))
        # pcap global header is big/little dependent; we use native below
        self._records.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)

    def write(self, path: str) -> None:
        header = struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)
        with open(path, "wb") as fh:
            fh.write(header)
            for rec in self._records:
                fh.write(rec)

    def to_bytes(self) -> bytes:
        header = struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)
        return header + b"".join(self._records)

    def __len__(self) -> int:
        return len(self._records)
