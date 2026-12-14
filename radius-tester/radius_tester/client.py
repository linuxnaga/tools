"""
Low-level RADIUS client: sends a packet over UDP and waits for a reply,
with configurable timeout, retry count, and support for raw/duplicate sends
(used by the retransmission and fuzzing scenarios).
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from typing import List, Optional

from .packet import Packet, RadiusError
from .pcap import PcapWriter


@dataclass
class Exchange:
    """A single request/response exchange with timing + raw bytes."""
    request: Optional[Packet]
    request_raw: bytes
    response: Optional[Packet] = None
    response_raw: bytes = b""
    rtt_ms: Optional[float] = None
    attempts: int = 1
    timed_out: bool = False
    error: Optional[str] = None
    src: str = ""
    dst: str = ""


class RadiusClient:
    def __init__(self, host: str, port: int = 1812, secret: str = "testing123",
                 timeout: float = 3.0, retries: int = 2,
                 pcap: Optional[PcapWriter] = None, bind_addr: str = "0.0.0.0"):
        self.host = host
        self.port = port
        self.secret = secret.encode() if isinstance(secret, str) else secret
        self.timeout = timeout
        self.retries = retries
        self.pcap = pcap
        self.bind_addr = bind_addr

    # -- core send --------------------------------------------------------- #
    def send_raw(self, data: bytes, request: Optional[Packet] = None,
                 expect_reply: bool = True) -> Exchange:
        """Send raw bytes to the server and optionally await a reply."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.bind_addr, 0))
        src_host, src_port = sock.getsockname()[0], sock.getsockname()[1]
        dst = f"{self.host}:{self.port}"
        ex = Exchange(request=request, request_raw=data, dst=dst,
                      src=f"{src_host}:{src_port}")
        try:
            attempts = 0
            start = time.perf_counter()
            while attempts <= self.retries:
                attempts += 1
                sock.sendto(data, (self.host, self.port))
                if self.pcap is not None:
                    self.pcap.add_udp(src_host, src_port, self.host, self.port, data)
                if not expect_reply:
                    ex.attempts = attempts
                    return ex
                sock.settimeout(self.timeout)
                try:
                    resp, addr = sock.recvfrom(65535)
                    ex.rtt_ms = (time.perf_counter() - start) * 1000.0
                    ex.response_raw = resp
                    ex.attempts = attempts
                    if self.pcap is not None:
                        self.pcap.add_udp(addr[0], addr[1], src_host, src_port, resp)
                    try:
                        ex.response = Packet.decode(resp, self.secret, request.dictionary
                                                    if request else None)
                    except RadiusError as e:
                        ex.error = f"decode failed: {e}"
                    return ex
                except socket.timeout:
                    continue
            ex.timed_out = True
            ex.attempts = attempts
            return ex
        except Exception as e:  # pragma: no cover - network errors
            ex.error = str(e)
            return ex
        finally:
            sock.close()

    def send(self, packet: Packet, expect_reply: bool = True) -> Exchange:
        """Encode and send a Packet, awaiting a reply with retransmission."""
        data = packet.encode()
        ex = self.send_raw(data, request=packet, expect_reply=expect_reply)
        # verify the response authenticator when we got one
        if ex.response is not None:
            try:
                ex.response_verified = ex.response.verify_response(packet.authenticator)
            except Exception:
                ex.response_verified = False
        return ex
