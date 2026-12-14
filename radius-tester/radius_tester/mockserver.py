"""
A small, self-contained mock RADIUS server.

It is NOT a production AAA server - it exists so the tester can be exercised
end-to-end without FreeRADIUS. It supports:

* Access-Request  -> Access-Accept / Access-Reject (PAP, CHAP, MS-CHAPv2),
                     optional multi-round Access-Challenge for an OTP user.
* Accounting-Request -> Accounting-Response.
* CoA-Request / Disconnect-Request -> ACK/NAK.
* Optional Message-Authenticator enforcement (to demo the BlastRADIUS check).
* A duplicate-request cache keyed on (client, id, authenticator).

Run standalone::

    python -m radius_tester.mockserver --auth-port 1812 --acct-port 1813
"""

from __future__ import annotations

import argparse
import socket
import threading
import time
from typing import Dict, Optional, Tuple

from . import auth, crypto
from .dictionary import DEFAULT
from .packet import Packet


class MockRadiusServer:
    def __init__(self, secret: str = "testing123",
                 users: Optional[Dict[str, str]] = None,
                 auth_port: int = 1812, acct_port: int = 1813, coa_port: int = 3799,
                 host: str = "127.0.0.1",
                 require_message_authenticator: bool = False,
                 otp_users: Optional[Dict[str, str]] = None):
        self.secret = secret.encode()
        self.users = users or {"alice": "password", "bob": "hunter2", "test": "test"}
        self.otp_users = otp_users or {"mfauser": "123456"}  # expects OTP via challenge
        self.host = host
        self.auth_port = auth_port
        self.acct_port = acct_port
        self.coa_port = coa_port
        self.require_message_authenticator = require_message_authenticator
        self._socks = []
        self._threads = []
        self._running = False
        self._dup_cache: Dict[Tuple, Tuple[float, bytes]] = {}
        self._challenge_state: Dict[bytes, str] = {}
        self.stats = {"access": 0, "accept": 0, "reject": 0, "challenge": 0,
                      "accounting": 0, "coa": 0, "disconnect": 0, "dropped": 0}

    # -- lifecycle --------------------------------------------------------- #
    def start(self) -> "MockRadiusServer":
        self._running = True
        self._listen(self.auth_port, self._handle_auth)
        self._listen(self.acct_port, self._handle_acct)
        self._listen(self.coa_port, self._handle_coa)
        return self

    def _listen(self, port: int, handler):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, port))
        sock.settimeout(0.5)
        self._socks.append(sock)
        t = threading.Thread(target=self._serve, args=(sock, handler), daemon=True)
        t.start()
        self._threads.append(t)

    def _serve(self, sock, handler):
        while self._running:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                reply = handler(data, addr)
                if reply is not None:
                    sock.sendto(reply, addr)
            except Exception:
                self.stats["dropped"] += 1

    def stop(self):
        self._running = False
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        self._socks.clear()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # -- helpers ----------------------------------------------------------- #
    def _dup_check(self, addr, pkt: Packet, raw: bytes) -> Optional[bytes]:
        key = (addr, pkt.code, pkt.identifier, pkt.authenticator)
        now = time.time()
        # evict old
        for k in [k for k, (t, _) in self._dup_cache.items() if now - t > 30]:
            self._dup_cache.pop(k, None)
        if key in self._dup_cache:
            return self._dup_cache[key][1]
        return None

    def _store_dup(self, addr, pkt: Packet, reply: bytes):
        key = (addr, pkt.code, pkt.identifier, pkt.authenticator)
        self._dup_cache[key] = (time.time(), reply)

    def _make_reply(self, req: Packet, code: int) -> Packet:
        reply = Packet(code=code, identifier=req.identifier,
                       authenticator=req.authenticator, dictionary=DEFAULT,
                       secret=self.secret)
        return reply

    def _finalize(self, reply: Packet, req_authenticator: bytes) -> bytes:
        # add Message-Authenticator for Access replies, then compute Response Auth
        if reply.code in (2, 3, 11):
            reply.ensure_message_authenticator()
        # encode with zeroed auth then compute response authenticator
        reply.authenticator = req_authenticator
        attr_blob = reply._attr_bytes(message_authenticator_zero=reply.has_message_authenticator())
        import struct
        length = 20 + len(attr_blob)
        header = struct.pack("!BBH", reply.code, reply.identifier, length)
        if reply.has_message_authenticator():
            ma = crypto.hmac_md5(self.secret, header + req_authenticator + attr_blob)
            for a in reply.attributes:
                if a.vendor is None and a.number == 80:
                    a.value = ma
            attr_blob = reply._attr_bytes()
        resp_auth = crypto.md5(header, req_authenticator, attr_blob, self.secret)
        return header + resp_auth + attr_blob

    def _verify_message_authenticator(self, pkt: Packet, raw: bytes) -> bool:
        if not pkt.has_message_authenticator():
            return False
        import struct
        received = pkt.get("Message-Authenticator")
        attr_blob = pkt._attr_bytes(message_authenticator_zero=True)
        length = 20 + len(attr_blob)
        header = struct.pack("!BBH", pkt.code, pkt.identifier, length)
        expected = crypto.hmac_md5(self.secret, header + pkt.authenticator + attr_blob)
        return expected == received

    # -- handlers ---------------------------------------------------------- #
    def _handle_auth(self, raw: bytes, addr) -> Optional[bytes]:
        try:
            pkt = Packet.decode(raw, self.secret)
        except Exception:
            self.stats["dropped"] += 1
            return None
        if pkt.code != 1:
            return None
        self.stats["access"] += 1

        dup = self._dup_check(addr, pkt, raw)
        if dup is not None:
            return dup

        # BlastRADIUS enforcement demo
        if self.require_message_authenticator:
            if not pkt.has_message_authenticator() or not self._verify_message_authenticator(pkt, raw):
                self.stats["dropped"] += 1
                return None  # silent drop like a hardened server

        username_b = pkt.get("User-Name")
        username = username_b.decode(errors="replace") if username_b else ""

        # OTP / challenge user
        state = pkt.get("State")
        if username in self.otp_users:
            if state is None:
                # issue a challenge
                reply = self._make_reply(pkt, 11)
                st = crypto.random_bytes(8)
                self._challenge_state[st] = username
                reply.add("State", st)
                reply.add("Reply-Message", "Enter your OTP code:")
                self.stats["challenge"] += 1
                out = self._finalize(reply, pkt.authenticator)
                self._store_dup(addr, pkt, out)
                return out
            else:
                # verify the OTP carried in User-Password
                enc = pkt.get("User-Password")
                otp = (auth.pap_decrypt(enc, self.secret, pkt.authenticator).decode(errors="replace")
                       if enc else "")
                ok = otp == self.otp_users.get(username)
                reply = self._make_reply(pkt, 2 if ok else 3)
                reply.add("Reply-Message", "OTP accepted" if ok else "Bad OTP")
                self.stats["accept" if ok else "reject"] += 1
                out = self._finalize(reply, pkt.authenticator)
                self._store_dup(addr, pkt, out)
                return out

        ok = self._check_credentials(pkt, username)
        reply = self._make_reply(pkt, 2 if ok else 3)
        if ok:
            reply.add("Reply-Message", "Welcome")
            reply.add("Session-Timeout", 3600)
            reply.add("Framed-IP-Address", "10.10.10.100")
        else:
            reply.add("Reply-Message", "Authentication failed")
        self.stats["accept" if ok else "reject"] += 1
        out = self._finalize(reply, pkt.authenticator)
        self._store_dup(addr, pkt, out)
        return out

    def _check_credentials(self, pkt: Packet, username: str) -> bool:
        expected = self.users.get(username)
        if expected is None:
            return False

        # PAP
        enc = pkt.get("User-Password")
        if enc is not None:
            got = auth.pap_decrypt(enc, self.secret, pkt.authenticator)
            return got == expected.encode()

        # CHAP
        chap_pw = pkt.get("CHAP-Password")
        if chap_pw is not None:
            challenge = pkt.get("CHAP-Challenge") or pkt.authenticator
            return auth.chap_verify(chap_pw, expected, challenge)

        # MS-CHAPv2
        ms_resp = pkt.get("MS-CHAP2-Response")
        ms_chal = pkt.get("MS-CHAP-Challenge")
        if ms_resp is not None and ms_chal is not None and len(ms_resp) >= 50:
            peer_challenge = ms_resp[2:18]
            nt_response = ms_resp[26:50]
            challenge8 = auth._challenge_hash(peer_challenge, ms_chal, username.encode())
            nthash = auth.nt_password_hash(expected)
            expected_resp = auth._challenge_response(challenge8, nthash)
            return expected_resp == nt_response

        # MS-CHAPv1
        ms1 = pkt.get("MS-CHAP-Response")
        if ms1 is not None and ms_chal is not None and len(ms1) >= 50:
            nt_response = ms1[26:50]
            nthash = auth.nt_password_hash(expected)
            expected_resp = auth._challenge_response(ms_chal[:8], nthash)
            return expected_resp == nt_response

        # EAP-Identity only (no inner method) -> reject (needs challenge handshake)
        return False

    def _handle_acct(self, raw: bytes, addr) -> Optional[bytes]:
        try:
            pkt = Packet.decode(raw, self.secret)
        except Exception:
            return None
        if pkt.code != 4:
            return None
        self.stats["accounting"] += 1
        dup = self._dup_check(addr, pkt, raw)
        if dup is not None:
            return dup
        reply = self._make_reply(pkt, 5)  # Accounting-Response
        out = self._finalize(reply, pkt.authenticator)
        self._store_dup(addr, pkt, out)
        return out

    def _handle_coa(self, raw: bytes, addr) -> Optional[bytes]:
        try:
            pkt = Packet.decode(raw, self.secret)
        except Exception:
            return None
        if pkt.code == 43:  # CoA-Request -> CoA-ACK
            self.stats["coa"] += 1
            reply = self._make_reply(pkt, 44)
        elif pkt.code == 40:  # Disconnect-Request -> Disconnect-ACK
            self.stats["disconnect"] += 1
            reply = self._make_reply(pkt, 41)
        else:
            return None
        return self._finalize(reply, pkt.authenticator)


def main():
    ap = argparse.ArgumentParser(description="Mock RADIUS server for testing")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--secret", default="testing123")
    ap.add_argument("--auth-port", type=int, default=1812)
    ap.add_argument("--acct-port", type=int, default=1813)
    ap.add_argument("--coa-port", type=int, default=3799)
    ap.add_argument("--require-message-authenticator", action="store_true",
                    help="reject Access-Requests lacking a valid Message-Authenticator "
                         "(simulates a BlastRADIUS-hardened server)")
    args = ap.parse_args()
    srv = MockRadiusServer(secret=args.secret, host=args.host,
                           auth_port=args.auth_port, acct_port=args.acct_port,
                           coa_port=args.coa_port,
                           require_message_authenticator=args.require_message_authenticator)
    srv.start()
    print(f"Mock RADIUS server listening on {args.host} "
          f"(auth={args.auth_port}, acct={args.acct_port}, coa={args.coa_port})")
    print(f"Users: {list(srv.users)} | OTP users: {list(srv.otp_users)} "
          f"| secret='{args.secret}'")
    print("Ctrl-C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
        print("\nstopped. stats:", srv.stats)


if __name__ == "__main__":
    main()
