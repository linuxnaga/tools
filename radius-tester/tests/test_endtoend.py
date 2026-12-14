"""
End-to-end self-tests. Run with:  python -m pytest -q   (or) python tests/test_endtoend.py

They spin up the built-in mock RADIUS server on loopback with ephemeral ports
and exercise every scenario, so they need no external RADIUS server.
"""

import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from radius_tester import auth, crypto
from radius_tester.client import RadiusClient
from radius_tester.mockserver import MockRadiusServer
from radius_tester.packet import Packet
from radius_tester import scenarios


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _server(**kw):
    ports = {"auth_port": _free_port(), "acct_port": _free_port(), "coa_port": _free_port()}
    srv = MockRadiusServer(host="127.0.0.1", **ports, **kw).start()
    time.sleep(0.1)
    return srv, ports


def _client(srv, ports, port_key="auth_port", **kw):
    return RadiusClient("127.0.0.1", ports[port_key], srv.secret.decode(),
                        timeout=1.0, retries=1, **kw)


# --------------------------------------------------------------------------- #
# crypto unit checks
# --------------------------------------------------------------------------- #
def test_md4_known_vector():
    assert crypto.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert crypto.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"


def test_nt_hash_known_vector():
    # NT hash of "password"
    assert auth.nt_password_hash("password").hex() == "8846f7eaee8fb117ad06bdd830b7586c"


def test_pap_roundtrip():
    secret = b"s3cr3t"
    ra = crypto.random_bytes(16)
    enc = auth.pap_encrypt(b"hunter2", secret, ra)
    assert auth.pap_decrypt(enc, secret, ra) == b"hunter2"


def test_packet_roundtrip():
    p = Packet.build(1, "secret")
    p.add("User-Name", "alice")
    p.add("NAS-IP-Address", "10.0.0.1")
    p.add("NAS-Port-Type", "Ethernet")
    raw = p.encode()
    d = Packet.decode(raw, "secret")
    assert d.get("User-Name") == b"alice"
    assert d.dissect()["code_name"] == "Access-Request"


# --------------------------------------------------------------------------- #
# scenario checks
# --------------------------------------------------------------------------- #
def test_auth_methods():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        for method in ("pap", "chap", "mschapv1", "mschapv2"):
            r = scenarios.authenticate(c, "alice", "password", method=method)
            assert r.ok, f"{method} should accept: {r.summary}"
            bad = scenarios.authenticate(c, "alice", "wrongpw", method=method)
            assert not bad.ok, f"{method} should reject wrong pw"
    finally:
        srv.stop()


def test_mfa_challenge():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.authenticate(c, "mfauser", "ignored", method="pap",
                                   challenge_responder=lambda pkt: "123456")
        assert r.ok, r.summary
        assert r.detail["rounds"] == 2
    finally:
        srv.stop()


def test_accounting_session():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.accounting_session(c, "alice", interim_updates=2,
                                         port=ports["acct_port"])
        assert r.ok, r.summary
    finally:
        srv.stop()


def test_coa_and_disconnect():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.dynauthz(c, "coa", [{"name": "User-Name", "value": "alice"}],
                               port=ports["coa_port"])
        assert r.ok and "CoA-ACK" in r.summary, r.summary
        r = scenarios.dynauthz(c, "disconnect",
                               [{"name": "Acct-Session-Id", "value": "s1"}],
                               port=ports["coa_port"])
        assert r.ok and "Disconnect-ACK" in r.summary, r.summary
    finally:
        srv.stop()


def test_blastradius_permissive_vs_hardened():
    # permissive server accepts without Message-Authenticator -> flagged vulnerable
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.blastradius_check(c, "alice", "password")
        assert r.detail["enforces_message_authenticator"] is False
        assert "VULNERABLE" in r.summary or "PERMISSIVE" in r.summary
    finally:
        srv.stop()

    # hardened server requires Message-Authenticator -> enforced
    srv, ports = _server(require_message_authenticator=True)
    try:
        c = _client(srv, ports)
        r = scenarios.blastradius_check(c, "alice", "password")
        assert r.detail["enforces_message_authenticator"] is True
        assert "HARDENED" in r.summary
    finally:
        srv.stop()


def test_shared_secret_mismatch():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.shared_secret_test(c, "alice", "password",
                                         wrong_secret="definitely-wrong")
        assert r.ok  # scenario itself completes; server drops/rejects
    finally:
        srv.stop()


def test_retransmission_duplicate_cache():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.retransmission_test(c, "alice", "password", duplicates=4)
        assert r.ok, r.summary
        assert len(set(r.detail["codes"])) == 1
    finally:
        srv.stop()


def test_fuzzing_does_not_crash_server():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.fuzz_test(c, iterations=2)
        assert r.ok
        # server still answers a valid request afterwards
        good = scenarios.authenticate(c, "alice", "password")
        assert good.ok
    finally:
        srv.stop()


def test_load_test():
    srv, ports = _server()
    try:
        c = _client(srv, ports)
        r = scenarios.load_test(c, "alice", "password", total=60, concurrency=12)
        assert r.detail["sent"] == 60
        assert r.detail["accepts"] >= 1
        assert "latency" in r.detail
    finally:
        srv.stop()


def _run_all():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        fn()
        print(f"  ok  {fn.__name__}")
        passed += 1
    print(f"\n{passed}/{len(fns)} tests passed")


if __name__ == "__main__":
    _run_all()
