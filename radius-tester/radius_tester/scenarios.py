"""
High-level RADIUS test scenarios built on top of the packet/client layer:

* Authentication flows (PAP/CHAP/MS-CHAPv1/MS-CHAPv2/EAP-MD5) incl. multi-round
  Access-Challenge handling (MFA/OTP with State).
* Accounting session lifecycle (Start / Interim-Update / Stop, Accounting-On/Off).
* Dynamic authorization (CoA-Request, Disconnect-Request) per RFC 5176.
* Security / stress scenarios:
    - shared-secret mismatch
    - BlastRADIUS / CVE-2024-3596 Message-Authenticator enforcement check
    - retransmission / duplicate Identifier replay
    - malformed packet & fuzzing
    - concurrent flood / load test with latency percentiles
"""

from __future__ import annotations

import random
import statistics
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import auth, crypto
from .client import Exchange, RadiusClient
from .dictionary import CODE_BY_NAME, DEFAULT, Dictionary
from .packet import Packet, hexdump
from .pcap import PcapWriter


# --------------------------------------------------------------------------- #
# Result container
# --------------------------------------------------------------------------- #
@dataclass
class ScenarioResult:
    scenario: str
    ok: bool
    summary: str
    detail: Dict = field(default_factory=dict)
    exchanges: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "scenario": self.scenario,
            "ok": self.ok,
            "summary": self.summary,
            "detail": self.detail,
            "exchanges": self.exchanges,
        }


def _exchange_to_dict(ex: Exchange, request_authenticator: bytes = None) -> dict:
    d = {
        "src": ex.src,
        "dst": ex.dst,
        "attempts": ex.attempts,
        "rtt_ms": round(ex.rtt_ms, 3) if ex.rtt_ms is not None else None,
        "timed_out": ex.timed_out,
        "error": ex.error,
        "request_hex": ex.request_raw.hex(),
        "request_hexdump": hexdump(ex.request_raw),
    }
    if ex.request is not None:
        d["request"] = ex.request.dissect()
    if ex.response is not None:
        d["response"] = ex.response.dissect()
        d["response_hex"] = ex.response_raw.hex()
        d["response_hexdump"] = hexdump(ex.response_raw)
        d["response_verified"] = getattr(ex, "response_verified", None)
    return d


# --------------------------------------------------------------------------- #
# Attribute helper
# --------------------------------------------------------------------------- #
def apply_attributes(pkt: Packet, attributes: Optional[List] = None) -> None:
    """Apply a list of attribute specs to *pkt*.

    Each spec may be:
      * {"name": "NAS-IP-Address", "value": "10.0.0.1"}
      * {"vendor": "Cisco", "type": 1, "value": "shell:priv-lvl=15"}
      * ("NAS-Port", 1)
    """
    for spec in attributes or []:
        if isinstance(spec, (list, tuple)):
            pkt.add(spec[0], spec[1])
        elif "vendor" in spec and spec.get("vendor") is not None:
            pkt.add_vsa(spec["vendor"], int(spec["type"]), spec["value"])
        else:
            pkt.add(spec["name"], spec["value"])


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #
def authenticate(client: RadiusClient, username: str, password: str,
                 method: str = "pap", attributes: Optional[List] = None,
                 dictionary: Optional[Dictionary] = None,
                 add_message_authenticator: bool = True,
                 max_challenge_rounds: int = 5,
                 challenge_responder: Optional[Callable[[Packet], str]] = None,
                 dictionary_values: Optional[dict] = None) -> ScenarioResult:
    """Run an Access-Request with the chosen inner method.

    Handles multi-round Access-Challenge (Code 11): if the server replies with a
    challenge, *challenge_responder* is called with the challenge packet and must
    return the next password/OTP; the State attribute is echoed back.
    """
    d = dictionary or client_dictionary(client)
    method = method.lower()
    exchanges: List[dict] = []
    rounds = 0
    state: Optional[bytes] = None
    current_password = password

    while rounds <= max_challenge_rounds:
        rounds += 1
        pkt = Packet.build(1, client.secret, dictionary=d)
        pkt.add("User-Name", username)
        apply_attributes(pkt, attributes)
        if state is not None:
            pkt.add("State", state)

        if method == "pap":
            req_auth = crypto.random_bytes(16)
            pkt.authenticator = req_auth
            enc = auth.pap_encrypt(current_password.encode(), client.secret, req_auth)
            pkt.add("User-Password", enc)
        elif method == "chap":
            challenge = crypto.random_bytes(16)
            pkt.add("CHAP-Challenge", challenge)
            pkt.add("CHAP-Password", auth.chap_response(current_password, challenge))
        elif method in ("mschap", "mschapv1", "ms-chapv1"):
            challenge = crypto.random_bytes(8)
            pkt.add("MS-CHAP-Challenge", challenge)
            pkt.add("MS-CHAP-Response", auth.mschap_v1_response(current_password, challenge))
        elif method in ("mschapv2", "ms-chapv2"):
            auth_challenge = crypto.random_bytes(16)
            peer_challenge = crypto.random_bytes(16)
            pkt.add("MS-CHAP-Challenge", auth_challenge)
            resp = auth.mschap_v2_response(username, current_password,
                                           auth_challenge, peer_challenge)
            pkt.add("MS-CHAP2-Response", resp)
        elif method in ("eap-md5", "eap"):
            # EAP-MD5 typically needs a prior Identity round; we send Identity first.
            pkt.add("EAP-Message", auth.eap_identity(rounds, username))
        else:
            return ScenarioResult("authenticate", False,
                                  f"unknown method: {method}")

        if add_message_authenticator or method.startswith("eap"):
            pkt.ensure_message_authenticator()

        ex = client.send(pkt)
        exchanges.append(_exchange_to_dict(ex))

        if ex.response is None:
            return ScenarioResult("authenticate", False,
                                  f"no response (timed_out={ex.timed_out}, "
                                  f"error={ex.error})",
                                  {"method": method, "rounds": rounds},
                                  exchanges)

        code = ex.response.code
        if code == 2:  # Access-Accept
            return ScenarioResult("authenticate", True,
                                  f"Access-Accept after {rounds} round(s)",
                                  {"method": method, "rounds": rounds,
                                   "verified": getattr(ex, "response_verified", None)},
                                  exchanges)
        if code == 3:  # Access-Reject
            reply = ex.response.get("Reply-Message")
            return ScenarioResult("authenticate", False,
                                  "Access-Reject"
                                  + (f": {reply.decode(errors='replace')}" if reply else ""),
                                  {"method": method, "rounds": rounds},
                                  exchanges)
        if code == 11:  # Access-Challenge
            state = ex.response.get("State")
            if challenge_responder is not None:
                current_password = challenge_responder(ex.response)
                continue
            msg = ex.response.get("Reply-Message")
            return ScenarioResult("authenticate", False,
                                  "Access-Challenge received (MFA/OTP) - no "
                                  "challenge_responder supplied"
                                  + (f": {msg.decode(errors='replace')}" if msg else ""),
                                  {"method": method, "rounds": rounds,
                                   "state": state.hex() if state else None},
                                  exchanges)
        return ScenarioResult("authenticate", False,
                              f"unexpected response code {code}",
                              {"method": method}, exchanges)

    return ScenarioResult("authenticate", False,
                          f"exceeded {max_challenge_rounds} challenge rounds",
                          {"method": method}, exchanges)


# --------------------------------------------------------------------------- #
# Accounting
# --------------------------------------------------------------------------- #
def accounting(client: RadiusClient, username: str, status_type: str,
               session_id: Optional[str] = None,
               attributes: Optional[List] = None,
               session_time: Optional[int] = None,
               input_octets: Optional[int] = None,
               output_octets: Optional[int] = None,
               terminate_cause: Optional[str] = None,
               dictionary: Optional[Dictionary] = None,
               port: Optional[int] = None) -> ScenarioResult:
    """Send one Accounting-Request with the given Acct-Status-Type."""
    d = dictionary or client_dictionary(client)
    acct_client = client
    if port is not None and port != client.port:
        acct_client = RadiusClient(client.host, port, client.secret,
                                   client.timeout, client.retries, client.pcap)

    pkt = Packet.build(4, client.secret, dictionary=d)
    pkt.add("User-Name", username)
    pkt.add("Acct-Status-Type", status_type)
    if session_id:
        pkt.add("Acct-Session-Id", session_id)
    if session_time is not None:
        pkt.add("Acct-Session-Time", session_time)
    if input_octets is not None:
        pkt.add("Acct-Input-Octets", input_octets)
    if output_octets is not None:
        pkt.add("Acct-Output-Octets", output_octets)
    if terminate_cause:
        pkt.add("Acct-Terminate-Cause", terminate_cause)
    apply_attributes(pkt, attributes)

    ex = acct_client.send(pkt)
    exchanges = [_exchange_to_dict(ex)]
    ok = ex.response is not None and ex.response.code == 5
    summary = ("Accounting-Response (ACK)" if ok
               else f"no/invalid response (timed_out={ex.timed_out}, error={ex.error})")
    return ScenarioResult("accounting", ok, f"{status_type}: {summary}",
                          {"status_type": status_type, "session_id": session_id},
                          exchanges)


def accounting_session(client: RadiusClient, username: str,
                       session_id: Optional[str] = None,
                       interim_updates: int = 1, interim_interval: float = 0.0,
                       input_octets: int = 1_000_000, output_octets: int = 5_000_000,
                       attributes: Optional[List] = None,
                       dictionary: Optional[Dictionary] = None,
                       port: Optional[int] = None) -> ScenarioResult:
    """Simulate a full session lifecycle: Start -> Interim-Update(s) -> Stop."""
    session_id = session_id or f"sess-{random.randint(10**7, 10**8)}"
    all_ex: List[dict] = []
    all_ok = True

    r = accounting(client, username, "Start", session_id, attributes,
                   session_time=0, dictionary=dictionary, port=port)
    all_ex += r.exchanges
    all_ok &= r.ok

    for i in range(interim_updates):
        if interim_interval:
            time.sleep(interim_interval)
        r = accounting(client, username, "Interim-Update", session_id, attributes,
                       session_time=(i + 1) * 60,
                       input_octets=input_octets // max(interim_updates, 1) * (i + 1),
                       output_octets=output_octets // max(interim_updates, 1) * (i + 1),
                       dictionary=dictionary, port=port)
        all_ex += r.exchanges
        all_ok &= r.ok

    r = accounting(client, username, "Stop", session_id, attributes,
                   session_time=(interim_updates + 1) * 60,
                   input_octets=input_octets, output_octets=output_octets,
                   terminate_cause="User-Request", dictionary=dictionary, port=port)
    all_ex += r.exchanges
    all_ok &= r.ok

    return ScenarioResult("accounting_session", all_ok,
                          f"session {session_id}: Start/{interim_updates}x"
                          f"Interim/Stop {'all ACKed' if all_ok else 'had failures'}",
                          {"session_id": session_id}, all_ex)


# --------------------------------------------------------------------------- #
# Dynamic authorization (RFC 5176)
# --------------------------------------------------------------------------- #
def dynauthz(client: RadiusClient, kind: str, attributes: List,
             dictionary: Optional[Dictionary] = None, port: int = 3799) -> ScenarioResult:
    """Send a CoA-Request (43) or Disconnect-Request (40) to the NAS/server."""
    d = dictionary or client_dictionary(client)
    code = 43 if kind.lower().startswith("coa") else 40
    da_client = RadiusClient(client.host, port, client.secret,
                             client.timeout, client.retries, client.pcap)
    pkt = Packet.build(code, client.secret, dictionary=d)
    apply_attributes(pkt, attributes)
    ex = da_client.send(pkt)
    exchanges = [_exchange_to_dict(ex)]
    result_map = {41: "Disconnect-ACK", 42: "Disconnect-NAK",
                  44: "CoA-ACK", 45: "CoA-NAK"}
    ok = ex.response is not None and ex.response.code in (41, 44)
    name = (result_map.get(ex.response.code, f"code {ex.response.code}")
            if ex.response else "no response")
    return ScenarioResult("dynamic_authorization", ok,
                          f"{'CoA' if code == 43 else 'Disconnect'}-Request -> {name}",
                          {"request_code": code, "port": port}, exchanges)


# --------------------------------------------------------------------------- #
# Security: shared-secret mismatch
# --------------------------------------------------------------------------- #
def shared_secret_test(client: RadiusClient, username: str, password: str,
                       wrong_secret: str = "wrong-secret",
                       dictionary: Optional[Dictionary] = None) -> ScenarioResult:
    """Send an Access-Request with a deliberately wrong secret and report
    whether the server dropped the packet silently or replied."""
    d = dictionary or client_dictionary(client)
    bad = RadiusClient(client.host, client.port, wrong_secret,
                       client.timeout, client.retries, client.pcap)
    pkt = Packet.build(1, bad.secret, dictionary=d)
    pkt.add("User-Name", username)
    req_auth = crypto.random_bytes(16)
    pkt.authenticator = req_auth
    pkt.add("User-Password", auth.pap_encrypt(password.encode(), bad.secret, req_auth))
    ex = bad.send(pkt)
    exchanges = [_exchange_to_dict(ex)]
    if ex.response is None:
        return ScenarioResult("shared_secret_mismatch", True,
                              "server silently dropped the request (expected "
                              "RFC behaviour for a bad secret)",
                              {"wrong_secret": wrong_secret}, exchanges)
    verified = getattr(ex, "response_verified", None)
    return ScenarioResult("shared_secret_mismatch", True,
                          f"server replied ({ex.response.code_name()}); "
                          f"response authenticator valid under wrong secret="
                          f"{verified}",
                          {"wrong_secret": wrong_secret,
                           "response_verified": verified}, exchanges)


# --------------------------------------------------------------------------- #
# Security: BlastRADIUS / CVE-2024-3596
# --------------------------------------------------------------------------- #
def blastradius_check(client: RadiusClient, username: str, password: str,
                      dictionary: Optional[Dictionary] = None) -> ScenarioResult:
    """Check whether the target enforces Message-Authenticator (RFC-compliant
    protection against the BlastRADIUS MD5 forgery attack, CVE-2024-3596).

    Sends two Access-Requests - one WITHOUT and one WITH Message-Authenticator
    (attr 80) - and compares the server's behaviour. A server hardened against
    BlastRADIUS should reject/drop the request that lacks Message-Authenticator.
    """
    d = dictionary or client_dictionary(client)
    exchanges: List[dict] = []

    def _req(with_ma: bool) -> Exchange:
        pkt = Packet.build(1, client.secret, dictionary=d)
        pkt.add("User-Name", username)
        ra = crypto.random_bytes(16)
        pkt.authenticator = ra
        pkt.add("User-Password", auth.pap_encrypt(password.encode(), client.secret, ra))
        if with_ma:
            pkt.ensure_message_authenticator()
        return client.send(pkt)

    ex_without = _req(False)
    exchanges.append(_exchange_to_dict(ex_without))
    ex_with = _req(True)
    exchanges.append(_exchange_to_dict(ex_with))

    without_resp = ex_without.response.code_name() if ex_without.response else "no-response/dropped"
    with_resp = ex_with.response.code_name() if ex_with.response else "no-response/dropped"

    enforced = ex_without.response is None or ex_without.response.code == 3
    if ex_with.response is None:
        verdict = ("INCONCLUSIVE: even the request WITH Message-Authenticator got "
                   "no response - check connectivity/secret")
        enforced = False
    elif enforced:
        verdict = ("HARDENED: server rejected/dropped the request WITHOUT "
                   "Message-Authenticator - appears to enforce RFC-compliant "
                   "signature validation (mitigated against CVE-2024-3596)")
    else:
        verdict = ("VULNERABLE/PERMISSIVE: server accepted an Access-Request "
                   "WITHOUT Message-Authenticator - it does not require attr 80, "
                   "exposing it to BlastRADIUS (CVE-2024-3596) forgery")

    return ScenarioResult("blastradius_cve_2024_3596", enforced, verdict,
                          {"without_message_authenticator": without_resp,
                           "with_message_authenticator": with_resp,
                           "enforces_message_authenticator": enforced}, exchanges)


# --------------------------------------------------------------------------- #
# Retransmission / duplicate Identifier replay
# --------------------------------------------------------------------------- #
def retransmission_test(client: RadiusClient, username: str, password: str,
                        identifier: int = 42, duplicates: int = 3,
                        dictionary: Optional[Dictionary] = None) -> ScenarioResult:
    """Send the *same* Access-Request (same Identifier + Authenticator) multiple
    times to verify the server's duplicate-request cache handling."""
    d = dictionary or client_dictionary(client)
    pkt = Packet.build(1, client.secret, identifier=identifier, dictionary=d)
    pkt.add("User-Name", username)
    ra = crypto.random_bytes(16)
    pkt.authenticator = ra
    pkt.add("User-Password", auth.pap_encrypt(password.encode(), client.secret, ra))
    pkt.ensure_message_authenticator()
    raw = pkt.encode()  # identical bytes each time

    exchanges: List[dict] = []
    rtts: List[float] = []
    codes: List[str] = []
    for _ in range(duplicates):
        ex = client.send_raw(raw, request=pkt)
        exchanges.append(_exchange_to_dict(ex))
        if ex.rtt_ms is not None:
            rtts.append(ex.rtt_ms)
        codes.append(ex.response.code_name() if ex.response else "no-response")

    consistent = len(set(codes)) == 1
    return ScenarioResult("retransmission_duplicate", consistent,
                          f"sent {duplicates}x identical id={identifier}; "
                          f"responses: {codes}; "
                          f"{'consistent (duplicate cache OK)' if consistent else 'inconsistent'}",
                          {"identifier": identifier, "codes": codes,
                           "rtts_ms": [round(r, 3) for r in rtts]}, exchanges)


# --------------------------------------------------------------------------- #
# Malformed / fuzzing
# --------------------------------------------------------------------------- #
def fuzz_test(client: RadiusClient, cases: Optional[List[str]] = None,
              iterations: int = 1, seed: Optional[int] = None,
              dictionary: Optional[Dictionary] = None) -> ScenarioResult:
    """Send a battery of malformed/fuzzed packets and record server reactions.

    Available cases: wrong_length, bad_authenticator, unknown_attribute,
    zero_length_attr, oversized, truncated, garbage, random.
    """
    rng = random.Random(seed)
    d = dictionary or client_dictionary(client)
    all_cases = ["wrong_length", "bad_authenticator", "unknown_attribute",
                 "zero_length_attr", "oversized", "truncated", "garbage"]
    cases = cases or all_cases
    exchanges: List[dict] = []
    responded = 0

    def base_access() -> bytes:
        pkt = Packet.build(1, client.secret, dictionary=d)
        pkt.add("User-Name", "fuzzer")
        ra = crypto.random_bytes(16)
        pkt.authenticator = ra
        pkt.add("User-Password", auth.pap_encrypt(b"x", client.secret, ra))
        return bytearray(pkt.encode())

    for _ in range(iterations):
        for case in cases:
            data = base_access()
            label = case
            if case == "wrong_length":
                struct.pack_into("!H", data, 2, len(data) + 50)  # claim longer
            elif case == "bad_authenticator":
                data[4:20] = crypto.random_bytes(16)  # mismatched auth
            elif case == "unknown_attribute":
                data += struct.pack("!BB", 199, 5) + b"\xde\xad\xbe"
                struct.pack_into("!H", data, 2, len(data))
            elif case == "zero_length_attr":
                data += bytes([241, 0])  # illegal zero length
            elif case == "oversized":
                pad = b"\xAA" * 4200  # >4096 total
                data += struct.pack("!BB", 198, 2) + b""  # harmless marker
                data += pad
                struct.pack_into("!H", data, 2, min(len(data), 0xFFFF))
            elif case == "truncated":
                data = data[:len(data) // 2]
            elif case == "garbage":
                data = bytearray(crypto.random_bytes(rng.randint(4, 80)))
                if len(data) >= 1:
                    data[0] = 1  # Access-Request code
            ex = client.send_raw(bytes(data), expect_reply=True)
            ex_d = _exchange_to_dict(ex)
            ex_d["fuzz_case"] = label
            exchanges.append(ex_d)
            if ex.response is not None:
                responded += 1

    total = len(exchanges)
    return ScenarioResult("fuzzing", True,
                          f"sent {total} malformed packet(s); server responded to "
                          f"{responded}, ignored {total - responded} "
                          f"(silent drop is the safe behaviour)",
                          {"cases": cases, "iterations": iterations,
                           "responded": responded, "ignored": total - responded},
                          exchanges)


# --------------------------------------------------------------------------- #
# Load / concurrent flood
# --------------------------------------------------------------------------- #
def load_test(client: RadiusClient, username: str, password: str,
              total: int = 100, concurrency: int = 10, qps: Optional[float] = None,
              method: str = "pap", dictionary: Optional[Dictionary] = None,
              add_message_authenticator: bool = True) -> ScenarioResult:
    """Send *total* Access-Requests across *concurrency* worker threads,
    optionally rate-limited to *qps*, measuring latency percentiles + loss."""
    d = dictionary or client_dictionary(client)
    lock = threading.Lock()
    rtts: List[float] = []
    sent = [0]
    received = [0]
    accepts = [0]
    rejects = [0]
    errors = [0]
    start_barrier = threading.Event()
    interval = (1.0 / qps) if qps else 0.0
    next_send_time = [time.perf_counter()]
    time_lock = threading.Lock()

    def one_request():
        pkt = Packet.build(1, client.secret, dictionary=d)
        pkt.add("User-Name", username)
        ra = crypto.random_bytes(16)
        pkt.authenticator = ra
        pkt.add("User-Password", auth.pap_encrypt(password.encode(), client.secret, ra))
        if add_message_authenticator:
            pkt.ensure_message_authenticator()
        # fresh client per request so sockets/identifiers don't collide
        c = RadiusClient(client.host, client.port, client.secret,
                         client.timeout, retries=0)
        ex = c.send(pkt)
        with lock:
            sent[0] += 1
            if ex.response is not None:
                received[0] += 1
                if ex.rtt_ms is not None:
                    rtts.append(ex.rtt_ms)
                if ex.response.code == 2:
                    accepts[0] += 1
                elif ex.response.code == 3:
                    rejects[0] += 1
            elif ex.error:
                errors[0] += 1

    def worker(count: int):
        start_barrier.wait()
        for _ in range(count):
            if interval:
                with time_lock:
                    now = time.perf_counter()
                    wait = next_send_time[0] - now
                    next_send_time[0] += interval
                if wait > 0:
                    time.sleep(wait)
            one_request()

    per = [total // concurrency] * concurrency
    for i in range(total % concurrency):
        per[i] += 1
    threads = [threading.Thread(target=worker, args=(c,)) for c in per if c > 0]
    for t in threads:
        t.start()
    wall_start = time.perf_counter()
    start_barrier.set()
    for t in threads:
        t.join()
    wall = time.perf_counter() - wall_start

    loss = sent[0] - received[0]
    loss_pct = (loss / sent[0] * 100.0) if sent[0] else 0.0
    stats = {}
    if rtts:
        srt = sorted(rtts)
        def pct(p):
            k = max(0, min(len(srt) - 1, int(round(p / 100.0 * (len(srt) - 1)))))
            return round(srt[k], 3)
        stats = {
            "min_ms": round(min(srt), 3),
            "avg_ms": round(statistics.fmean(srt), 3),
            "p50_ms": pct(50),
            "p95_ms": pct(95),
            "p99_ms": pct(99),
            "max_ms": round(max(srt), 3),
        }

    achieved_qps = round(sent[0] / wall, 2) if wall > 0 else 0.0
    summary = (f"sent={sent[0]} recv={received[0]} loss={loss} ({loss_pct:.1f}%) "
               f"accept={accepts[0]} reject={rejects[0]} err={errors[0]} "
               f"wall={wall:.2f}s qps={achieved_qps}")
    return ScenarioResult("load_test", loss == 0, summary,
                          {"sent": sent[0], "received": received[0], "loss": loss,
                           "loss_pct": round(loss_pct, 2), "accepts": accepts[0],
                           "rejects": rejects[0], "errors": errors[0],
                           "wall_s": round(wall, 3), "achieved_qps": achieved_qps,
                           "concurrency": concurrency, "latency": stats}, [])


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def client_dictionary(client: RadiusClient) -> Dictionary:
    return getattr(client, "dictionary", None) or DEFAULT
