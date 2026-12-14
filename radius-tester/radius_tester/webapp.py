"""
FastAPI web dashboard for the RADIUS Protocol Tester.

Run with::

    python -m radius_tester.cli web
    # or
    uvicorn radius_tester.webapp:app --reload

Then open http://127.0.0.1:8000. The dashboard drives every scenario, shows the
Wireshark-style AVP tree + hex dump for each packet, can start/stop the built-in
mock server, and exports JSON profiles / pcaps.
"""

from __future__ import annotations

import base64
import os
from typing import List, Optional

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import HTMLResponse, JSONResponse, Response
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
except ImportError as e:  # pragma: no cover
    raise SystemExit(
        "FastAPI is required for the web dashboard. Install with:\n"
        "  pip install fastapi uvicorn\n"
        f"(import error: {e})"
    )

from .client import RadiusClient
from .dictionary import DEFAULT, load_freeradius_dictionary
from .mockserver import MockRadiusServer
from .pcap import PcapWriter
from . import scenarios

app = FastAPI(title="RADIUS Protocol Tester & AAA Simulator", version="1.0.0")

_HERE = os.path.dirname(os.path.abspath(__file__))
_STATIC = os.path.join(_HERE, "static")

# a single mock server instance controllable from the UI
_mock: Optional[MockRadiusServer] = None


# --------------------------------------------------------------------------- #
# request models
# --------------------------------------------------------------------------- #
class Target(BaseModel):
    host: str = "127.0.0.1"
    port: int = 1812
    secret: str = "testing123"
    timeout: float = 3.0
    retries: int = 2
    dictionary_path: Optional[str] = None
    capture_pcap: bool = True


class AttrSpec(BaseModel):
    name: Optional[str] = None
    vendor: Optional[str] = None
    type: Optional[int] = None
    value: str = ""


class AuthReq(Target):
    username: str
    password: str = ""
    method: str = "pap"
    add_message_authenticator: bool = True
    attributes: List[AttrSpec] = []


class AcctReq(Target):
    port: int = 1813
    username: str
    session_id: Optional[str] = None
    interims: int = 1
    attributes: List[AttrSpec] = []


class DynReq(Target):
    coa_port: int = 3799
    kind: str = "coa"  # coa | disconnect
    attributes: List[AttrSpec] = []


class SecReq(Target):
    username: str = "test"
    password: str = ""
    wrong_secret: str = "wrong-secret"


class FuzzReq(Target):
    cases: Optional[List[str]] = None
    iterations: int = 1
    seed: Optional[int] = None


class RetransReq(Target):
    username: str
    password: str = ""
    identifier: int = 42
    duplicates: int = 3


class LoadReq(Target):
    username: str
    password: str = ""
    total: int = 100
    concurrency: int = 10
    qps: Optional[float] = None
    method: str = "pap"


class MockReq(BaseModel):
    host: str = "127.0.0.1"
    secret: str = "testing123"
    auth_port: int = 1812
    acct_port: int = 1813
    coa_port: int = 3799
    require_message_authenticator: bool = False


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _attrs(specs: List[AttrSpec]) -> List:
    out = []
    for s in specs:
        if s.vendor:
            out.append({"vendor": s.vendor, "type": s.type, "value": s.value})
        elif s.name:
            out.append({"name": s.name, "value": s.value})
    return out


def _client(t: Target) -> RadiusClient:
    pcap = PcapWriter() if t.capture_pcap else None
    c = RadiusClient(t.host, t.port, t.secret, timeout=t.timeout,
                     retries=t.retries, pcap=pcap)
    if t.dictionary_path and os.path.exists(t.dictionary_path):
        c.dictionary = load_freeradius_dictionary(t.dictionary_path)
    return c


def _result(c: RadiusClient, result) -> dict:
    d = result.to_dict()
    if c.pcap is not None and len(c.pcap):
        d["pcap_base64"] = base64.b64encode(c.pcap.to_bytes()).decode()
        d["pcap_packets"] = len(c.pcap)
    return d


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
def index():
    path = os.path.join(_STATIC, "index.html")
    with open(path) as fh:
        return HTMLResponse(fh.read())


@app.get("/api/meta")
def meta():
    from .dictionary import CODES, VENDORS
    attrs = sorted({a.name for a in DEFAULT.by_name.values() if a.vendor is None})
    return {
        "codes": CODES,
        "vendors": VENDORS,
        "attributes": attrs,
        "methods": ["pap", "chap", "mschap", "mschapv1", "mschapv2", "eap-md5"],
        "acct_status": ["Start", "Interim-Update", "Stop",
                        "Accounting-On", "Accounting-Off"],
        "fuzz_cases": ["wrong_length", "bad_authenticator", "unknown_attribute",
                       "zero_length_attr", "oversized", "truncated", "garbage"],
        "mock_running": _mock is not None,
    }


@app.post("/api/auth")
def api_auth(req: AuthReq):
    c = _client(req)
    r = scenarios.authenticate(c, req.username, req.password, method=req.method,
                               attributes=_attrs(req.attributes),
                               add_message_authenticator=req.add_message_authenticator)
    return _result(c, r)


@app.post("/api/accounting")
def api_accounting(req: AcctReq):
    c = _client(req)
    c.port = req.port
    r = scenarios.accounting_session(c, req.username, session_id=req.session_id,
                                     interim_updates=req.interims,
                                     attributes=_attrs(req.attributes), port=req.port)
    return _result(c, r)


@app.post("/api/dynauthz")
def api_dynauthz(req: DynReq):
    c = _client(req)
    r = scenarios.dynauthz(c, req.kind, _attrs(req.attributes), port=req.coa_port)
    return _result(c, r)


@app.post("/api/blastradius")
def api_blastradius(req: SecReq):
    c = _client(req)
    r = scenarios.blastradius_check(c, req.username, req.password)
    return _result(c, r)


@app.post("/api/secret-test")
def api_secret(req: SecReq):
    c = _client(req)
    r = scenarios.shared_secret_test(c, req.username, req.password,
                                     wrong_secret=req.wrong_secret)
    return _result(c, r)


@app.post("/api/fuzz")
def api_fuzz(req: FuzzReq):
    c = _client(req)
    r = scenarios.fuzz_test(c, cases=req.cases, iterations=req.iterations, seed=req.seed)
    return _result(c, r)


@app.post("/api/retrans")
def api_retrans(req: RetransReq):
    c = _client(req)
    r = scenarios.retransmission_test(c, req.username, req.password,
                                      identifier=req.identifier,
                                      duplicates=req.duplicates)
    return _result(c, r)


@app.post("/api/load")
def api_load(req: LoadReq):
    c = _client(req)
    r = scenarios.load_test(c, req.username, req.password, total=req.total,
                            concurrency=req.concurrency, qps=req.qps, method=req.method)
    return _result(c, r)


@app.post("/api/mock/start")
def api_mock_start(req: MockReq):
    global _mock
    if _mock is not None:
        return {"ok": False, "message": "mock server already running",
                "stats": _mock.stats}
    _mock = MockRadiusServer(secret=req.secret, host=req.host,
                             auth_port=req.auth_port, acct_port=req.acct_port,
                             coa_port=req.coa_port,
                             require_message_authenticator=req.require_message_authenticator)
    try:
        _mock.start()
    except OSError as e:
        _mock = None
        raise HTTPException(400, f"could not bind: {e}")
    return {"ok": True, "message": "mock server started",
            "users": _mock.users, "otp_users": _mock.otp_users,
            "ports": {"auth": req.auth_port, "acct": req.acct_port, "coa": req.coa_port}}


@app.post("/api/mock/stop")
def api_mock_stop():
    global _mock
    if _mock is None:
        return {"ok": False, "message": "no mock server running"}
    stats = dict(_mock.stats)
    _mock.stop()
    _mock = None
    return {"ok": True, "message": "mock server stopped", "stats": stats}


@app.get("/api/mock/status")
def api_mock_status():
    if _mock is None:
        return {"running": False}
    return {"running": True, "stats": _mock.stats,
            "require_message_authenticator": _mock.require_message_authenticator}


def run(host: str = "127.0.0.1", port: int = 8000):
    import uvicorn
    print(f"RADIUS Tester dashboard: http://{host}:{port}")
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":  # pragma: no cover
    run()
