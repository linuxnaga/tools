"""
Command-line interface for the RADIUS Protocol Tester.

Examples
--------
# authenticate (PAP) against a server
python -m radius_tester.cli auth -H 127.0.0.1 -s testing123 -u alice -p password

# CHAP / MS-CHAPv2
python -m radius_tester.cli auth -H host -u bob -p hunter2 --method chap
python -m radius_tester.cli auth -H host -u bob -p hunter2 --method mschapv2

# full accounting session
python -m radius_tester.cli acct-session -H host -u alice --interims 3

# dynamic authorization
python -m radius_tester.cli coa -H host --attr Acct-Session-Id=sess-1 \
    --attr Framed-IP-Address=10.0.0.5
python -m radius_tester.cli disconnect -H host --attr User-Name=alice

# security + stress
python -m radius_tester.cli blastradius -H host -u alice -p password
python -m radius_tester.cli fuzz -H host
python -m radius_tester.cli retrans -H host -u alice -p password
python -m radius_tester.cli load -H host -u alice -p password --total 500 --concurrency 25 --qps 200

# start the mock server / web dashboard
python -m radius_tester.cli mockserver
python -m radius_tester.cli web
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .client import RadiusClient
from .dictionary import load_freeradius_dictionary
from .pcap import PcapWriter
from . import scenarios


def _parse_attrs(items: Optional[List[str]]) -> List:
    """Parse --attr Name=Value and --vsa Vendor:Type=Value specs."""
    out = []
    for it in items or []:
        if it.startswith("vsa:") or ":" in it.split("=", 1)[0]:
            left, value = it.split("=", 1)
            left = left[4:] if left.startswith("vsa:") else left
            vendor, vtype = left.split(":", 1)
            out.append({"vendor": vendor, "type": int(vtype, 0), "value": value})
        else:
            name, value = it.split("=", 1)
            out.append({"name": name, "value": value})
    return out


def _mk_client(args) -> RadiusClient:
    pcap = PcapWriter() if getattr(args, "pcap", None) else None
    d = load_freeradius_dictionary(args.dictionary) if getattr(args, "dictionary", None) else None
    c = RadiusClient(args.host, getattr(args, "port", 1812), args.secret,
                     timeout=args.timeout, retries=args.retries, pcap=pcap)
    if d is not None:
        c.dictionary = d
    return c


def _emit(result, args):
    data = result.to_dict()
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2))
    else:
        status = "PASS" if result.ok else "FAIL/NOTE"
        print(f"[{status}] {result.scenario}: {result.summary}")
        if result.detail:
            print("  detail:", json.dumps(result.detail, indent=2).replace("\n", "\n  "))
        if getattr(args, "verbose", False):
            for i, ex in enumerate(result.exchanges, 1):
                print(f"\n  --- exchange {i} ({ex['src']} -> {ex['dst']}) ---")
                if ex.get("request"):
                    _print_dissect(ex["request"], "REQUEST")
                    print("    " + ex["request_hexdump"].replace("\n", "\n    "))
                if ex.get("response"):
                    _print_dissect(ex["response"], "RESPONSE")
                    print("    " + ex.get("response_hexdump", "").replace("\n", "\n    "))
                elif ex.get("timed_out"):
                    print("    (no response - timed out)")
    if getattr(args, "pcap", None):
        args._client.pcap.write(args.pcap)
        print(f"\n  wrote pcap: {args.pcap} ({len(args._client.pcap)} packets)")
    if getattr(args, "out", None):
        with open(args.out, "w") as fh:
            json.dump(data, fh, indent=2)
        print(f"  wrote json: {args.out}")


def _print_dissect(d, label):
    print(f"    {label}: {d['code_name']} (Code {d['code']}) id={d['identifier']} "
          f"auth={d['authenticator'][:16]}...")
    for a in d["attributes"]:
        if a["type"] == 26:
            print(f"      [26] VSA {a['vendor_name']}/{a['attr_name']} = {a['value']}")
        else:
            print(f"      [{a['type']:>3}] {a['name']} = {a['value']}")


# --------------------------------------------------------------------------- #
# command handlers
# --------------------------------------------------------------------------- #
def cmd_auth(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.authenticate(c, args.user, args.password, method=args.method,
                               attributes=_parse_attrs(args.attr),
                               add_message_authenticator=not args.no_message_authenticator)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_acct(args):
    c = _mk_client(args)
    args._client = c
    c.port = args.port
    r = scenarios.accounting(c, args.user, args.status, session_id=args.session_id,
                             attributes=_parse_attrs(args.attr),
                             session_time=args.session_time,
                             input_octets=args.input_octets,
                             output_octets=args.output_octets,
                             terminate_cause=args.terminate_cause)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_acct_session(args):
    c = _mk_client(args)
    args._client = c
    c.port = args.port
    r = scenarios.accounting_session(c, args.user, session_id=args.session_id,
                                     interim_updates=args.interims,
                                     interim_interval=args.interval,
                                     attributes=_parse_attrs(args.attr))
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_coa(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.dynauthz(c, "coa", _parse_attrs(args.attr), port=args.coa_port)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_disconnect(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.dynauthz(c, "disconnect", _parse_attrs(args.attr), port=args.coa_port)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_blastradius(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.blastradius_check(c, args.user, args.password)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_secret(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.shared_secret_test(c, args.user, args.password,
                                     wrong_secret=args.wrong_secret)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_fuzz(args):
    c = _mk_client(args)
    args._client = c
    cases = args.cases.split(",") if args.cases else None
    r = scenarios.fuzz_test(c, cases=cases, iterations=args.iterations, seed=args.seed)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_retrans(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.retransmission_test(c, args.user, args.password,
                                      identifier=args.identifier,
                                      duplicates=args.duplicates)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_load(args):
    c = _mk_client(args)
    args._client = c
    r = scenarios.load_test(c, args.user, args.password, total=args.total,
                            concurrency=args.concurrency, qps=args.qps,
                            method=args.method)
    _emit(r, args)
    return 0 if r.ok else 1


def cmd_mockserver(args):
    from .mockserver import MockRadiusServer
    import time
    srv = MockRadiusServer(secret=args.secret, host=args.host,
                           auth_port=args.port, acct_port=args.acct_port,
                           coa_port=args.coa_port,
                           require_message_authenticator=args.require_message_authenticator)
    srv.start()
    print(f"Mock RADIUS server on {args.host} auth={args.port} acct={args.acct_port} "
          f"coa={args.coa_port} secret='{args.secret}'")
    print(f"Users: {srv.users} | OTP: {srv.otp_users}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
        print("\nstats:", srv.stats)
    return 0


def cmd_web(args):
    from .webapp import run
    run(host=args.bind, port=args.web_port)
    return 0


# --------------------------------------------------------------------------- #
# argument parsing
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="radius-tester",
                                description="RADIUS Protocol Tester & AAA Simulator")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp, need_port=1812):
        sp.add_argument("-H", "--host", required=True, help="target RADIUS server")
        sp.add_argument("-s", "--secret", default="testing123", help="shared secret")
        sp.add_argument("--port", type=int, default=need_port, help="auth port")
        sp.add_argument("--timeout", type=float, default=3.0)
        sp.add_argument("--retries", type=int, default=2)
        sp.add_argument("--dictionary", help="FreeRADIUS dictionary file to load")
        sp.add_argument("--attr", action="append",
                        help="attribute Name=Value, or VSA Vendor:Type=Value "
                             "(repeatable)")
        sp.add_argument("--json", action="store_true", help="JSON output")
        sp.add_argument("-v", "--verbose", action="store_true",
                        help="print dissected packets + hexdump")
        sp.add_argument("--pcap", help="write a .pcap of the exchange")
        sp.add_argument("--out", help="write the JSON result to a file")

    sp = sub.add_parser("auth", help="run an Access-Request")
    common(sp)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("-p", "--password", default="")
    sp.add_argument("--method", default="pap",
                    choices=["pap", "chap", "mschap", "mschapv1", "mschapv2",
                             "eap-md5", "eap"])
    sp.add_argument("--no-message-authenticator", action="store_true")
    sp.set_defaults(func=cmd_auth)

    sp = sub.add_parser("acct", help="send one Accounting-Request")
    common(sp, need_port=1813)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("--status", required=True,
                    choices=["Start", "Stop", "Interim-Update",
                             "Accounting-On", "Accounting-Off"])
    sp.add_argument("--session-id")
    sp.add_argument("--session-time", type=int)
    sp.add_argument("--input-octets", type=int)
    sp.add_argument("--output-octets", type=int)
    sp.add_argument("--terminate-cause")
    sp.set_defaults(func=cmd_acct)

    sp = sub.add_parser("acct-session", help="simulate Start/Interim/Stop lifecycle")
    common(sp, need_port=1813)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("--session-id")
    sp.add_argument("--interims", type=int, default=1)
    sp.add_argument("--interval", type=float, default=0.0)
    sp.set_defaults(func=cmd_acct_session)

    sp = sub.add_parser("coa", help="send a CoA-Request (RFC 5176)")
    common(sp)
    sp.add_argument("--coa-port", type=int, default=3799)
    sp.set_defaults(func=cmd_coa)

    sp = sub.add_parser("disconnect", help="send a Disconnect-Request (RFC 5176)")
    common(sp)
    sp.add_argument("--coa-port", type=int, default=3799)
    sp.set_defaults(func=cmd_disconnect)

    sp = sub.add_parser("blastradius", help="CVE-2024-3596 Message-Authenticator check")
    common(sp)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("-p", "--password", default="")
    sp.set_defaults(func=cmd_blastradius)

    sp = sub.add_parser("secret-test", help="test behaviour with a wrong shared secret")
    common(sp)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("-p", "--password", default="")
    sp.add_argument("--wrong-secret", default="wrong-secret")
    sp.set_defaults(func=cmd_secret)

    sp = sub.add_parser("fuzz", help="send malformed/fuzzed packets")
    common(sp)
    sp.add_argument("--cases", help="comma list: wrong_length,bad_authenticator,"
                                    "unknown_attribute,zero_length_attr,oversized,"
                                    "truncated,garbage")
    sp.add_argument("--iterations", type=int, default=1)
    sp.add_argument("--seed", type=int)
    sp.set_defaults(func=cmd_fuzz)

    sp = sub.add_parser("retrans", help="duplicate Identifier replay test")
    common(sp)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("-p", "--password", default="")
    sp.add_argument("--identifier", type=int, default=42)
    sp.add_argument("--duplicates", type=int, default=3)
    sp.set_defaults(func=cmd_retrans)

    sp = sub.add_parser("load", help="concurrent flood / load test")
    common(sp)
    sp.add_argument("-u", "--user", required=True)
    sp.add_argument("-p", "--password", default="")
    sp.add_argument("--total", type=int, default=100)
    sp.add_argument("--concurrency", type=int, default=10)
    sp.add_argument("--qps", type=float, help="target queries/sec (rate limit)")
    sp.add_argument("--method", default="pap")
    sp.set_defaults(func=cmd_load)

    sp = sub.add_parser("mockserver", help="run the built-in mock RADIUS server")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--secret", default="testing123")
    sp.add_argument("--port", type=int, default=1812)
    sp.add_argument("--acct-port", type=int, default=1813)
    sp.add_argument("--coa-port", type=int, default=3799)
    sp.add_argument("--require-message-authenticator", action="store_true")
    sp.set_defaults(func=cmd_mockserver)

    sp = sub.add_parser("web", help="launch the FastAPI web dashboard")
    sp.add_argument("--bind", default="127.0.0.1")
    sp.add_argument("--web-port", type=int, default=8000)
    sp.set_defaults(func=cmd_web)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
