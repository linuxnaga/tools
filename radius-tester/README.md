# RADIUS Protocol Tester & AAA Simulator

A comprehensive, interactive tool for testing any RADIUS server — FreeRADIUS,
Cisco ISE, Windows NPS, Aruba ClearPass, Okta RADIUS Agent — across
authentication, accounting, dynamic authorization (CoA/Disconnect), and a full
battery of security / stress / edge-case scenarios.

It ships with **three interfaces that share one core library**:

* a **web dashboard** (FastAPI + HTML/JS) with a Wireshark-style packet inspector,
* a structured **CLI**, and
* an importable **Python API**.

Packets are crafted from raw bytes over UDP sockets (no `pyrad` dependency
required), so malformed/fuzzed packets and non-RFC behaviour are fully testable.
A **built-in mock RADIUS server** lets you exercise everything end-to-end
without standing up FreeRADIUS.

> **Authorized use only.** The security checks (BlastRADIUS, fuzzing, flood)
> are intended for testing infrastructure you own or are explicitly authorized
> to assess.

---

## Setup

Requires **Python 3.9+**. The core library and CLI have **no third-party
dependencies**. The web dashboard needs FastAPI + uvicorn.

```bash
cd radius-tester

# option A — just the CLI / library (stdlib only, nothing to install)
python -m radius_tester.cli --help

# option B — install as a package (adds the `radius-tester` command)
pip install -e .              # core
pip install -e ".[web]"       # core + web dashboard
# or simply:
pip install -r requirements.txt
```

---

## Quick start (no external server needed)

Terminal 1 — start the bundled mock server:

```bash
python -m radius_tester.cli mockserver
# auth=1812  acct=1813  coa=3799  secret=testing123
# users: alice/password, bob/hunter2, test/test   OTP user: mfauser (code 123456)
```

Terminal 2 — run a test:

```bash
python -m radius_tester.cli auth -H 127.0.0.1 -u alice -p password -v
```

Or launch the **web dashboard** and drive everything from the browser (it can
start/stop the mock server for you):

```bash
python -m radius_tester.cli web          # http://127.0.0.1:8000
# or:  uvicorn radius_tester.webapp:app
```

---

## What it covers

### 1. Core AAA packet types & flows
| Capability | Codes | Notes |
|---|---|---|
| Authentication | Access-Request (1) → Accept (2) / Reject (3) / Challenge (11) | Multi-round Access-Challenge handled with `State` echo (MFA/OTP) |
| Accounting | Accounting-Request (4) → Response (5) | `Start`/`Interim-Update`/`Stop`, plus `Accounting-On`/`Accounting-Off`; configurable `Acct-Session-Id`, `Acct-Session-Time`, input/output octets, terminate cause |
| Dynamic Authorization (RFC 5176) | Disconnect-Request (40) → ACK (41)/NAK (42); CoA-Request (43) → ACK (44)/NAK (45) | VLAN reassignment, bandwidth change, forced disconnect |

### 2. Authentication methods (inner protocols)
* **PAP** — `User-Password` MD5 + shared-secret hiding (RFC 2865 §5.2)
* **CHAP** — random `CHAP-Challenge` + MD5 `CHAP-Password`
* **MS-CHAPv1 / MS-CHAPv2** — NT-hash (MD4) + DES ChallengeResponse for Windows NPS / AD
* **EAP** — `EAP-Message` (attr 79) with automatic fragmentation into 253-byte AVPs, `Message-Authenticator` (attr 80) HMAC-MD5; EAP-Identity / EAP-MD5 helpers (PEAP/TTLS type codes included)

All MS-CHAP crypto (MD4, DES) is implemented in pure Python — no extra packages.

### 3. Standard attributes & VSAs
* Any RFC 2865 / 2866 / 2869 AVP by name (`NAS-IP-Address`, `NAS-Port-Type`,
  `Calling-Station-Id`, `Called-Station-Id`, `Service-Type`, `Framed-IP-Address`,
  `Tunnel-Private-Group-Id` for VLANs, `Filter-Id`, `Session-Timeout`, …).
* **Vendor-Specific Attributes** (attr 26) for Cisco, Microsoft, Aruba, MikroTik,
  Fortinet, Juniper and more — inject Vendor-Id + Vendor-Type + string/integer/hex value.
* Load standard **FreeRADIUS dictionary files** with `--dictionary` (supports
  `ATTRIBUTE`, `VALUE`, `VENDOR`, `BEGIN/END-VENDOR`, `$INCLUDE`).

### 4. Protocol edge cases, stress & security
* **Shared-secret mismatch** — distinguishes silent drop vs. malformed-authenticator reply.
* **BlastRADIUS / CVE-2024-3596** — sends Access-Request *with* and *without*
  `Message-Authenticator` (attr 80) and reports whether the server enforces
  RFC-compliant signature validation (hardened) or accepts unsigned requests (vulnerable).
* **Retransmission / duplicate Identifier replay** — resends identical packets
  (same Identifier + Authenticator) to test the server's duplicate cache; configurable timeout & retries.
* **Malformed / fuzzing** — wrong lengths, mismatched authenticators, unknown
  attributes, zero-length AVPs, oversized (>4096-byte) payloads, truncation, random garbage.
* **Load / concurrent flood** — N requests across M worker threads with optional
  QPS cap; reports min / avg / p50 / p95 / p99 / max latency and packet-loss rate.

### 5. Packet inspector & logging
* Raw **hex dump** alongside a decoded **Wireshark-style AVP tree** (Code,
  Identifier, Length, Authenticator, and every request/response attribute incl. VSAs).
* **Export** test results as JSON (`--out`) and packet captures as **`.pcap`**
  (`--pcap`, opens directly in Wireshark) or readable text logs (`-v`).

---

## CLI reference

```
python -m radius_tester.cli <command> [options]

Commands:
  auth           Access-Request (--method pap|chap|mschap|mschapv1|mschapv2|eap-md5)
  acct           one Accounting-Request (--status Start|Stop|Interim-Update|Accounting-On|Accounting-Off)
  acct-session   full Start → Interim-Update(s) → Stop lifecycle (--interims N)
  coa            CoA-Request (RFC 5176)
  disconnect     Disconnect-Request (RFC 5176)
  blastradius    CVE-2024-3596 Message-Authenticator enforcement check
  secret-test    behaviour with a wrong shared secret
  retrans        duplicate Identifier replay (--identifier, --duplicates)
  fuzz           malformed-packet battery (--cases, --iterations)
  load           concurrent flood (--total, --concurrency, --qps)
  mockserver     run the built-in mock RADIUS server
  web            launch the FastAPI dashboard

Common options:
  -H/--host  -s/--secret  --port  --timeout  --retries
  --attr Name=Value         standard AVP (repeatable)
  --attr vsa:Vendor:Type=Value   vendor-specific attribute
  --dictionary FILE         load a FreeRADIUS dictionary
  -v/--verbose  --json  --pcap FILE  --out FILE
```

### Examples

```bash
# PAP against FreeRADIUS, verbose with hexdump
python -m radius_tester.cli auth -H 10.0.0.1 -s mysecret -u alice -p pass -v

# MS-CHAPv2 for Windows NPS, with a Cisco AV-pair VSA, capture to pcap
python -m radius_tester.cli auth -H nps.lab -u bob -p hunter2 --method mschapv2 \
    --attr NAS-IP-Address=10.0.0.5 --attr Called-Station-Id=00-11-22-33-44-55 \
    --attr vsa:Cisco:1=shell:priv-lvl=15 --pcap nps.pcap

# VLAN assignment via CoA
python -m radius_tester.cli coa -H nas.lab -s secret \
    --attr Acct-Session-Id=sess-42 --attr Tunnel-Type=VLAN \
    --attr Tunnel-Medium-Type=802 --attr Tunnel-Private-Group-Id=200

# Full accounting session
python -m radius_tester.cli acct-session -H 10.0.0.1 --port 1813 -u alice --interims 3

# Security checks
python -m radius_tester.cli blastradius -H ise.lab -u alice -p pass
python -m radius_tester.cli secret-test  -H ise.lab -u alice -p pass --wrong-secret nope
python -m radius_tester.cli fuzz         -H ise.lab -v
python -m radius_tester.cli retrans      -H ise.lab -u alice -p pass --duplicates 5

# Load test: 1000 requests, 50 concurrent, capped at 400 qps, JSON out
python -m radius_tester.cli load -H ise.lab -u alice -p pass \
    --total 1000 --concurrency 50 --qps 400 --json --out load.json
```

---

## Python API

```python
from radius_tester import RadiusClient, PcapWriter, scenarios

pcap = PcapWriter()
c = RadiusClient("10.0.0.1", port=1812, secret="mysecret", timeout=3, retries=2, pcap=pcap)

r = scenarios.authenticate(c, "alice", "password", method="mschapv2",
                           attributes=[{"name": "NAS-IP-Address", "value": "10.0.0.5"},
                                       {"vendor": "Cisco", "type": 1, "value": "shell:priv-lvl=15"}])
print(r.ok, r.summary)
for ex in r.exchanges:
    print(ex["request"]["code_name"], "->", ex.get("response", {}).get("code_name"))

pcap.write("exchange.pcap")

# multi-round MFA/OTP
r = scenarios.authenticate(c, "mfauser", "pw", challenge_responder=lambda chal: input("OTP: "))

# build a packet by hand
from radius_tester import Packet
p = Packet.build("Access-Request", "mysecret")
p.add("User-Name", "alice").add("NAS-Port-Type", "Wireless-802.11")
p.add_vsa("MikroTik", 3, "100M/100M")   # Mikrotik-Rate-Limit
print(p)                                # dissected view
```

---

## Testing against a real server

### FreeRADIUS (quick lab)
```bash
# /etc/freeradius/3.0/clients.conf
client testbox { ipaddr = 127.0.0.1  secret = testing123 }
# add a user:  alice  Cleartext-Password := "password"
sudo freeradius -X            # run in debug mode

python -m radius_tester.cli auth -H 127.0.0.1 -s testing123 -u alice -p password -v
```

The same `-H/-s/-u/-p` arguments work against Cisco ISE, Windows NPS, Aruba
ClearPass and Okta's RADIUS Agent — point `-H` at the server, set the shared
secret, pick the `--method` the server expects, and add any required AVPs/VSAs.

---

## Mock server details

```bash
python -m radius_tester.cli mockserver [--require-message-authenticator]
```

* Validates PAP, CHAP, MS-CHAPv1 and MS-CHAPv2.
* Issues a real Access-Challenge for the OTP user `mfauser` (reply `123456`).
* Answers Accounting-Request, CoA-Request and Disconnect-Request.
* Keeps a 30-second duplicate-request cache.
* With `--require-message-authenticator`, silently drops Access-Requests that
  lack a valid `Message-Authenticator` — a **BlastRADIUS-hardened** server — so
  you can see the `blastradius` check report *HARDENED* vs. *VULNERABLE*.

---

## Self-tests

```bash
python tests/test_endtoend.py      # or: python -m pytest -q
```

Spins up the mock server on ephemeral loopback ports and exercises every
scenario plus the MD4/NT-hash/PAP crypto vectors — no external server required.

---

## Project layout

```
radius_tester/
├── crypto.py       MD4, DES, MD5/HMAC-MD5, DES-key expansion (pure Python)
├── dictionary.py   codes, RFC AVPs, value enums, VSAs, FreeRADIUS loader
├── packet.py       encode/decode, authenticators, Message-Authenticator, dissector
├── auth.py         PAP, CHAP, MS-CHAPv1/v2, EAP helpers
├── client.py       UDP transport: timeout, retries, retransmission, raw send
├── scenarios.py    auth, accounting, CoA/Disconnect, BlastRADIUS, fuzz, replay, load
├── mockserver.py   self-contained mock RADIUS server
├── pcap.py         libpcap (.pcap) writer
├── cli.py          command-line interface
├── webapp.py       FastAPI app + JSON API
└── static/index.html   single-page dashboard with packet inspector
tests/test_endtoend.py
```
