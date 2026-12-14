"""
RADIUS dictionary: packet codes, standard attributes (RFC 2865/2866/2869),
value enumerations, and vendor-specific attribute (VSA) helpers.

A compact built-in dictionary is always available. Standard FreeRADIUS-format
dictionary files can also be loaded with :func:`load_freeradius_dictionary`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Optional


# --------------------------------------------------------------------------- #
# Packet codes
# --------------------------------------------------------------------------- #
CODES = {
    1: "Access-Request",
    2: "Access-Accept",
    3: "Access-Reject",
    4: "Accounting-Request",
    5: "Accounting-Response",
    11: "Access-Challenge",
    12: "Status-Server",
    13: "Status-Client",
    40: "Disconnect-Request",
    41: "Disconnect-ACK",
    42: "Disconnect-NAK",
    43: "CoA-Request",
    44: "CoA-ACK",
    45: "CoA-NAK",
}
CODE_BY_NAME = {v: k for k, v in CODES.items()}


# --------------------------------------------------------------------------- #
# Attribute definitions
# --------------------------------------------------------------------------- #
@dataclass
class AttrDef:
    name: str
    number: int
    type: str  # string | octets | integer | ipaddr | ipv6addr | date | ifid | byte
    vendor: Optional[int] = None  # vendor id for VSAs, else None
    values: Dict[str, int] = field(default_factory=dict)  # named value -> int


@dataclass
class VendorDef:
    name: str
    id: int


# RFC 2865 / 2866 / 2869 standard attributes (the commonly used subset).
_STD = [
    ("User-Name", 1, "string"),
    ("User-Password", 2, "octets"),
    ("CHAP-Password", 3, "octets"),
    ("NAS-IP-Address", 4, "ipaddr"),
    ("NAS-Port", 5, "integer"),
    ("Service-Type", 6, "integer"),
    ("Framed-Protocol", 7, "integer"),
    ("Framed-IP-Address", 8, "ipaddr"),
    ("Framed-IP-Netmask", 9, "ipaddr"),
    ("Framed-Routing", 10, "integer"),
    ("Filter-Id", 11, "string"),
    ("Framed-MTU", 12, "integer"),
    ("Framed-Compression", 13, "integer"),
    ("Login-IP-Host", 14, "ipaddr"),
    ("Reply-Message", 18, "string"),
    ("Callback-Number", 19, "string"),
    ("State", 24, "octets"),
    ("Class", 25, "octets"),
    ("Vendor-Specific", 26, "octets"),
    ("Session-Timeout", 27, "integer"),
    ("Idle-Timeout", 28, "integer"),
    ("Termination-Action", 29, "integer"),
    ("Called-Station-Id", 30, "string"),
    ("Calling-Station-Id", 31, "string"),
    ("NAS-Identifier", 32, "string"),
    ("Proxy-State", 33, "octets"),
    ("Acct-Status-Type", 40, "integer"),
    ("Acct-Delay-Time", 41, "integer"),
    ("Acct-Input-Octets", 42, "integer"),
    ("Acct-Output-Octets", 43, "integer"),
    ("Acct-Session-Id", 44, "string"),
    ("Acct-Authentic", 45, "integer"),
    ("Acct-Session-Time", 46, "integer"),
    ("Acct-Input-Packets", 47, "integer"),
    ("Acct-Output-Packets", 48, "integer"),
    ("Acct-Terminate-Cause", 49, "integer"),
    ("Acct-Multi-Session-Id", 50, "string"),
    ("Acct-Link-Count", 51, "integer"),
    ("Acct-Input-Gigawords", 52, "integer"),
    ("Acct-Output-Gigawords", 53, "integer"),
    ("Event-Timestamp", 55, "date"),
    ("CHAP-Challenge", 60, "octets"),
    ("NAS-Port-Type", 61, "integer"),
    ("Port-Limit", 62, "integer"),
    ("Tunnel-Type", 64, "integer"),
    ("Tunnel-Medium-Type", 65, "integer"),
    ("Tunnel-Client-Endpoint", 66, "string"),
    ("Tunnel-Server-Endpoint", 67, "string"),
    ("Acct-Tunnel-Connection", 68, "string"),
    ("Tunnel-Private-Group-Id", 81, "string"),
    ("Tunnel-Assignment-Id", 82, "string"),
    ("Tunnel-Preference", 83, "integer"),
    ("EAP-Message", 79, "octets"),
    ("Message-Authenticator", 80, "octets"),
    ("NAS-Port-Id", 87, "string"),
    ("Framed-Interface-Id", 96, "ifid"),
    ("Framed-IPv6-Prefix", 97, "octets"),
    ("Framed-IPv6-Address", 168, "ipv6addr"),
]

# Named value enumerations for selected integer attributes.
_VALUES = {
    "Service-Type": {
        "Login-User": 1, "Framed-User": 2, "Callback-Login-User": 3,
        "Callback-Framed-User": 4, "Outbound-User": 5, "Administrative-User": 6,
        "NAS-Prompt-User": 7, "Authenticate-Only": 8, "Call-Check": 10,
    },
    "Acct-Status-Type": {
        "Start": 1, "Stop": 2, "Interim-Update": 3,
        "Accounting-On": 7, "Accounting-Off": 8,
    },
    "Acct-Terminate-Cause": {
        "User-Request": 1, "Lost-Carrier": 2, "Lost-Service": 3,
        "Idle-Timeout": 4, "Session-Timeout": 5, "Admin-Reset": 6,
        "Admin-Reboot": 7, "Port-Error": 8, "NAS-Error": 9, "NAS-Request": 10,
        "NAS-Reboot": 11,
    },
    "NAS-Port-Type": {
        "Async": 0, "Sync": 1, "ISDN": 2, "ISDN-V120": 3, "ISDN-V110": 4,
        "Virtual": 5, "PIAFS": 6, "HDLC-Clear-Channel": 7, "X.25": 8,
        "X.75": 9, "G.3-Fax": 10, "SDSL": 11, "ADSL-CAP": 12, "ADSL-DMT": 13,
        "IDSL": 14, "Ethernet": 15, "xDSL": 16, "Cable": 17, "Wireless-Other": 18,
        "Wireless-802.11": 19,
    },
    "Tunnel-Type": {
        "PPTP": 1, "L2F": 2, "L2TP": 3, "VLAN": 13,
    },
    "Tunnel-Medium-Type": {
        "IP": 1, "IPv6": 2, "802": 6,
    },
    "Framed-Protocol": {"PPP": 1, "SLIP": 2},
}

# A few well-known vendors for VSA convenience.
VENDORS = {
    "Cisco": 9,
    "Microsoft": 311,
    "Aruba": 14823,
    "MikroTik": 14988,
    "Fortinet": 12356,
    "Juniper": 2636,
    "HP": 11,
    "Ruckus": 25053,
}
VENDOR_BY_ID = {v: k for k, v in VENDORS.items()}

# Selected Microsoft VSAs needed for MS-CHAP.
_MS_VSA = [
    ("MS-CHAP-Response", 1, "octets", 311),
    ("MS-CHAP-Challenge", 11, "octets", 311),
    ("MS-CHAP2-Response", 25, "octets", 311),
    ("MS-CHAP2-Success", 26, "octets", 311),
    ("MS-MPPE-Encryption-Policy", 7, "integer", 311),
    ("MS-MPPE-Encryption-Types", 8, "integer", 311),
]


class Dictionary:
    """Holds attribute definitions keyed by name and by (vendor, number)."""

    def __init__(self) -> None:
        self.by_name: Dict[str, AttrDef] = {}
        self.by_number: Dict[tuple, AttrDef] = {}  # (vendor_or_None, number)
        self.vendors: Dict[str, int] = dict(VENDORS)
        self._load_builtin()

    def _add(self, attr: AttrDef) -> None:
        self.by_name[attr.name.lower()] = attr
        self.by_number[(attr.vendor, attr.number)] = attr

    def _load_builtin(self) -> None:
        for name, num, typ in _STD:
            self._add(AttrDef(name, num, typ, None, dict(_VALUES.get(name, {}))))
        for name, num, typ, vid in _MS_VSA:
            self._add(AttrDef(name, num, typ, vid))

    # -- lookup -------------------------------------------------------------- #
    def get(self, name: str) -> Optional[AttrDef]:
        return self.by_name.get(name.lower())

    def get_by_number(self, number: int, vendor: Optional[int] = None) -> Optional[AttrDef]:
        return self.by_number.get((vendor, number))

    def vendor_id(self, name_or_id) -> Optional[int]:
        if isinstance(name_or_id, int):
            return name_or_id
        return self.vendors.get(name_or_id) or (int(name_or_id) if str(name_or_id).isdigit() else None)

    # -- FreeRADIUS format loader ------------------------------------------- #
    def load_freeradius_file(self, path: str, _base_dir: Optional[str] = None) -> int:
        """Load a FreeRADIUS-format dictionary file. Returns #attributes added.

        Supports ATTRIBUTE, VALUE, VENDOR, BEGIN-VENDOR/END-VENDOR and $INCLUDE.
        """
        base_dir = _base_dir or os.path.dirname(os.path.abspath(path))
        added = 0
        current_vendor: Optional[int] = None
        with open(path, "r", errors="replace") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = re.split(r"\s+", line)
                kw = parts[0].upper()

                if kw == "$INCLUDE" and len(parts) >= 2:
                    inc = parts[1]
                    inc_path = inc if os.path.isabs(inc) else os.path.join(base_dir, inc)
                    if os.path.exists(inc_path):
                        added += self.load_freeradius_file(inc_path, base_dir)
                elif kw == "VENDOR" and len(parts) >= 3:
                    self.vendors[parts[1]] = int(parts[2])
                    VENDOR_BY_ID[int(parts[2])] = parts[1]
                elif kw == "BEGIN-VENDOR" and len(parts) >= 2:
                    current_vendor = self.vendors.get(parts[1])
                elif kw == "END-VENDOR":
                    current_vendor = None
                elif kw == "ATTRIBUTE" and len(parts) >= 4:
                    name, num_s, typ = parts[1], parts[2], parts[3].lower()
                    try:
                        num = int(num_s, 0)
                    except ValueError:
                        continue
                    vendor = current_vendor
                    # inline "vendor=" or appended vendor token
                    for p in parts[4:]:
                        m = re.match(r"vendor=(\w+)", p)
                        if m:
                            vendor = self.vendors.get(m.group(1))
                    typ = {"abinary": "octets", "ether": "octets", "tlv": "octets"}.get(typ, typ)
                    self._add(AttrDef(name, num, typ, vendor))
                    added += 1
                elif kw == "VALUE" and len(parts) >= 4:
                    attr = self.get(parts[1])
                    if attr is not None:
                        try:
                            attr.values[parts[2]] = int(parts[3], 0)
                        except ValueError:
                            pass
        return added


def load_freeradius_dictionary(path: str) -> Dictionary:
    d = Dictionary()
    d.load_freeradius_file(path)
    return d


# Shared default instance.
DEFAULT = Dictionary()
