"""
RADIUS packet model: build, encode, decode, and dissect packets.

Implements the RFC 2865 packet layout::

    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |     Code      |  Identifier   |            Length             |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                                                               |
    |                         Authenticator                         |
    |                           (16 bytes)                          |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |  Attributes ...
    +-+-+-+-+-+-+-+-+-

Attributes are encoded by type based on the dictionary. Vendor-Specific
attributes (26) are supported for building and dissecting.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union

from . import crypto
from .dictionary import CODES, DEFAULT, Dictionary, VENDOR_BY_ID, AttrDef


class RadiusError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Attribute value (en/de)coding
# --------------------------------------------------------------------------- #
def encode_value(attr: Optional[AttrDef], value, dictionary: Dictionary) -> bytes:
    """Encode a python value into RADIUS wire bytes for *attr*.

    *value* may already be bytes (used verbatim), an int, or a string. For
    integer attributes a named value from the dictionary is accepted.
    """
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)

    typ = attr.type if attr else "octets"

    if typ == "integer":
        if isinstance(value, str):
            if attr and value in attr.values:
                ival = attr.values[value]
            else:
                ival = int(value, 0)
        else:
            ival = int(value)
        return struct.pack("!I", ival & 0xFFFFFFFF)
    if typ == "byte":
        return struct.pack("!B", int(value) & 0xFF)
    if typ == "ipaddr":
        return socket.inet_aton(str(value))
    if typ == "ipv6addr":
        return socket.inet_pton(socket.AF_INET6, str(value))
    if typ == "date":
        return struct.pack("!I", int(value) & 0xFFFFFFFF)
    if typ == "ifid":
        v = str(value)
        return bytes.fromhex(v.replace(":", "")) if ":" in v or len(v) == 16 else str(value).encode()
    # string / octets
    if isinstance(value, str):
        # allow 0x-prefixed hex for octets
        if typ == "octets" and value.startswith("0x"):
            return bytes.fromhex(value[2:])
        return value.encode("utf-8")
    return bytes(value)


def decode_value(attr: Optional[AttrDef], raw: bytes):
    typ = attr.type if attr else "octets"
    try:
        if typ == "integer" and len(raw) == 4:
            iv = struct.unpack("!I", raw)[0]
            if attr:
                for name, val in attr.values.items():
                    if val == iv:
                        return f"{name} ({iv})"
            return iv
        if typ == "byte" and len(raw) == 1:
            return raw[0]
        if typ == "ipaddr" and len(raw) == 4:
            return socket.inet_ntoa(raw)
        if typ == "ipv6addr" and len(raw) == 16:
            return socket.inet_ntop(socket.AF_INET6, raw)
        if typ == "date" and len(raw) == 4:
            return struct.unpack("!I", raw)[0]
        if typ == "string":
            return raw.decode("utf-8", "replace")
    except Exception:  # pragma: no cover - defensive
        pass
    return "0x" + raw.hex()


# --------------------------------------------------------------------------- #
# Attribute container
# --------------------------------------------------------------------------- #
@dataclass
class Attribute:
    number: int
    value: bytes                 # raw wire value (already encoded)
    vendor: Optional[int] = None
    name: Optional[str] = None

    def wire(self) -> bytes:
        """Serialize this attribute (including VSA wrapping) to bytes."""
        if self.vendor is None:
            body = self.value
            if len(body) > 253:
                # transparently split long attributes (e.g. EAP, Class)
                raise RadiusError(
                    f"attribute {self.number} value too long ({len(body)}); "
                    "use split_long=True when adding"
                )
            return struct.pack("!BB", self.number, len(body) + 2) + body
        # Vendor-Specific Attribute (26): 4-byte vendor id + vendor TLV
        vsa = struct.pack("!I", self.vendor)
        vtlv = struct.pack("!BB", self.number, len(self.value) + 2) + self.value
        body = vsa + vtlv
        return struct.pack("!BB", 26, len(body) + 2) + body


# --------------------------------------------------------------------------- #
# Packet
# --------------------------------------------------------------------------- #
@dataclass
class Packet:
    code: int
    identifier: int = 0
    authenticator: bytes = b"\x00" * 16
    attributes: List[Attribute] = field(default_factory=list)
    dictionary: Dictionary = field(default=DEFAULT, repr=False)
    secret: bytes = b""

    # -- construction helpers ---------------------------------------------- #
    @classmethod
    def build(cls, code: Union[int, str], secret: Union[str, bytes],
              identifier: Optional[int] = None,
              dictionary: Optional[Dictionary] = None) -> "Packet":
        d = dictionary or DEFAULT
        if isinstance(code, str):
            from .dictionary import CODE_BY_NAME
            code = CODE_BY_NAME[code]
        ident = identifier if identifier is not None else crypto.random_bytes(1)[0]
        sec = secret.encode() if isinstance(secret, str) else secret
        return cls(code=code, identifier=ident, dictionary=d, secret=sec)

    def add(self, name: str, value, vendor=None, split_long: bool = True) -> "Packet":
        """Add an attribute by name (or ``vendor:number`` / raw number)."""
        attr_def = None
        vid = None
        number = None

        if vendor is not None:
            vid = self.dictionary.vendor_id(vendor)

        if isinstance(name, int):
            number = name
            attr_def = self.dictionary.get_by_number(number, vid)
        else:
            attr_def = self.dictionary.get(name)
            if attr_def is None and ":" in name:
                vpart, apart = name.split(":", 1)
                vid = self.dictionary.vendor_id(vpart)
                number = int(apart, 0)
            elif attr_def is not None:
                number = attr_def.number
                if attr_def.vendor is not None:
                    vid = attr_def.vendor
            else:
                raise RadiusError(f"unknown attribute: {name}")

        raw = encode_value(attr_def, value, self.dictionary)

        # EAP-Message and other long values must be split into 253-byte chunks.
        if split_long and vid is None and len(raw) > 253:
            for i in range(0, len(raw), 253):
                self.attributes.append(Attribute(number, raw[i:i + 253], None,
                                                  attr_def.name if attr_def else None))
            return self

        self.attributes.append(Attribute(number, raw, vid,
                                          attr_def.name if attr_def else None))
        return self

    def add_vsa(self, vendor, vendor_type: int, value) -> "Packet":
        """Add a Vendor-Specific Attribute with an explicit vendor + type."""
        vid = self.dictionary.vendor_id(vendor)
        attr_def = self.dictionary.get_by_number(vendor_type, vid)
        raw = encode_value(attr_def, value, self.dictionary)
        self.attributes.append(Attribute(vendor_type, raw, vid,
                                          attr_def.name if attr_def else None))
        return self

    def get(self, name: str) -> Optional[bytes]:
        attr_def = self.dictionary.get(name)
        if not attr_def:
            return None
        for a in self.attributes:
            if a.number == attr_def.number and a.vendor == attr_def.vendor:
                return a.value
        return None

    def get_all(self, name: str) -> List[bytes]:
        attr_def = self.dictionary.get(name)
        if not attr_def:
            return []
        return [a.value for a in self.attributes
                if a.number == attr_def.number and a.vendor == attr_def.vendor]

    # -- attribute serialization ------------------------------------------- #
    def _attr_bytes(self, message_authenticator_zero: bool = False) -> bytes:
        out = bytearray()
        for a in self.attributes:
            if message_authenticator_zero and a.vendor is None and a.number == 80:
                out += struct.pack("!BB", 80, 18) + b"\x00" * 16
            else:
                out += a.wire()
        return bytes(out)

    def has_message_authenticator(self) -> bool:
        return any(a.vendor is None and a.number == 80 for a in self.attributes)

    def ensure_message_authenticator(self) -> None:
        if not self.has_message_authenticator():
            self.attributes.append(Attribute(80, b"\x00" * 16, None, "Message-Authenticator"))

    # -- encode ------------------------------------------------------------- #
    def encode(self, request_authenticator: Optional[bytes] = None) -> bytes:
        """Encode to wire bytes, computing authenticators + Message-Authenticator.

        For Access-Request the Request Authenticator is random (unless provided).
        For Accounting/CoA/Disconnect the Request Authenticator is computed over
        the packet with the authenticator field zeroed.
        """
        has_ma = self.has_message_authenticator()

        if self.code == 1:  # Access-Request
            authenticator = request_authenticator or self.authenticator
            if authenticator == b"\x00" * 16 or request_authenticator is not None:
                authenticator = request_authenticator or crypto.random_bytes(16)
            self.authenticator = authenticator
        elif self.code in (4, 40, 43):  # request auth computed later
            authenticator = b"\x00" * 16
        else:
            authenticator = self.authenticator

        # First pass: compute Message-Authenticator (HMAC-MD5) if present.
        if has_ma:
            attr_blob = self._attr_bytes(message_authenticator_zero=True)
            length = 20 + len(attr_blob)
            header = struct.pack("!BBH", self.code, self.identifier, length)
            hmac_input = header + authenticator + attr_blob
            ma = crypto.hmac_md5(self.secret, hmac_input)
            for a in self.attributes:
                if a.vendor is None and a.number == 80:
                    a.value = ma

        attr_blob = self._attr_bytes()
        length = 20 + len(attr_blob)
        header = struct.pack("!BBH", self.code, self.identifier, length)

        if self.code in (4, 40, 43):  # compute request authenticator
            authenticator = crypto.md5(header, b"\x00" * 16, attr_blob, self.secret)
            self.authenticator = authenticator

        return header + authenticator + attr_blob

    # -- decode ------------------------------------------------------------- #
    @classmethod
    def decode(cls, data: bytes, secret: Union[str, bytes] = b"",
               dictionary: Optional[Dictionary] = None) -> "Packet":
        if len(data) < 20:
            raise RadiusError("packet too short (<20 bytes)")
        d = dictionary or DEFAULT
        code, ident, length = struct.unpack("!BBH", data[:4])
        authenticator = data[4:20]
        body = data[20:length] if length <= len(data) else data[20:]
        attrs: List[Attribute] = []
        i = 0
        while i + 2 <= len(body):
            atype = body[i]
            alen = body[i + 1]
            if alen < 2 or i + alen > len(body):
                break
            val = body[i + 2:i + alen]
            if atype == 26 and len(val) >= 4:  # VSA
                vendor = struct.unpack("!I", val[:4])[0]
                j = 4
                while j + 2 <= len(val):
                    vt = val[j]
                    vl = val[j + 1]
                    if vl < 2 or j + vl > len(val):
                        break
                    attrs.append(Attribute(vt, val[j + 2:j + vl], vendor))
                    j += vl
            else:
                attrs.append(Attribute(atype, val, None))
            i += alen
        sec = secret.encode() if isinstance(secret, str) else secret
        return cls(code=code, identifier=ident, authenticator=authenticator,
                   attributes=attrs, dictionary=d, secret=sec)

    # -- validation --------------------------------------------------------- #
    def verify_response(self, request_authenticator: bytes) -> bool:
        """Verify a response packet's Response Authenticator against a request."""
        attr_blob = self._attr_bytes()
        length = 20 + len(attr_blob)
        header = struct.pack("!BBH", self.code, self.identifier, length)
        expected = crypto.md5(header, request_authenticator, attr_blob, self.secret)
        return expected == self.authenticator

    # -- dissection --------------------------------------------------------- #
    def code_name(self) -> str:
        return CODES.get(self.code, f"Unknown({self.code})")

    def dissect(self) -> dict:
        """Return a structured, Wireshark-style decode tree."""
        attrs = []
        for a in self.attributes:
            if a.vendor is not None:
                ad = self.dictionary.get_by_number(a.number, a.vendor)
                vendor_name = VENDOR_BY_ID.get(a.vendor, str(a.vendor))
                attrs.append({
                    "type": 26,
                    "name": "Vendor-Specific",
                    "vendor": a.vendor,
                    "vendor_name": vendor_name,
                    "vendor_type": a.number,
                    "attr_name": ad.name if ad else f"VSA-{a.number}",
                    "length": len(a.value) + 2,
                    "raw_hex": a.value.hex(),
                    "value": decode_value(ad, a.value),
                })
            else:
                ad = self.dictionary.get_by_number(a.number)
                name = ad.name if ad else f"Attribute-{a.number}"
                val = decode_value(ad, a.value)
                if a.number in (2, 80):  # User-Password/Message-Authenticator -> hex
                    val = "0x" + a.value.hex()
                attrs.append({
                    "type": a.number,
                    "name": name,
                    "length": len(a.value) + 2,
                    "raw_hex": a.value.hex(),
                    "value": val,
                })
        return {
            "code": self.code,
            "code_name": self.code_name(),
            "identifier": self.identifier,
            "authenticator": self.authenticator.hex(),
            "attributes": attrs,
        }

    def hexdump(self, request_authenticator: Optional[bytes] = None) -> str:
        try:
            raw = self.encode(request_authenticator) if self.code in (1,) and request_authenticator \
                else self._raw_for_dump()
        except Exception:
            raw = b""
        return hexdump(raw)

    def _raw_for_dump(self) -> bytes:
        attr_blob = self._attr_bytes()
        length = 20 + len(attr_blob)
        return struct.pack("!BBH", self.code, self.identifier, length) + self.authenticator + attr_blob

    def __str__(self) -> str:
        lines = [f"{self.code_name()} (Code {self.code}) id={self.identifier}"]
        for a in self.dissect()["attributes"]:
            if a["type"] == 26:
                lines.append(f"  [26] {a['vendor_name']}/{a['attr_name']} = {a['value']}")
            else:
                lines.append(f"  [{a['type']:>3}] {a['name']} = {a['value']}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Utilities
# --------------------------------------------------------------------------- #
def hexdump(data: bytes, width: int = 16) -> str:
    out = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        hexpart = f"{hexpart:<{width * 3 - 1}}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{off:04x}  {hexpart}  {ascii_part}")
    return "\n".join(out)
