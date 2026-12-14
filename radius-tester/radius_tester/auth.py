"""
RADIUS inner authentication methods.

Implements the attribute payloads for:

* PAP  - User-Password hiding (RFC 2865 §5.2)
* CHAP - CHAP-Challenge + CHAP-Password (RFC 2865 §5.3)
* MS-CHAPv1 - MS-CHAP-Challenge + MS-CHAP-Response (RFC 2548 / draft)
* MS-CHAPv2 - MS-CHAP-Challenge + MS-CHAP2-Response (RFC 2759)
* EAP   - EAP-Message helpers (EAP-Identity / EAP-MD5), fragmentation is
          handled transparently by Packet.add() splitting into 253-byte AVPs.
"""

from __future__ import annotations

import hashlib
import struct

from . import crypto


# --------------------------------------------------------------------------- #
# PAP
# --------------------------------------------------------------------------- #
def pap_encrypt(password: bytes, secret: bytes, request_authenticator: bytes) -> bytes:
    """Hide a password per RFC 2865 §5.2 (User-Password encryption)."""
    if isinstance(password, str):
        password = password.encode()
    if len(password) == 0:
        password = b"\x00" * 16
    # pad to a multiple of 16
    if len(password) % 16:
        password += b"\x00" * (16 - len(password) % 16)

    result = bytearray()
    prev = request_authenticator
    for i in range(0, len(password), 16):
        block = password[i:i + 16]
        b = crypto.md5(secret, prev)
        c = bytes(p ^ x for p, x in zip(block, b))
        result += c
        prev = c
    return bytes(result)


def pap_decrypt(enc: bytes, secret: bytes, request_authenticator: bytes) -> bytes:
    """Reverse pap_encrypt (used by the mock server)."""
    result = bytearray()
    prev = request_authenticator
    for i in range(0, len(enc), 16):
        block = enc[i:i + 16]
        b = crypto.md5(secret, prev)
        p = bytes(c ^ x for c, x in zip(block, b))
        result += p
        prev = block
    return bytes(result).rstrip(b"\x00")


# --------------------------------------------------------------------------- #
# CHAP
# --------------------------------------------------------------------------- #
def chap_response(password: bytes, challenge: bytes, chap_id: int = None) -> bytes:
    """Return the 17-byte CHAP-Password (1 byte id + 16 byte MD5)."""
    if isinstance(password, str):
        password = password.encode()
    if chap_id is None:
        chap_id = crypto.random_bytes(1)[0]
    digest = hashlib.md5(bytes([chap_id]) + password + challenge).digest()
    return bytes([chap_id]) + digest


def chap_verify(chap_password: bytes, password: bytes, challenge: bytes) -> bool:
    if isinstance(password, str):
        password = password.encode()
    chap_id = chap_password[0]
    expected = hashlib.md5(bytes([chap_id]) + password + challenge).digest()
    return expected == chap_password[1:17]


# --------------------------------------------------------------------------- #
# MS-CHAP shared primitives
# --------------------------------------------------------------------------- #
def nt_password_hash(password: str) -> bytes:
    """MD4 of the UTF-16LE password = the NT hash (16 bytes)."""
    return crypto.md4(password.encode("utf-16-le"))


def _challenge_response(challenge8: bytes, nthash: bytes) -> bytes:
    """DES-based ChallengeResponse (RFC 2759 §8.5): 3 DES encrypts -> 24 bytes."""
    key = nthash + b"\x00" * (21 - len(nthash))  # pad to 21 bytes
    out = b""
    for i in range(3):
        k7 = key[i * 7:i * 7 + 7]
        des_key = crypto.str_to_des_key(k7)
        out += crypto.des_encrypt_block(des_key, challenge8)
    return out


def mschap_v1_response(password: str, challenge8: bytes, use_nt: bool = True) -> bytes:
    """MS-CHAP-Response (50 bytes): ident + flags + LM(24) + NT(24)."""
    nthash = nt_password_hash(password)
    nt_resp = _challenge_response(challenge8, nthash)
    lm_resp = b"\x00" * 24
    flags = 1 if use_nt else 0  # 1 = use NT response
    ident = 0
    return struct.pack("!BB", ident, flags) + lm_resp + nt_resp


# --------------------------------------------------------------------------- #
# MS-CHAPv2
# --------------------------------------------------------------------------- #
def _challenge_hash(peer_challenge: bytes, auth_challenge: bytes, username: bytes) -> bytes:
    sha = hashlib.sha1()
    sha.update(peer_challenge)
    sha.update(auth_challenge)
    sha.update(username)
    return sha.digest()[:8]


def mschap_v2_response(username: str, password: str, auth_challenge16: bytes,
                       peer_challenge16: bytes = None, ident: int = 0) -> bytes:
    """MS-CHAP2-Response (50 bytes): ident + flags + PeerChallenge(16) +
    Reserved(8) + NT-Response(24) (RFC 2759 §4)."""
    if peer_challenge16 is None:
        peer_challenge16 = crypto.random_bytes(16)
    challenge8 = _challenge_hash(peer_challenge16, auth_challenge16, username.encode())
    nthash = nt_password_hash(password)
    nt_resp = _challenge_response(challenge8, nthash)
    flags = 0
    return struct.pack("!BB", ident, flags) + peer_challenge16 + b"\x00" * 8 + nt_resp


def mschap_v2_auth_response(username: str, password: str, auth_challenge16: bytes,
                            peer_challenge16: bytes, nt_response: bytes) -> str:
    """Compute the 42-char "S=..." Authenticator Response (server side, RFC 2759 §8.7)."""
    magic1 = bytes.fromhex(
        "4d616769632073657276657220746f20636c69656e74207369676e696e6720636f6e7374616e74"
    )
    magic2 = bytes.fromhex(
        "50616420746f206d616b6520697420646f206d6f7265207468616e206f6e6520697465726174696f6e"
    )
    nthash = nt_password_hash(password)
    password_hash_hash = crypto.md4(nthash)
    sha = hashlib.sha1()
    sha.update(password_hash_hash)
    sha.update(nt_response)
    sha.update(magic1)
    digest = sha.digest()
    challenge8 = _challenge_hash(peer_challenge16, auth_challenge16, username.encode())
    sha2 = hashlib.sha1()
    sha2.update(digest)
    sha2.update(challenge8)
    sha2.update(magic2)
    return "S=" + sha2.digest().hex().upper()


# --------------------------------------------------------------------------- #
# EAP
# --------------------------------------------------------------------------- #
EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE = 1, 2, 3, 4
EAP_TYPE_IDENTITY, EAP_TYPE_NOTIFICATION, EAP_TYPE_MD5 = 1, 2, 4
EAP_TYPE_PEAP, EAP_TYPE_TTLS = 25, 21


def eap_packet(code: int, identifier: int, eap_type: int = None, data: bytes = b"") -> bytes:
    """Build a raw EAP packet (goes inside EAP-Message attribute(s))."""
    if eap_type is None:
        body = data
        length = 4 + len(body)
        return struct.pack("!BBH", code, identifier, length) + body
    body = bytes([eap_type]) + data
    length = 4 + len(body)
    return struct.pack("!BBH", code, identifier, length) + body


def eap_identity(identifier: int, identity: str) -> bytes:
    return eap_packet(EAP_RESPONSE, identifier, EAP_TYPE_IDENTITY, identity.encode())


def eap_md5_challenge_response(identifier: int, password: str, eap_id: int,
                               challenge: bytes) -> bytes:
    """EAP-MD5 response: value-size byte + MD5(eap_id + password + challenge)."""
    digest = hashlib.md5(bytes([eap_id]) + password.encode() + challenge).digest()
    data = bytes([len(digest)]) + digest
    return eap_packet(EAP_RESPONSE, identifier, EAP_TYPE_MD5, data)


def eap_decode(raw: bytes) -> dict:
    if len(raw) < 4:
        return {"error": "short EAP packet"}
    code, ident, length = struct.unpack("!BBH", raw[:4])
    result = {"code": code, "id": ident, "length": length}
    names = {1: "Request", 2: "Response", 3: "Success", 4: "Failure"}
    result["code_name"] = names.get(code, str(code))
    if code in (1, 2) and len(raw) >= 5:
        result["eap_type"] = raw[4]
        result["data"] = raw[5:length].hex()
    return result
