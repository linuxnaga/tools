"""
Pure-Python cryptographic primitives used by the RADIUS tester.

Everything here is implemented with only the Python standard library so the
tool has *zero* mandatory third-party crypto dependencies. This covers:

* MD5 helpers (via hashlib) for the RADIUS Request/Response Authenticators,
  User-Password (PAP) hiding and CHAP.
* HMAC-MD5 for the Message-Authenticator (RFC 2869 attribute 80).
* MD4 (pure python) for the NT hash used by MS-CHAPv1/v2.
* DES (pure python) for the MS-CHAP challenge/response.
* SHA1 (via hashlib) used by MS-CHAPv2.

These algorithms (MD4/DES) are obsolete and are only present because the
RADIUS/MS-CHAP protocols mandate them. They are never used to protect data at
rest in this project.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct


# --------------------------------------------------------------------------- #
# MD5 / HMAC-MD5 helpers
# --------------------------------------------------------------------------- #
def md5(*chunks: bytes) -> bytes:
    h = hashlib.md5()
    for c in chunks:
        h.update(c)
    return h.digest()


def hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


# --------------------------------------------------------------------------- #
# MD4 (pure python) - needed for the NT password hash
# --------------------------------------------------------------------------- #
def md4(data: bytes) -> bytes:
    """Compute the MD4 digest of *data* in pure Python (RFC 1320)."""

    def f(x, y, z):
        return (x & y) | (~x & z)

    def g(x, y, z):
        return (x & y) | (x & z) | (y & z)

    def h(x, y, z):
        return x ^ y ^ z

    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    orig_len_bits = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        for i in range(4):
            k = i * 4
            a = lrot((a + f(b, c, d) + x[k + 0]) & 0xFFFFFFFF, 3)
            d = lrot((d + f(a, b, c) + x[k + 1]) & 0xFFFFFFFF, 7)
            c = lrot((c + f(d, a, b) + x[k + 2]) & 0xFFFFFFFF, 11)
            b = lrot((b + f(c, d, a) + x[k + 3]) & 0xFFFFFFFF, 19)

        for i in range(4):
            a = lrot((a + g(b, c, d) + x[i + 0] + 0x5A827999) & 0xFFFFFFFF, 3)
            d = lrot((d + g(a, b, c) + x[i + 4] + 0x5A827999) & 0xFFFFFFFF, 5)
            c = lrot((c + g(d, a, b) + x[i + 8] + 0x5A827999) & 0xFFFFFFFF, 9)
            b = lrot((b + g(c, d, a) + x[i + 12] + 0x5A827999) & 0xFFFFFFFF, 13)

        order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        for i in range(0, 16, 4):
            a = lrot((a + h(b, c, d) + x[order[i + 0]] + 0x6ED9EBA1) & 0xFFFFFFFF, 3)
            d = lrot((d + h(a, b, c) + x[order[i + 1]] + 0x6ED9EBA1) & 0xFFFFFFFF, 9)
            c = lrot((c + h(d, a, b) + x[order[i + 2]] + 0x6ED9EBA1) & 0xFFFFFFFF, 11)
            b = lrot((b + h(c, d, a) + x[order[i + 3]] + 0x6ED9EBA1) & 0xFFFFFFFF, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


# --------------------------------------------------------------------------- #
# DES (pure python) - needed for MS-CHAP ChallengeResponse
# --------------------------------------------------------------------------- #
_IP = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
]
_FP = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
]
_E = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11,
    12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
]
_P = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
]
_PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
]
_PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def _bits(data: bytes):
    out = []
    for byte in data:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def _frombits(bits):
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


def _permute(block, table):
    return [block[i - 1] for i in table]


def _des_keys(key8: bytes):
    key_bits = _bits(key8)
    key56 = _permute(key_bits, _PC1)
    c, d = key56[:28], key56[28:]
    subkeys = []
    for shift in _SHIFTS:
        c = c[shift:] + c[:shift]
        d = d[shift:] + d[:shift]
        subkeys.append(_permute(c + d, _PC2))
    return subkeys


def _des_block(block_bits, subkeys):
    block = _permute(block_bits, _IP)
    left, right = block[:32], block[32:]
    for sk in subkeys:
        expanded = _permute(right, _E)
        xored = [a ^ b for a, b in zip(expanded, sk)]
        sbox_out = []
        for i in range(8):
            chunk = xored[i * 6:i * 6 + 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = _SBOX[i][row * 16 + col]
            sbox_out += [(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1]
        f = _permute(sbox_out, _P)
        new_right = [a ^ b for a, b in zip(left, f)]
        left, right = right, new_right
    return _permute(right + left, _FP)


def des_encrypt_block(key8: bytes, block8: bytes) -> bytes:
    """Encrypt a single 8-byte block with the 8-byte DES *key8* (ECB)."""
    subkeys = _des_keys(key8)
    return _frombits(_des_block(_bits(block8), subkeys))


def str_to_des_key(seven: bytes) -> bytes:
    """Expand a 7-byte value into an 8-byte DES key with parity bits (MS-CHAP)."""
    assert len(seven) == 7
    bits = _bits(seven)
    key = bytearray(8)
    for i in range(8):
        chunk = bits[i * 7:i * 7 + 7]
        byte = 0
        for b in chunk:
            byte = (byte << 1) | b
        byte <<= 1  # low bit is parity (ignored by DES here)
        key[i] = byte
    return bytes(key)
