#!/usr/bin/env python3
"""FCR-029 Rev4 (candidate): reference implementation written from SPEC.md.

Pure Python. The AES round, S5, P and the GF(2^512) masks are taken from fcr029/spec.py (the Rev1 reference);
E16, POLYVAL, the record layout and the commitment are defined here. No code is shared with fcr029r4.c.

    seal_aead(key, nonce, salt, aad, msg) -> S[32] || C || T[16]
    seal(key, nonce, salt, aad, msg)      -> S[32] || C || B[32]      (committing)
    open_aead / open(key, nonce, aad, record) -> msg or None
The salt is an argument here; the library draws it from the system generator.
"""
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fcr029"))
import spec as r1

# ---------- POLYVAL (RFC 8452, section 3) ----------
Q128 = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1
X_INV = (1 << 127) | (1 << 124) | (1 << 121) | (1 << 114) | 1          # x^-128 mod Q128

def _mulmod(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> 128:
            a ^= Q128
    return r

def dot(a, b):
    return _mulmod(_mulmod(a, b), X_INV)

def polyval(h, data):
    """data is a multiple of 16 bytes; blocks and h are little-endian integers."""
    assert len(data) % 16 == 0
    hi = int.from_bytes(h, "little")
    s = 0
    for i in range(0, len(data), 16):
        s = dot(s ^ int.from_bytes(data[i:i + 16], "little"), hi)
    return s.to_bytes(16, "little")

assert polyval(bytes.fromhex("25629347589242761d31f826ba4b757b"),
               bytes.fromhex("4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362")) == \
    bytes.fromhex("f7a3b47b846119fae5b7866cf5e5b77e")                      # RFC 8452, appendix A

# ---------- E16 ----------
def e16(x, sched):
    """17 round keys of 64 bytes. Sixteen rounds on the lanes: AESENC, except rounds 4, 8 and 12, which are
    the mixing round of P: AESENCLAST followed by S5."""
    x = [x[i] ^ sched[i] for i in range(64)]
    for r in range(1, 17):
        k = sched[64 * r:64 * r + 64]
        x = r1.s5(r1.aesenc(x, k, last=True)) if r in (4, 8, 12) else r1.aesenc(x, k)
    return x

class Key:
    def __init__(self, key):
        if len(key) not in (32, 64):
            raise ValueError("key must be 32 or 64 bytes")
        def kdf(role, n):
            return list(hashlib.shake_256(b"FCR029-R4-KDF\x00" + bytes([role, len(key)]) + key).digest(n))
        self.e = [kdf(role, 1088) for role in (1, 2, 3)]      # masks, tail keystream, hash key and tag mask
        self.pk = kdf(4, 448)                                 # k1..k7 of P
        prefix = b"FCR029-R4-COMMIT" + bytes([0, len(key)]) + key
        self.commit_prefix = prefix + bytes(-len(prefix) % 64)

def _pad16(b):
    return bytes(b) + bytes(-len(b) % 16)

def _derive(k, nonce, salt):
    if len(nonce) != 32 or len(salt) != 32:
        raise ValueError("nonce and salt must be 32 bytes")
    x = list(bytes(nonce) + bytes(salt))
    return [e16(x, s) for s in k.e]

def _body(k, L, gamma, data, encrypt):
    Li = r1.to_int(L)
    out = bytearray()
    full = len(data) // 64
    for j in range(full):
        blk = list(data[64 * j:64 * j + 64])
        mask = r1.to_block(r1.gf_mul(Li, (1 << 64) ^ j))
        x = [blk[i] ^ mask[i] for i in range(64)]
        if encrypt:
            out += bytes(r1.p8(x, k.pk, mask))
        else:
            m = r1.p8_inverse(x, k.pk, r1.ZERO)
            out += bytes(m[i] ^ mask[i] for i in range(64))
    tail = data[64 * full:]
    out += bytes(tail[i] ^ gamma[i] for i in range(len(tail)))
    return bytes(out)

def _tag(z, aad, c):
    lengths = (8 * len(aad)).to_bytes(8, "little") + (8 * len(c)).to_bytes(8, "little")
    y = polyval(bytes(z[:16]), _pad16(aad) + _pad16(c) + lengths)
    return bytes(y[i] ^ z[16 + i] for i in range(16))

def _commit(k, nonce, tag, aad):
    return hashlib.sha256(k.commit_prefix + bytes(nonce) + tag + bytes(aad)).digest()

def _seal(key, nonce, salt, aad, msg, commit):
    k = Key(key)
    L, gamma, z = _derive(k, nonce, salt)
    c = _body(k, L, gamma, msg, True)
    t = _tag(z, aad, c)
    return bytes(salt) + c + (_commit(k, nonce, t, aad) if commit else t)

def _open(key, nonce, aad, rec, commit):
    size = 32 if commit else 16
    if len(rec) < 32 + size:
        return None
    k = Key(key)
    salt, c, trailer = rec[:32], rec[32:-size], rec[-size:]
    L, gamma, z = _derive(k, nonce, salt)
    t = _tag(z, aad, c)
    if not hmac.compare_digest(_commit(k, nonce, t, aad) if commit else t, trailer):
        return None
    return _body(k, L, gamma, c, False)

def seal_aead(key, nonce, salt, aad, msg): return _seal(key, nonce, salt, aad, msg, False)
def seal(key, nonce, salt, aad, msg): return _seal(key, nonce, salt, aad, msg, True)
def open_aead(key, nonce, aad, rec): return _open(key, nonce, aad, rec, False)
def open(key, nonce, aad, rec): return _open(key, nonce, aad, rec, True)

if __name__ == "__main__":
    for kn in (32, 64):
        for n, an in ((0, 0), (1, 0), (15, 3), (16, 16), (63, 5), (64, 0), (65, 64), (200, 129), (512, 0), (700, 1)):
            key, nonce, salt, aad, msg = (os.urandom(x) for x in (kn, 32, 32, an, n))
            for s, o, size in ((seal_aead, open_aead, 16), (seal, open, 32)):
                rec = s(key, nonce, salt, aad, msg)
                assert len(rec) == n + 32 + size and o(key, nonce, aad, rec) == msg
                for pos in {0, 31, 32, 32 + n // 2, len(rec) - 1}:
                    bad = bytearray(rec); bad[pos] ^= 1
                    assert o(key, nonce, aad, bytes(bad)) is None
                assert o(key, nonce, aad + b"x", rec) is None
    print("spec4 self-test: PASS (RFC 8452 POLYVAL vector, round trips, tampering)")
