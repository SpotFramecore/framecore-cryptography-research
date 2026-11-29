#!/usr/bin/env python3
"""FCR-029 Rev1 (candidate): reference implementation written from SPEC.md.

Pure Python, no code shared with fcr029.c. The AES S-box is generated from GF(2^8) inversion and the
affine map; the 512-bit masks use Python integers; SHAKE256 and SHA-256 come from hashlib.

    seal_aead(key, nonce, aad, msg)  -> C || T[32]        (inner AEAD, no commitment)
    open_aead(key, nonce, aad, rec)  -> msg or None
    seal(key, nonce, aad, msg)       -> C || B[32]        (committing record)
    open(key, nonce, aad, rec)       -> msg or None
"""
import hashlib
import hmac

# ---------- GF(2^8), AES S-box, round tables ----------
def gmul8(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r

def _sbox():
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gmul8(x, y) == 1:
                inv[x] = y
                break
    box = []
    for x in range(256):
        b = inv[x]
        s = b
        for k in range(1, 5):
            s ^= ((b << k) | (b >> (8 - k))) & 0xFF
        box.append(s ^ 0x63)
    return box

SBOX = _sbox()
assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
MUL2 = [gmul8(a, 2) for a in range(256)]
MUL3 = [gmul8(a, 3) for a in range(256)]
MUL = {c: [gmul8(a, c) for a in range(256)] for c in (9, 11, 13, 14)}

def mix4(v):                      # circulant (2,3,1,1): AES MixColumns on one column, L5 on one position
    a, b, c, d = v
    return [MUL2[a] ^ MUL3[b] ^ c ^ d, a ^ MUL2[b] ^ MUL3[c] ^ d, a ^ b ^ MUL2[c] ^ MUL3[d], MUL3[a] ^ b ^ c ^ MUL2[d]]

def unmix4(v):                    # circulant (14,11,13,9)
    a, b, c, d = v
    m9, m11, m13, m14 = MUL[9], MUL[11], MUL[13], MUL[14]
    return [m14[a] ^ m11[b] ^ m13[c] ^ m9[d], m9[a] ^ m14[b] ^ m11[c] ^ m13[d],
            m13[a] ^ m9[b] ^ m14[c] ^ m11[d], m11[a] ^ m13[b] ^ m9[c] ^ m14[d]]

SHIFT = [4 * ((c + r) % 4) + r for c in range(4) for r in range(4)]   # ShiftRows source index, column-major
UNSHIFT = [0] * 16
for _dst, _src in enumerate(SHIFT):
    UNSHIFT[_src] = _dst

def aesenc(x, k, last=False):
    """AESENC / AESENCLAST on each of the four 16-byte lanes of a 64-byte block."""
    out = []
    for lane in range(4):
        s = x[16 * lane:16 * lane + 16]
        t = [SBOX[s[SHIFT[i]]] for i in range(16)]
        if not last:
            t = [b for c in range(4) for b in mix4(t[4 * c:4 * c + 4])]
        out += t
    return [out[i] ^ k[i] for i in range(64)]

def aesenc_inverse(y, k, last=False):
    """Inverse of aesenc(x, k, last)."""
    out = []
    for lane in range(4):
        t = [y[16 * lane + i] ^ k[16 * lane + i] for i in range(16)]
        if not last:
            t = [b for c in range(4) for b in unmix4(t[4 * c:4 * c + 4])]
        out += [INV_SBOX[t[UNSHIFT[i]]] for i in range(16)]
    return out

# ---------- S5 = Skew o L5 (unchanged from FCR-026) ----------
def _skew(i, p):
    j = i ^ (p % 4)
    return j, (p + j) % 16

def s5(x):
    out = [0] * 64
    for p in range(16):
        w = mix4([x[16 * i + p] for i in range(4)])
        for i in range(4):
            j, q = _skew(i, p)
            out[16 * j + q] = w[i]
    return out

def s5_inverse(y):
    out = [0] * 64
    for p in range(16):
        w = []
        for i in range(4):
            j, q = _skew(i, p)
            w.append(y[16 * j + q])
        w = unmix4(w)
        for i in range(4):
            out[16 * i + p] = w[i]
    return out

# ---------- the two keyed permutations ----------
def e12(x, sched):
    """FCR-026 block function: 13 round keys of 64 bytes, twelve AESENC rounds, S5 after rounds 4 and 8."""
    x = [x[i] ^ sched[i] for i in range(64)]
    for r in range(1, 13):
        x = aesenc(x, sched[64 * r:64 * r + 64])
        if r in (4, 8):
            x = s5(x)
    return x

def p8(x, pk, last):
    """P: AESENC k1,k2,k3; AESENCLAST k4; S5; AESENC k5,k6,k7; AESENCLAST with the caller's last key."""
    k = [pk[64 * i:64 * i + 64] for i in range(7)]
    for i in range(3):
        x = aesenc(x, k[i])
    x = s5(aesenc(x, k[3], last=True))
    for i in range(4, 7):
        x = aesenc(x, k[i])
    return aesenc(x, last, last=True)

def p8_inverse(y, pk, last):
    k = [pk[64 * i:64 * i + 64] for i in range(7)]
    y = aesenc_inverse(y, last, last=True)
    for i in (6, 5, 4):
        y = aesenc_inverse(y, k[i])
    y = aesenc_inverse(s5_inverse(y), k[3], last=True)
    for i in (2, 1, 0):
        y = aesenc_inverse(y, k[i])
    return y

# ---------- GF(2^512), blocks as little-endian integers ----------
F512 = (1 << 512) | 0x125          # x^512 + x^8 + x^5 + x^2 + 1

def gf_mul(a, b):
    """a(x) * b(x) mod F512; b is small (a block index plus a domain bit)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a >> 512:
            a ^= F512
        b >>= 1
    return r

def to_int(block):
    return int.from_bytes(bytes(block), "little")

def to_block(v):
    return list(v.to_bytes(64, "little"))

# ---------- key schedule ----------
ZERO = [0] * 64

class Key:
    def __init__(self, key):
        if len(key) not in (32, 64):
            raise ValueError("key must be 32 or 64 bytes")
        def kdf(role, n):
            return list(hashlib.shake_256(b"FCR029-R1-KDF\x00" + bytes([role, len(key)]) + key).digest(n))
        self.kd = kdf(1, 832)          # E12 for the per-record blocks D0, D1, D2
        self.kt = kdf(2, 832)          # E12 for the tag
        self.pk = kdf(3, 448)          # k1..k7 of P
        prefix = b"FCR029-R1-COMMIT" + bytes([0, len(key)]) + key
        self.commit_prefix = prefix + bytes(-len(prefix) % 64)

def _blocks(data):
    """Full 64-byte blocks and the zero-padded tail (None when the length is a multiple of 64)."""
    full = [list(data[i:i + 64]) for i in range(0, len(data) - len(data) % 64, 64)]
    tail = data[len(full) * 64:]
    return full, (list(tail) + [0] * (64 - len(tail)) if tail else None)

def _record(k, nonce, aad, n, encrypt, body):
    """Shared core. body is M when encrypting and C when decrypting. Returns (output, T[32])."""
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")
    head = bytes(nonce) + len(aad).to_bytes(8, "little") + n.to_bytes(8, "little") + b"FCR029" + bytes(9)
    d = [e12(list(head + bytes([i])), k.kd) for i in range(3)]
    L = to_int(d[0])
    sigma = 0
    out = bytearray()
    full, tail = _blocks(body)
    for j, blk in enumerate(full):
        mask = to_block(gf_mul(L, (1 << 64) ^ j))
        x = [blk[i] ^ mask[i] for i in range(64)]
        if encrypt:
            sigma ^= to_int(blk)
            out += bytes(p8(x, k.pk, mask))
        else:
            m = p8_inverse(x, k.pk, ZERO)
            m = [m[i] ^ mask[i] for i in range(64)]
            sigma ^= to_int(m)
            out += bytes(m)
    if tail is not None:
        r = n % 64
        o = [tail[i] ^ d[1][i] for i in range(r)]
        sigma ^= to_int((tail[:r] if encrypt else o) + [0] * (64 - r))
        out += bytes(o)
    afull, atail = _blocks(aad)
    for j, blk in enumerate(afull + ([atail] if atail is not None else [])):
        mask = to_block(gf_mul(L, (1 << 65) ^ j))
        sigma ^= to_int(p8([blk[i] ^ mask[i] for i in range(64)], k.pk, ZERO))
    t = e12(to_block(sigma), k.kt)
    return bytes(out), bytes(t[i] ^ d[2][i] for i in range(32))

def _commit(k, nonce, aad, tag):
    return hashlib.sha256(k.commit_prefix + bytes(nonce) + tag[:23] + bytes(aad)).digest()

def seal_aead(key, nonce, aad, msg):
    c, t = _record(Key(key), nonce, aad, len(msg), True, msg)
    return c + t

def open_aead(key, nonce, aad, rec):
    if len(rec) < 32:
        return None
    m, t = _record(Key(key), nonce, aad, len(rec) - 32, False, rec[:-32])
    return m if hmac.compare_digest(t, rec[-32:]) else None

def seal(key, nonce, aad, msg):
    k = Key(key)
    c, t = _record(k, nonce, aad, len(msg), True, msg)
    return c + _commit(k, nonce, aad, t)

def open(key, nonce, aad, rec):
    if len(rec) < 32:
        return None
    k = Key(key)
    m, t = _record(k, nonce, aad, len(rec) - 32, False, rec[:-32])
    return m if hmac.compare_digest(_commit(k, nonce, aad, t), rec[-32:]) else None

if __name__ == "__main__":
    import os
    for kn in (32, 64):
        for n, an in ((0, 0), (1, 0), (63, 5), (64, 0), (65, 64), (200, 129), (512, 0), (700, 1)):
            key, nonce, aad, msg = os.urandom(kn), os.urandom(32), os.urandom(an), os.urandom(n)
            for s, o in ((seal_aead, open_aead), (seal, open)):
                rec = s(key, nonce, aad, msg)
                assert len(rec) == n + 32 and o(key, nonce, aad, rec) == msg
                for pos in {0, n // 2, n, n + 31}:
                    bad = bytearray(rec); bad[pos] ^= 1
                    assert o(key, nonce, aad, bytes(bad)) is None
                assert o(key, nonce, aad + b"x", rec) is None
    x = list(os.urandom(64)); pk = list(os.urandom(448)); last = list(os.urandom(64))
    assert p8_inverse(p8(x, pk, last), pk, last) == x and s5_inverse(s5(x)) == x
    print("spec self-test: PASS")
