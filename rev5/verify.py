#!/usr/bin/env python3
"""Checks of FCR-029 Rev5 (candidate). Run from the package root:

    python3 rev5/verify.py rev5/test.so rev5/simple.so [seed]
    python3 rev5/verify.py --write-kat          (regenerates rev5/KAT.json from spec5.py alone)

Stages: KAT.json against both libraries; spec5.py against both libraries on random records with fixed and
library-drawn salts; the fast library against the one-block-at-a-time build on boundary and large sizes;
tampering, wrong context, misuse, and that a rejected record leaves the output buffer untouched.
"""
import ctypes as c
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import spec5

KAT = os.path.join(HERE, "KAT.json")
KAT_CASES = [(32, 0, 0), (32, 1, 0), (32, 15, 7), (32, 16, 0), (32, 31, 16), (32, 32, 0), (32, 48, 23), (32, 49, 24), (32, 63, 17), (32, 64, 0),
             (32, 65, 64), (32, 127, 65), (32, 511, 0), (32, 512, 0), (32, 513, 129), (32, 1024, 0), (32, 1100, 600),
             (64, 0, 0), (64, 64, 0), (64, 200, 33), (64, 576, 0), (64, 1300, 1025)]

def make_kat():
    rng = random.Random(295)
    out = []
    for kn, n, an in KAT_CASES:
        key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (kn, 32, 32, an, n))
        out.append({"key": key.hex(), "nonce": nonce.hex(), "salt": salt.hex(), "aad": aad.hex(), "msg": msg.hex(),
                    "aead": spec5.seal_aead(key, nonce, salt, aad, msg).hex(),
                    "record": spec5.seal(key, nonce, salt, aad, msg).hex()})
    return out

if len(sys.argv) > 1 and sys.argv[1] == "--write-kat":
    with open(KAT, "w") as f:
        json.dump({"format": "FCR-029 Rev5 candidate", "source": "spec5.py", "cases": make_kat()}, f, indent=1)
    print("wrote", KAT)
    sys.exit(0)

P, S = c.c_void_p, c.c_size_t
class Lib:
    def __init__(self, path):
        self.path = path
        lib = c.CDLL(os.path.abspath(path))
        lib.r5_create.argtypes = [P, S]; lib.r5_create.restype = P
        lib.r5_free.argtypes = [P]; lib.r5_free.restype = None
        for name in ("r5_seal", "r5_open", "r5_aead_seal", "r5_aead_open", "r5_open_onepass", "r5_aead_open_onepass"):
            f = getattr(lib, name)
            f.argtypes = [P, P, S, P, S, P, S, P]; f.restype = c.c_int
        lib.r5_test_seal.argtypes = [P, P, S, P, S, P, S, P, P, c.c_int]; lib.r5_test_seal.restype = c.c_int
        self.lib = lib
        self.keys = {}
    def ctx(self, key):
        if key not in self.keys:
            self.keys[key] = self.lib.r5_create(key, len(key))
            assert self.keys[key]
        return self.keys[key]
    def seal(self, key, nonce, aad, msg, commit, salt=None):
        size = len(msg) + 32 + (48 if commit else 16)
        out = c.create_string_buffer(size)
        if salt is None:
            f = self.lib.r5_seal if commit else self.lib.r5_aead_seal
            assert f(self.ctx(key), out, size, msg, len(msg), aad, len(aad), nonce) == 1
        else:
            assert self.lib.r5_test_seal(self.ctx(key), out, size, msg, len(msg), aad, len(aad), nonce, salt, int(commit)) == 1
        return out.raw
    def open(self, key, nonce, aad, rec, commit):
        n = len(rec) - 32 - (48 if commit else 16)
        fill = b"\xa5" * max(n, 1)
        out = c.create_string_buffer(fill, max(n, 1))
        f = self.lib.r5_open if commit else self.lib.r5_aead_open
        ok = f(self.ctx(key), out, max(n, 0), rec, len(rec), aad, len(aad), nonce)
        # the one-pass open must agree; after a rejection its buffer holds no plaintext (untouched or erased)
        g = self.lib.r5_open_onepass if commit else self.lib.r5_aead_open_onepass
        out1 = c.create_string_buffer(fill, max(n, 1))
        ok1 = g(self.ctx(key), out1, max(n, 0), rec, len(rec), aad, len(aad), nonce)
        assert ok1 == ok and (out1.raw == out.raw if ok else all(b in (0, 0xa5) for b in out1.raw[:n]))
        return (out.raw[:n] if ok else None), out.raw == fill
    def close(self):
        for h in self.keys.values():
            self.lib.r5_free(h)
        self.keys = {}

fast, simple = Lib(sys.argv[1]), Lib(sys.argv[2])
seed = int(sys.argv[3]) if len(sys.argv) > 3 else 2904
rng = random.Random(seed)
report = []
FORMS = ((False, spec5.seal_aead, spec5.open_aead), (True, spec5.seal, spec5.open))

# 1. KAT.json (from spec5.py only)
kat = json.load(open(KAT))["cases"]
for case in kat:
    key, nonce, salt, aad, msg = (bytes.fromhex(case[k]) for k in ("key", "nonce", "salt", "aad", "msg"))
    for lib in (fast, simple):
        for commit, name in ((False, "aead"), (True, "record")):
            assert lib.seal(key, nonce, aad, msg, commit, salt).hex() == case[name], (lib.path, len(msg), len(aad), name)
            assert lib.open(key, nonce, aad, bytes.fromhex(case[name]), commit)[0] == msg
report.append(f"KAT {len(kat)}")

# 2. spec5.py against both libraries
count = 0
sizes = list(range(0, 200)) + [255, 256, 257, 447, 448, 449, 495, 496, 497, 511, 512, 513, 527, 528, 575, 576, 577,
                               1007, 1008, 1023, 1024, 1025, 1039, 1040, 1087, 1088, 1535, 1536, 1537, 1600, 2047, 2048,
                               2049, 4095, 4096, 4161, 8191, 8192, 8257]
aads = [0, 0, 0, 1, 15, 16, 17, 22, 23, 24, 25, 63, 64, 65, 127, 128, 129, 495, 496, 497, 511, 512, 513, 527, 577, 1024, 1100, 4160]
for n in sizes:
    kn = rng.choice((32, 64))
    an = rng.choice(aads) if n < 2100 else rng.choice(aads[:14])
    key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (kn, 32, 32, an, n))
    for commit, sealer, opener in FORMS:
        rec = sealer(key, nonce, salt, aad, msg)
        for lib in (fast, simple):
            assert lib.seal(key, nonce, aad, msg, commit, salt) == rec, (lib.path, n, an, commit)
            assert lib.open(key, nonce, aad, rec, commit)[0] == msg, (lib.path, n, an, commit)
            own = lib.seal(key, nonce, aad, msg, commit)                   # salt drawn by the library
            assert own != rec and own == sealer(key, nonce, own[:32], aad, msg)
        if n % 37 == 0:
            assert opener(key, nonce, aad, rec) == msg
    count += 1
for an in list(range(0, 140)) + [191, 192, 193, 495, 496, 497, 511, 512, 513, 527, 528, 529, 1023, 1024, 1025, 2000]:
    key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (32, 32, 32, an, rng.choice((0, 5, 16, 64, 100))))
    for commit, sealer, _ in FORMS:
        rec = sealer(key, nonce, salt, aad, msg)
        for lib in (fast, simple):
            assert lib.seal(key, nonce, aad, msg, commit, salt) == rec, (lib.path, len(msg), an, commit)
    count += 1
report.append(f"spec5.py against both builds {count}")

# 3. fast build against the simple build
count = 0
big = [b * 512 + d for b in (1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025)
       for d in (-65, -64, -17, -16, -1, 0, 1, 15, 16, 17, 63, 64, 65)]
big += [65536, 65537, 1048575, 1048576, 1048577, 4194304, 4194368, 16777216, 16777217, 33554432 + 448]
for n in big:
    an = rng.choice((0, 0, 17, 64, 513, 4096 + 64, 65536 + 1)) if n < 2 ** 20 else rng.choice((0, 33, 1048576 + 65))
    key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (rng.choice((32, 64)), 32, 32, an, n))
    for commit in (False, True):
        rec = fast.seal(key, nonce, aad, msg, commit, salt)
        assert rec == simple.seal(key, nonce, aad, msg, commit, salt), (n, an, commit)
        assert fast.open(key, nonce, aad, rec, commit)[0] == msg and simple.open(key, nonce, aad, rec, commit)[0] == msg
    count += 1
for an in (495, 496, 497, 511, 512, 513, 1024, 4095, 4096, 4097, 65535, 65536, 65600, 1048576, 1048577, 4194304 + 63):
    key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (32, 32, 32, an, rng.choice((0, 1, 64, 700))))
    for commit in (False, True):
        rec = fast.seal(key, nonce, aad, msg, commit, salt)
        assert rec == simple.seal(key, nonce, aad, msg, commit, salt), (len(msg), an, commit)
        assert fast.open(key, nonce, aad, rec, commit)[0] == msg
    count += 1
key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (32, 32, 32, 70, 131072 + 100))
assert fast.seal(key, nonce, aad, msg, True, salt) == spec5.seal(key, nonce, salt, aad, msg)
report.append(f"fast against simple build {count + 1}")

# 4. tampering, wrong context, misuse; a rejected record must leave the output buffer as it was
count = 0
for n, an in ((0, 0), (1, 0), (16, 0), (63, 9), (64, 0), (65, 64), (500, 0), (512, 100), (513, 0), (1024, 0), (4096, 65), (70000, 3)):
    for kn in (32, 64):
        key, nonce, aad, msg = (rng.randbytes(x) for x in (kn, 32, an, n))
        for lib in (fast, simple):
            for commit in (False, True):
                rec = lib.seal(key, nonce, aad, msg, commit)
                size = len(rec)
                def rejected(k, nn, a, r, form=commit):
                    got, untouched = lib.open(k, nn, a, r, form)
                    return got is None and untouched
                for pos in sorted({0, 31, 32, 32 + n // 2, 32 + max(n - 1, 0), 32 + n, size - 1} | {rng.randrange(size) for _ in range(4)}):
                    bad = bytearray(rec); bad[pos] ^= 1 << rng.randrange(8)
                    assert rejected(key, nonce, aad, bytes(bad)), (lib.path, n, an, pos)
                assert rejected(key, bytes([nonce[0] ^ 1]) + nonce[1:], aad, rec)
                assert rejected(bytes([key[0] ^ 1]) + key[1:], nonce, aad, rec)
                assert rejected(key, nonce, aad + b"\0", rec)
                if an:
                    a2 = bytearray(aad); a2[rng.randrange(an)] ^= 0x80
                    assert rejected(key, nonce, bytes(a2), rec) and rejected(key, nonce, aad[:-1], rec)
                if n:
                    assert rejected(key, nonce, aad, rec[:32] + rec[33:]) and rejected(key, nonce, aad, rec[:32] + b"\0" + rec[32:])
                if n >= 128:
                    sw = rec[:32] + rec[96:160] + rec[32:96] + rec[160:]
                    assert sw == rec or rejected(key, nonce, aad, sw)
                if not commit:
                    assert rejected(key, nonce, aad, rec + bytes(32), True)   # an AEAD record is not a committing one
                else:
                    assert lib.open(key, nonce, aad, rec[:-32], False)[0] == msg   # the committing record is the AEAD record plus Kc
                    for bit in (0, 100, 255):                                 # every bit of Kc is checked
                        bad = bytearray(rec); bad[size - 32 + bit // 8] ^= 1 << (bit % 8)
                        assert rejected(key, nonce, aad, bytes(bad))
                count += 1
for lib in (fast, simple):
    h = lib.ctx(b"k" * 32)
    buf = c.create_string_buffer(300)
    msg, nonce = b"m" * 100, b"n" * 32
    L = lib.lib
    assert L.r5_create(b"k" * 31, 31) is None and L.r5_create(b"k" * 48, 48) is None
    assert L.r5_seal(h, buf, 179, msg, 100, None, 0, nonce) == 0            # capacity too small
    assert L.r5_aead_seal(h, buf, 147, msg, 100, None, 0, nonce) == 0
    assert L.r5_seal(h, buf, 180, msg, 100, None, 5, nonce) == 0            # AAD length without AAD
    assert L.r5_seal(None, buf, 180, msg, 100, None, 0, nonce) == 0
    assert L.r5_seal(h, buf, 300, buf, 100, None, 0, nonce) == 0            # in-place is not allowed
    assert L.r5_open(h, buf, 300, msg, 79, None, 0, nonce) == 0             # shorter than salt + trailer
    assert L.r5_aead_open(h, buf, 300, msg, 47, None, 0, nonce) == 0
    assert L.r5_seal(h, buf, 180, msg, 100, None, 0, nonce) == 1
report.append(f"tampering and misuse {count}")

# 5. the AEAD record is the Rev4 record: compare with the Rev4 Opt1 library when it has been built
old_path = os.path.join(HERE, "..", "opt4", "test.so")
if os.path.exists(old_path):
    old = c.CDLL(os.path.abspath(old_path))
    old.r4_create.argtypes = [P, S]; old.r4_create.restype = P
    old.r4_test_seal.argtypes = [P, P, S, P, S, P, S, P, P, c.c_int]; old.r4_test_seal.restype = c.c_int
    old.r4_aead_open.argtypes = [P, P, S, P, S, P, S, P]; old.r4_aead_open.restype = c.c_int
    count = 0
    for n in (0, 1, 16, 32, 48, 49, 64, 100, 512, 1024, 4096, 65536 + 7, 2 ** 20 + 65):
        key, nonce, salt, aad, msg = (rng.randbytes(x) for x in (rng.choice((32, 64)), 32, 32, rng.choice((0, 0, 9, 23, 24, 300)), n))
        h = old.r4_create(key, len(key))
        rec4 = c.create_string_buffer(n + 48)
        assert old.r4_test_seal(h, rec4, n + 48, msg, n, aad, len(aad), nonce, salt, 0) == 1
        rec5 = fast.seal(key, nonce, aad, msg, False, salt)
        assert rec5 == rec4.raw, n
        own = fast.seal(key, nonce, aad, msg, True)                        # committing record: strip Kc, open with Rev4
        out = c.create_string_buffer(max(n, 1))
        assert old.r4_aead_open(h, out, n, own[:-32], n + 48, aad, len(aad), nonce) == 1 and out.raw[:n] == msg
        count += 1
    report.append(f"AEAD records equal to Rev4 Opt1 {count}")

fast.close(); simple.close()
print(f"PASS {sys.argv[1]} + {sys.argv[2]} seed={seed}: " + "; ".join(report) +
      " cases; records identical to spec5.py, open ok, tampering rejected, output untouched on rejection")
