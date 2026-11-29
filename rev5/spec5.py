#!/usr/bin/env python3
"""FCR-029 Rev5 (candidate): reference implementation written from SPEC.md.

Pure Python. E16, POLYVAL, the body and the tag are those of Rev4 and are taken from rev4/spec4.py (which
takes the AES round, S5, P and the masks from fcr029/spec.py). The AEAD record is the Rev4 record. What is
defined here is the committing record. No code is shared with fcr029r5.c.

    seal_aead(key, nonce, salt, aad, msg) -> S[32] || C || T[16]                  (identical to Rev4)
    seal(key, nonce, salt, aad, msg)      -> S[32] || C || T[16] || Kc[32]        (committing)
    open_aead / open(key, nonce, aad, record) -> msg or None
        Kc = SHA-256(prefix || nonce || aad),
        prefix = "FCR029-R5-COMMIT" || 00 || key length || key, zero-padded to a multiple of 64 bytes.
The salt is an argument here; the library draws it from the system generator.
"""
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rev4"))
import spec4 as r4

seal_aead = r4.seal_aead
open_aead = r4.open_aead

def commitment(key, nonce, aad):
    if len(key) not in (32, 64) or len(nonce) != 32:
        raise ValueError("key must be 32 or 64 bytes, nonce 32 bytes")
    prefix = b"FCR029-R5-COMMIT" + bytes([0, len(key)]) + bytes(key)
    prefix += bytes(-len(prefix) % 64)
    return hashlib.sha256(prefix + bytes(nonce) + bytes(aad)).digest()

def seal(key, nonce, salt, aad, msg):
    return seal_aead(key, nonce, salt, aad, msg) + commitment(key, nonce, aad)

def open(key, nonce, aad, rec):
    if len(rec) < 80:
        return None
    ok = hmac.compare_digest(rec[-32:], commitment(key, nonce, aad))
    msg = open_aead(key, nonce, aad, rec[:-32])
    return msg if ok else None

if __name__ == "__main__":
    for kn in (32, 64):
        for n, an in ((0, 0), (1, 0), (15, 3), (16, 16), (63, 23), (64, 24), (65, 64), (200, 129), (512, 0), (700, 1)):
            key, nonce, salt, aad, msg = (os.urandom(x) for x in (kn, 32, 32, an, n))
            rec = seal(key, nonce, salt, aad, msg)
            assert len(rec) == n + 80 and open(key, nonce, aad, rec) == msg
            assert rec[:-32] == seal_aead(key, nonce, salt, aad, msg)
            for pos in {0, 31, 32, 32 + n // 2, 32 + n, len(rec) - 33, len(rec) - 32, len(rec) - 1}:
                bad = bytearray(rec); bad[pos] ^= 1
                assert open(key, nonce, aad, bytes(bad)) is None
            assert open(key, nonce, aad + b"x", rec) is None
            other = bytes([key[0] ^ 1]) + key[1:]
            assert open(other, nonce, aad, rec) is None
    print("spec5 self-test: PASS (round trips, tampering, wrong key, AEAD part equal to Rev4)")
