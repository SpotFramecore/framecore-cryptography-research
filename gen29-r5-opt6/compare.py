"""Compare two independently compiled backends at mask and hash boundaries."""
import ctypes as ct
import sys
from pathlib import Path

ptr, size = ct.c_void_p, ct.c_size_t
libs = [ct.CDLL(str(Path(p).resolve())) for p in sys.argv[1:]]
if len(libs) != 2:
    raise SystemExit("usage: python3 opt2/compare.py first/test.so second/test.so")
for lib in libs:
    lib.r5_create.argtypes, lib.r5_create.restype = [ptr, size], ptr
    lib.r5_free.argtypes = [ptr]
    lib.r5_test_seal.argtypes = [ptr, ptr, size, ptr, size, ptr, size, ptr, ptr, ct.c_int]
    lib.r5_open.argtypes = [ptr, ptr, size, ptr, size, ptr, size, ptr]
def pattern(n, offset):
    return bytes((i * 73 + offset + (i >> 8)) % 256 for i in range(n))
nchecks = 0
for klen in (32, 64):
    key = pattern(klen, 19)
    ctxs = [lib.r5_create(key, klen) for lib in libs]
    assert all(ctxs)
    for n in (0, 1, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 1151, 1152, 1153, 4097, 65537):
        msg = pattern(n, 67)
        for an in (23, 24, 31, 32, 128, 513, 1023, 1024, 1025, 1151, 1152, 1153):
            aad, nonce, salt = pattern(an, 3), pattern(32, 8), pattern(32, n)
            wires = []
            for lib, ctx in zip(libs, ctxs):
                wire = ct.create_string_buffer(n + 80)
                assert lib.r5_test_seal(ctx, wire, len(wire), msg, n, aad, an, nonce, salt, 1)
                wires.append(wire.raw)
            assert wires[0] == wires[1], (klen, n, an)
            for lib, ctx in zip(libs, ctxs):
                out = ct.create_string_buffer(max(1,n))
                assert lib.r5_open(ctx, out, n, wires[0], n+80, aad, an, nonce)
                assert out.raw[:n] == msg
            nchecks += 1
    for lib, ctx in zip(libs, ctxs):
        lib.r5_free(ctx)
print(f"PASS {nchecks} byte-exact boundary comparisons and opens, up to 65537 bytes")
