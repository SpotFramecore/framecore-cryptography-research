"""Small native portability smoke benchmark. Print CSV to stdout."""
import ctypes as ct
import platform
import sys
import time
from pathlib import Path

out = Path(sys.argv[1] if len(sys.argv) > 1 else "opt2/local")
lib = ct.CDLL(str((out / "reader.so").resolve()))
ptr, size = ct.c_void_p, ct.c_size_t
lib.r5_create.argtypes, lib.r5_create.restype = [ptr, size], ptr
lib.r5_free.argtypes = [ptr]
for fn in (lib.r5_open, lib.r5_seal):
    fn.argtypes = [ptr, ptr, size, ptr, size, ptr, size, ptr]
key = lib.r5_create(bytes(range(32)), 32)
assert key
backend = (out / 'backend.txt').read_text().strip()
print("arch,backend,bytes,operation,round,reps,ns_per_record")
try:
    for n in (256, 4096, 65536):
        plain = bytes(range(256)) * (n // 256)
        wire, recovered = ct.create_string_buffer(n+80), ct.create_string_buffer(n)
        # Production seal generates a fresh salt on every call.
        nonce = bytes(32)
        def seal():
            return lib.r5_seal(key, wire, n+80, plain, n, None, 0, nonce)
        def open_record():
            return lib.r5_open(key, recovered, n, wire, n+80, None, 0, nonce)
        assert seal() and open_record() and recovered.raw == plain
        for name, fn in (("seal",seal),("strict-open",open_record)):
            reps = max(2, 65536 // n)
            for rnd in range(6):
                start = time.perf_counter_ns()
                for _ in range(reps):
                    if not fn():
                        raise RuntimeError(name)
                ns = (time.perf_counter_ns() - start) / reps
                if rnd:
                    print(f"{platform.machine()},{backend},{n},{name},{rnd},{reps},{ns:.1f}")
        assert recovered.raw == plain
finally:
    lib.r5_free(key)
