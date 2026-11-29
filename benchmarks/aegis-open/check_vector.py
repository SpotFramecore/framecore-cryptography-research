"""Verify the bundled upstream aegis-256x4 vector with the timed shared library."""
import ctypes as ct
import re
import sys
from pathlib import Path

library, checkout = map(Path, sys.argv[1:])
source = (checkout / "src/test/main.zig").read_text()
vector = source.split('test "aegis-256x4 - test vector" {', 1)[1].split('\n}', 1)[0]
def expected(field):
    return bytes.fromhex(re.search(r'const '+field+r' = "([0-9a-f]+)"', vector)[1])
lib = ct.CDLL(str(library.resolve()))
assert lib.aegis_init() == 0
fn = lib.aegis256x4_encrypt_detached
p, n = ct.c_void_p, ct.c_size_t
fn.argtypes = [p,p,n,p,n,p,n,p,p]
msg, aad = bytes([4,5,6,7])*30, bytes([1,2,3,4])*2
out, tag = ct.create_string_buffer(len(msg)), ct.create_string_buffer(16)
assert fn(out,tag,16,msg,len(msg),aad,len(aad),bytes(range(16,48)),bytes(range(32))) == 0
assert out.raw == expected('expected_ciphertext_hex') and tag.raw == expected('expected_tag_hex')
print("PASS upstream AEGIS-256X4 ciphertext and 128-bit tag")
