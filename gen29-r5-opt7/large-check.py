import ctypes as c
import os
import sys

p, z = c.c_void_p, c.c_size_t
libs = [c.CDLL(os.path.abspath(path)) for path in sys.argv[1:]]
assert len(libs) == 3
for lib in libs:
    lib.r5_create.argtypes, lib.r5_create.restype = [p,z], p
    lib.r5_free.argtypes = [p]
    lib.r5_test_seal.argtypes = [p,p,z,p,z,p,z,p,p,c.c_int]
    for name in ("r5_open","r5_aead_open"):
        getattr(lib,name).argtypes = [p,p,z,p,z,p,z,p]
for kn in (32,64):
    key, nonce, salt = os.urandom(kn), os.urandom(32), os.urandom(32)
    keys = [lib.r5_create(key,kn) for lib in libs]
    assert all(keys)
    for n,an in ((32,65537),(4194303,1023),(4194304,2048),(16777217,33)):
        m, aad = os.urandom(n),os.urandom(an)
        for commit in (0,1):
            length = n+48+32*commit
            ref = c.create_string_buffer(length)
            assert libs[0].r5_test_seal(keys[0],ref,length,m,n,aad,an,nonce,salt,commit)
            for lib,ctx in zip(libs[1:],keys[1:]):
                wire, out = c.create_string_buffer(length), c.create_string_buffer(n)
                assert lib.r5_test_seal(ctx,wire,length,m,n,aad,an,nonce,salt,commit)
                assert wire.raw == ref.raw
                op=lib.r5_open if commit else lib.r5_aead_open
                assert op(ctx,out,n,ref,length,aad,an,nonce) and out.raw==m
                wire[n+32]=bytes([wire[n+32][0]^1])
                c.memset(out,165,n)
                assert not op(ctx,out,n,wire,length,aad,an,nonce) and out.raw==bytes([165])*n
    for lib,ctx in zip(libs,keys): lib.r5_free(ctx)
print("PASS 32 large/boundary backend comparisons, both record formats, including 16 MiB + 1 and long AAD")
