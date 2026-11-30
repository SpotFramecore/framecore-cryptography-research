import ctypes as ct
import sys
from pathlib import Path
lib=ct.CDLL(str(Path(sys.argv[1]).resolve()))
p,z=ct.c_void_p,ct.c_size_t
lib.r5_create.argtypes,lib.r5_create.restype=[p,z],p
lib.r5_free.argtypes=[p]
args=[p,p,z,p,z,p,z,p]
lib.r5_seal_batch.argtypes=args+[z]
lib.r5_open.argtypes=args
lib.r5_test_seal.argtypes=args+[p,ct.c_int]
for kn in (32,64):
    ctx=lib.r5_create(bytes(range(kn)),kn); assert ctx
    for n in (0,1,32,64,65,256,1025):
        for count in range(1,9):
            msg=bytes((i+i//19)%256 for i in range(n*count))
            aad=b'common context'; nonces=bytes(range(32))*count
            stride=n+80; length=count*stride
            w=ct.create_string_buffer(length)
            assert lib.r5_seal_batch(ctx,w,length,msg or None,n,aad,len(aad),nonces,count)
            for i in range(count):
                record=w.raw[i*stride:(i+1)*stride]
                plain=ct.create_string_buffer(max(1,n)); expected=msg[i*n:(i+1)*n]
                assert lib.r5_open(ctx,plain,n,record,stride,aad,len(aad),nonces)
                assert plain.raw[:n]==expected
                regenerated=ct.create_string_buffer(stride)
                assert lib.r5_test_seal(ctx,regenerated,stride,expected,n,aad,len(aad),nonces,record[:32],1)
                assert regenerated.raw==record
            before=w.raw
            for bad in (0,9):
                assert not lib.r5_seal_batch(ctx,w,length,msg,n,aad,len(aad),nonces,bad)
            assert not lib.r5_seal_batch(ctx,w,length-1,msg,n,aad,len(aad),nonces,count)
            assert not lib.r5_seal_batch(ctx,w,length,msg,n,aad,len(aad),ct.byref(w,length-1),count)
            assert w.raw==before
    lib.r5_free(ctx)
print('PASS 112 batch configurations; exact record reconstruction, opens and validation')
