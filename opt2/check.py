"""Check a compiled Gen29 Rev5 backend against the published records and reader contract."""
import ctypes as ct
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lib = ct.CDLL(str(Path(sys.argv[1]).resolve()))
ptr, size = ct.c_void_p, ct.c_size_t

def bind(name, args, result=ct.c_int):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = args, result
    return fn

create = bind("r5_create", [ptr, size], ptr)
destroy = bind("r5_free", [ptr], None)
args = [ptr, ptr, size, ptr, size, ptr, size, ptr]
fixed = bind("r5_test_seal", args + [ptr, ct.c_int])
new_reader = bind("r5_reader_new", [], ptr)
read = bind("r5_reader_open", [ptr, ptr, ptr, size, ptr, size, ptr, ct.POINTER(ptr)])
free_reader = bind("r5_reader_free", [ptr], None)
reader = new_reader()
assert reader
count = 0
for v in json.loads((root / "rev5/KAT.json").read_text())["cases"]:
    key, nonce, salt, aad, msg = (bytes.fromhex(v[k]) for k in ("key","nonce","salt","aad","msg"))
    ctx = create(key, len(key))
    assert ctx
    for commit, field in enumerate(("aead","record")):
        prefix = "r5_" if commit else "r5_aead_"
        seal, op = (bind(prefix + name, args) for name in ("seal","open"))
        wire = bytes.fromhex(v[field])
        buf = ct.create_string_buffer(len(wire))
        assert fixed(ctx,buf,len(buf),msg,len(msg),aad,len(aad),nonce,salt,commit)
        assert buf.raw == wire
        assert seal(ctx,buf,len(buf),msg,len(msg),aad,len(aad),nonce)
        for record in (wire, buf.raw):
            plain = ct.create_string_buffer(max(1,len(msg)))
            assert op(ctx,plain,len(msg),record,len(record),aad,len(aad),nonce)
            assert plain.raw[:len(msg)] == msg
            if commit:
                view = ptr()
                assert read(reader,ctx,record,len(record),aad,len(aad),nonce,ct.byref(view))
                assert ct.string_at(view,len(msg)) == msg
            for pos in {0,32,len(record)-1}:
                bad = bytearray(record)
                bad[pos] ^= 1
                ct.memset(plain,165,len(plain))
                assert not op(ctx,plain,len(msg),bytes(bad),len(bad),aad,len(aad),nonce)
                assert plain.raw == bytes([165])*len(plain)
                if commit:
                    assert not read(reader,ctx,bytes(bad),len(bad),aad,len(aad),nonce,ct.byref(view))
                    assert view.value is None
        count += 1
    destroy(ctx)
free_reader(reader)
print(f"PASS {count} byte-exact format/vector pairs, real-salt opens, rejection and reader checks")
