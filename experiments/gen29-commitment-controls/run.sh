#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-commitment-controls
a=${1:?libaegis absolute checkout}
test "$(git -C "$a" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
cc -O3 -shared -fPIC -I"$a/src/include" "$a"/src/aegis*/*.c "$a"/src/common/*.c "$a"/src/raf/*.c -o "$out/aegis.so"
python3 - "$out/prepared.c" <<'PY'
from pathlib import Path
import sys
s=Path("gen29-r5-opt5/batch.inc").read_text().replace("int r5_seal_batch(","int prepared_batch(").replace("size_t count)","size_t count,const uint8_t *prepared)").replace("int ok=fcr_os_read(salts,count*32);","int ok=1; memcpy(salts,prepared,count*32);")
Path(sys.argv[1]).write_text('#include "gen29-r5-opt7/portable.c"\n'+s)
PY
for b in aesni vaes256; do (
    flags=
    case "$b" in
      aesni) export OPENSSL_ia32cap='~0x1000000000000000:~0x00000600dc230020:0:0:0'; cc -shared -fPIC -DFCR_DISABLE_VAES gen29-r5-opt7/dispatch.c -o "$out/$b.so";;
      vaes256) export OPENSSL_ia32cap=':~0xdc230000:0:0:0'; flags="-mavx2 -mvaes -mvpclmulqdq -DFCR_VAES256"; cc -shared -fPIC gen29-r5-opt7/dispatch.c -o "$out/$b.so";;
    esac
    export LD_PRELOAD="$out/$b.so"
    python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$a"
    cc -O3 ${CTX_FLAGS:-} -DR5_TEST_API -Wno-deprecated-declarations -DFCR_BATCH -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_OS_SALT -DFCR_LIBC_RANDOM -DFCR_AESNI -DFCR_PCLMUL -maes -mssse3 -mpclmul $flags -I. -Igen29-r5-opt5 -Iopt5 -I"$a/src/include" "$d/bench.c" "$out/prepared.c" "$out/aegis.so" -lcrypto -o "$out/$b"
    echo process,bytes,count,round,engine,records,ns > "$out/$b.csv"
    for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/$b" "$p" >> "$out/$b.csv"; done
); done
