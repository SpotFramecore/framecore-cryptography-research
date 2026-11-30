#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-commitment-controls
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
cc -O3 -no-pie -Wno-deprecated-declarations -mavx2 -mvaes -mvpclmulqdq -DFCR_VAES256 -DFCR_BATCH -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_OS_SALT -DFCR_LIBC_RANDOM -DFCR_AESNI -DFCR_PCLMUL -maes -mssse3 -mpclmul -Iopt5 "$d/sample.c" -lcrypto -o "$out/profile"
nm -n -S "$out/profile" > "$out/symbols.txt"
for op in 0 1; do taskset -c "$cpu" "$out/profile" "$op" > "$out/pc-$op.csv"; done
python3 - "$out" <<'PY'
from pathlib import Path
from collections import Counter
import sys
p=Path(sys.argv[1])
symbols=[(int(f[0],16),int(f[1],16),f[3]) for line in (p/'symbols.txt').read_text().splitlines() if len(f:=line.split())==4 and f[2] in ('T','t')]
for i in range(2):
    hist=Counter()
    for line in (p/f'pc-{i}.csv').read_text().splitlines():
        addr,count=line.split(',');pc=int(addr,16)
        hist[next((name for base,size,name in symbols if base<=pc<base+size),'external/unassigned')]+=int(count)
    print(('seal','open')[i],hist.most_common(8))
PY
