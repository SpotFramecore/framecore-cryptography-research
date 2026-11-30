#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt7
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
for b in aesni vaes256; do
    flags=
    if [ "$b" = vaes256 ]; then flags="-mavx2 -mvaes -mvpclmulqdq -DFCR_VAES256"; fi
    cc -O3 -Wno-deprecated-declarations -maes -mssse3 -mpclmul -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -DFCR_LIBC_RANDOM $flags -Iopt5 "$d/profile.c" -lcrypto -o "$out/$b"
    taskset -c "$cpu" "$out/$b" > "$out/$b.csv"
done
