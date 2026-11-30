#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-commitment-controls
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
cc -O3 -Wno-deprecated-declarations -DFCR_BATCH -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_OS_SALT -DFCR_LIBC_RANDOM -DFCR_AESNI -DFCR_PCLMUL -maes -mssse3 -mpclmul -Iopt5 "$d/phases.c" -lcrypto -o "$out/profile"
export OPENSSL_ia32cap='~0x1000000000000000:~0x00000600dc230020:0:0:0'
echo process,round,phase,ns > "$out/raw.csv"
for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/profile" "$p" >> "$out/raw.csv"; done
