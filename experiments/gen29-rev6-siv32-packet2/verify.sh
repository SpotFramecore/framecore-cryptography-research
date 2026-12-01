#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-rev6-siv32-packet2
out=${1:?directory printed by run.sh}
b=${2:?absolute BLAKE3 checkout}
flags="-Wno-deprecated-declarations -mavx2 -mvaes -mvpclmulqdq -maes -mssse3 -mpclmul -mavx512f -mavx512bw -mavx512vbmi -mavx512dq -DFCR_VAES256 -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -DFCR_LIBC_RANDOM"
cc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $flags -Iopt5 -I"$b/c" "$d/api-check.c" "$out/hash8.c" "$out/blake.so" -lcrypto -o "$out/check-asan"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$out/check-asan"
cc -O3 $flags -Iopt5 -I"$b/c" "$d/timing.c" "$out/hash8.o" "$out/blake.so" -lcrypto -lm -o "$out/timing"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
taskset -c "$cpu" "$out/timing"
