#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-rev6-siv32-packet
out=${1:?output directory from run.sh}
b=${2:?absolute BLAKE3 checkout}
a=${3:?absolute libaegis checkout}
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
flags="-O3 -Wno-deprecated-declarations -mavx2 -mvaes -mvpclmulqdq -maes -mssse3 -mpclmul -DFCR_VAES256 -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -DFCR_LIBC_RANDOM"
export OPENSSL_ia32cap=':~0xdc230000:0:0:0'
echo process,bytes,round,engine,ns > "$out/repeat.csv"
for p in 1 2 3 4 5; do LD_PRELOAD="$out/dispatch.so" taskset -c "$cpu" "$out/controls" "$p" >> "$out/repeat.csv"; done
python3 "$d/summary.py" "$out/repeat.csv" > "$out/repeat-summary.csv"
cc $flags -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Iopt5 -I"$b/c" "$d/api-check.c" "$out/blake.so" -lcrypto -o "$out/sanitized"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$out/sanitized"
cc $flags -Iopt5 -I"$a/src/include" -I"$b/c" experiments/gen29-rev6-siv32/bench.c "$out/blake.so" "$out/aegis.so" -lcrypto -o "$out/bulk"
echo process,bytes,round,engine,op,reps,ns > "$out/bulk.csv"
for p in 1 2 3 4 5; do LD_PRELOAD="$out/dispatch.so" taskset -c "$cpu" "$out/bulk" "$p" >> "$out/bulk.csv"; done
python3 experiments/gen29-rev6-siv32/summary.py "$out/bulk.csv" > "$out/bulk-summary.csv"
