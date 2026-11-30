#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=benchmarks/open-candidates
out=$(mktemp -d)
git apply --check "$d/wide.patch" 2>/dev/null && { echo 'Apply wide.patch to this checkout first'; exit 1; }
cc -std=gnu11 -O3 "$d/bench.c" -ldl -o "$out/bench"
flags="-O3 -fPIC -shared -DFCR_OS_SALT -Wno-deprecated-declarations -pthread -fopenmp -mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi -mvaes -mvpclmulqdq -mpclmul -maes -msha"
export OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
for name in opt3 wide kara both; do
 case $name in opt3) extra=;; wide) extra=-DFCR_WIDE_OPEN;; kara) extra=-DR5_KARATSUBA;; both) extra="-DFCR_WIDE_OPEN -DR5_KARATSUBA";; esac
 cc $flags $extra opt5/fcr029r5.c opt5/reader.c opt2/retained.c -Iopt5 -lcrypto -o "$out/$name.so"
done
for p in 1 2 3 4 5; do
 for name in $(case $((p%3)) in 0) echo 'both kara wide';; 1) echo 'wide both kara';; 2) echo 'kara wide both';; esac); do
 taskset -c "$cpu" "$out/bench" "$out/opt3.so" "$out/$name.so" "$p" >> "$out/$name.csv"
 done
done
echo "$out"
