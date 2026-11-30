#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d opt3/run-XXXXXXXX)
sh opt2/build.sh avx512 "$out/old"
sh opt3/build.sh avx512 "$out/new"
cc -std=gnu11 -O3 opt3/bench.c -ldl -o "$out/bench"
cpu=${1:-$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')}
export OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1
{ grep -m1 '^model name' /proc/cpuinfo; uname -sr; cc --version; openssl version; echo "CPU=$cpu"; } > "$out/host.txt"
echo process,bytes,round,opt,reps,elapsed_ns > "$out/raw.csv"
for p in 1 2 3 4 5; do
 taskset -c "$cpu" "$out/bench" "$out/old/reader.so" "$out/new/reader.so" "$p" >> "$out/raw.csv"
done
python3 opt3/summary.py "$out/raw.csv" > "$out/summary.csv"
cat "$out/summary.csv"
