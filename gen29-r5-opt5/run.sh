#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt5
out=$(mktemp -d "$d/run-XXXXXXXX")
sh gen29-r5-opt4/build.sh aesni "$out/old"
sh "$d/build.sh" aesni "$out/new"
cc -std=gnu11 -O3 "$d/bench.c" -ldl -o "$out/bench"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
{ grep -m1 '^model name' /proc/cpuinfo; cc --version; uname -sr; openssl version; echo "CPU=$cpu"; } > "$out/host.txt"
echo op,process,bytes,round,opt,reps,elapsed_ns > "$out/raw.csv"
for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/bench" "$out/old/reader.so" "$out/new/reader.so" "$p" >> "$out/raw.csv"; done
python3 "$d/summary.py" "$out/raw.csv" > "$out/summary.csv"
cat "$out/summary.csv"
