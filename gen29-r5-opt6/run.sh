#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt6
out=$(mktemp -d)
sh "$d/build.sh" aesni "$out/new"
sh gen29-r5-opt5/build.sh aesni "$out/old"
cc -O3 "$d/bench.c" -ldl -o "$out/bench"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
for s in series1 series2; do
    echo op,process,bytes,round,opt,reps,elapsed_ns > "$out/$s.csv"
    for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/bench" "$out/old/reader.so" "$out/new/reader.so" "$p" >> "$out/$s.csv"; done
    python3 "$d/summary.py" "$out/$s.csv"
done
echo "$out"
