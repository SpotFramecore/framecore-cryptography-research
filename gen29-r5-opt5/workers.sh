#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt5
out=${1:?Directory from short.sh}
lib=${2:?Pinned libaegis directory}
cc -O3 -fopenmp -I"$lib/src/include" "$d/workers.c" "$out/new/reader.so" "$out/aegis.so" -lcrypto -ldl -o "$out/workers"
cpu=$(python3 -c 'import os; a=os.sched_getaffinity(0); print(min(i for i in a if i+1 in a))')
export OMP_MAX_ACTIVE_LEVELS=1
echo process,bytes,workers,engine,op,round,records,elapsed_ns > "$out/workers.csv"
for p in 1 2 3 4 5; do "$out/workers" "$p" 16777216 2 "$cpu" "$out/old/reader.so" >> "$out/workers.csv"; done
python3 "$d/workers-summary.py" "$out/workers.csv" > "$out/workers-summary.csv"
