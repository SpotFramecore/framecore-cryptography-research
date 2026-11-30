#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt5
lib=${1:?Provide absolute libaegis checkout path}
test "$(git -C "$lib" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
out=$(mktemp -d "$d/run-XXXXXXXX")
sh gen29-r5-opt4/build.sh avx512 "$out/old"
sh "$d/build.sh" avx512 "$out/new"
cc -O3 -fPIC -shared -I"$lib/src/include" "$lib"/src/aegis*/*.c "$lib"/src/common/*.c "$lib"/src/raf/*.c -o "$out/aegis.so"
python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$lib"
cc -O3 -Iopt5 -I"$lib/src/include" "$d/short.c" "$out/new/reader.so" "$out/aegis.so" -ldl -lcrypto -o "$out/bench"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
export OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1
echo process,bytes,count,round,engine,records,elapsed_ns > "$out/short.csv"
for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/bench" "$out/old/reader.so" "$p" >> "$out/short.csv"; done
echo "$out"
python3 "$d/short-summary.py" "$out/short.csv" > "$out/short-summary.csv"
cat "$out/short-summary.csv"
