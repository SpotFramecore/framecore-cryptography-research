#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt6
lib=${1:?absolute path to libaegis}
test "$(git -C "$lib" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
out=$(mktemp -d)
sh "$d/build.sh" aesni "$out/new"
sh gen29-r5-opt5/build.sh aesni "$out/old"
cc -O3 -fPIC -shared -I"$lib/src/include" "$lib"/src/aegis*/*.c "$lib"/src/common/*.c "$lib"/src/raf/*.c -o "$out/aegis.so"
cc -shared -fPIC "$d/dispatch.c" -o "$out/dispatch.so"
export LD_PRELOAD="$out/dispatch.so" OPENSSL_ia32cap=:~0xdc230000
python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$lib"
cc -O3 -Iopt5 -Igen29-r5-opt5 -I"$lib/src/include" "$d/short.c" "$out/new/reader.so" "$out/aegis.so" -ldl -lcrypto -o "$out/short"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
echo process,bytes,count,round,engine,records,elapsed_ns > "$out/short.csv"
for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/short" "$out/old/reader.so" "$p" >> "$out/short.csv"; done
python3 "$d/short-summary.py" "$out/short.csv" > "$out/summary.csv"
cat "$out/summary.csv"
echo "$out"
