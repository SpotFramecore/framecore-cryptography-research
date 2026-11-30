#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt7
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
cc -O3 -Iopt5 -Igen29-r5-opt5 "$d/random-bench.c" -ldl -o "$out/bench"
for b in aesni vaes256; do
    sh "$d/build.sh" "$b" "$out/$b-raw" syscall
    sh "$d/build.sh" "$b" "$out/$b-libc" libc
    echo process,bytes,count,round,libc,ns > "$out/$b.csv"
    for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/bench" "$out/$b-raw/reader.so" "$out/$b-libc/reader.so" "$p" >> "$out/$b.csv"; done
done
