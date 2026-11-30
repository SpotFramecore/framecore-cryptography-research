#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt6
lib=${1:?absolute libaegis checkout}
out=${2:?output directory printed by short.sh}
test "$(git -C "$lib" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
export LD_PRELOAD="$out/dispatch.so" OPENSSL_ia32cap=:~0xdc230000
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
for engine in gcm aegis; do
    src=opt2
    if [ "$engine" = aegis ]; then src=benchmarks/aegis-open; fi
    sed 's/128 \/ mib/16 \/ mib/' "$src/bench.c" > "$out/$engine.c"
    cc -O3 -Iopt5 -Iopt2 -I"$lib/src/include" "$out/$engine.c" "$out/new/reader.so" "$out/aegis.so" -lcrypto -o "$out/$engine"
    echo process,MiB,round,slot,contract,engine,reps,elapsed_ns > "$out/$engine.csv"
    for p in 1 2 3 4 5; do
        sizes='4 16'
        if [ $((p%2)) = 0 ]; then sizes='16 4'; fi
        for n in $sizes; do taskset -c "$cpu" "$out/$engine" "$n" "$p" >> "$out/$engine.csv"; done
    done
    python3 "$src/summary.py" "$out/$engine.csv" > "$out/$engine-summary.csv"
    cat "$out/$engine-summary.csv"
done
