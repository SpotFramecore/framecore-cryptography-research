#!/bin/sh
set -eu
d=experiments/gen29-rev6-siv32-packet3
cc $flags $wide -DFCR_FULL_ROTATE -Iopt5 -I"$b/c" -I"$a/src/include" "$d/bench.c" "$out/rotate.o" "$out/blake.so" "$out/aegis.so" -lcrypto -o "$out/full"
cc $flags $wide -mavx512vl -O1 -g -DFCR_FULL_ROTATE -fsanitize=address,undefined -fno-omit-frame-pointer -Iopt5 -I"$b/c" "$d/check.c" "$out/rotate.c" "$out/blake.so" -lcrypto -o "$out/fullsan"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$out/fullsan"
for series in a b; do
    echo process,bytes,op,engine,round,ns > "$out/full-$series.csv"
    for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/full" "$p" >> "$out/full-$series.csv"; done
done
