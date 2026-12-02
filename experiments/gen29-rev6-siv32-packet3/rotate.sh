#!/bin/sh
set -eu
d=experiments/gen29-rev6-siv32-packet3
grep -qm1 -w avx512vl /proc/cpuinfo
patch -s -o "$out/rotate.c" "$out/hash8.c" < "$d/rotations.patch"
cc $flags $wide -mavx512vl -I"$b/c" -c "$out/rotate.c" -o "$out/rotate.o"
cc $flags $wide -Iopt5 -I"$b/c" -I"$a/src/include" "$d/bench.c" "$out/rotate.o" "$out/blake.so" "$out/aegis.so" -lcrypto -o "$out/rotate"
cc $flags $wide -Iopt5 -I"$b/c" "$d/check.c" "$out/rotate.o" "$out/blake.so" -lcrypto -o "$out/check-rotate"
"$out/check-rotate"
for series in a b; do
    for v in rotate benchbase bench1; do echo process,bytes,op,engine,round,ns > "$out/$v-$series.csv"; done
    for p in 1 2 3 4 5; do
        case "$p" in 1|4) order="rotate bench1 benchbase";; 2|5) order="benchbase rotate bench1";; 3) order="bench1 benchbase rotate";; esac
        for v in $order; do taskset -c "$cpu" "$out/$v" "$p" >> "$out/$v-$series.csv"; done
    done
done
