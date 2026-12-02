#!/bin/sh
set -eu
d=experiments/gen29-rev6-siv32-packet3
wide="-mavx512f -mavx512bw -mavx512vbmi -mavx512dq"
cc $flags $wide -Iopt5 -I"$b/c" "$d/check.c" "$out/hash8.o" "$out/blake.so" -lcrypto -o "$out/check3"
"$out/check3"
for v in base 1 2 4; do
    opts="-DFCR_UNROLL=$v"; if [ "$v" = base ]; then opts=-DBASELINE; fi
    cc $flags $wide "$opts" -Iopt5 -I"$b/c" -I"$a/src/include" "$d/bench.c" "$out/hash8.o" "$out/blake.so" "$out/aegis.so" -lcrypto -o "$out/bench$v"
    echo process,bytes,op,engine,round,ns > "$out/$v.csv"
done
for p in 1 2 3 4 5; do
    case "$p" in 1|5) order="base 1 2 4";; 2) order="1 2 4 base";; 3) order="2 4 base 1";; 4) order="4 base 1 2";; esac
    for v in $order; do taskset -c "$cpu" "$out/bench$v" "$p" >> "$out/$v.csv"; done
done
