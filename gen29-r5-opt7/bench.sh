#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt7
lib=${1:?absolute pinned libaegis checkout}
test "$(git -C "$lib" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
sh gen29-r5-opt6/build.sh aesni "$out/base"
cc -O3 gen29-r5-opt6/bench.c -ldl -o "$out/paired"
# Probe the actual selected libaegis implementation inside this local benchmark build.
git -C "$lib" archive HEAD src | tar -x -C "$out"
cat >> "$out/src/aegis256x4/aegis256x4.c" <<'C'
int fcr_bench_aegis_width(void){
    if(implementation==&aegis256x4_aesni_implementation) return 128;
    if(implementation==&aegis256x4_avx2_implementation) return 256;
    return 0;
}
C
cc -O3 -shared -fPIC -I"$out/src/include" "$out"/src/aegis*/*.c "$out"/src/common/*.c "$out"/src/raf/*.c -o "$out/aegis.so"
for backend in aesni vaes256; do (
    target="$out/$backend"
    mkdir -p "$target"
    sh "$d/build.sh" "$backend" "$target"
    if [ "$backend" = aesni ]; then
        export OPENSSL_ia32cap='~0x1000000000000000:~0x00000600dc230020:0:0:0'
        width=128
        cc -shared -fPIC -DFCR_DISABLE_VAES "$d/dispatch.c" -o "$target/dispatch.so"
    else
        export OPENSSL_ia32cap=':~0xdc230000:0:0:0'
        width=256
        cc -shared -fPIC "$d/dispatch.c" -o "$target/dispatch.so"
    fi
    export LD_PRELOAD="$target/dispatch.so"
    openssl info -cpusettings > "$target/openssl.txt"
    python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$lib"
    python3 -c 'import ctypes,sys; l=ctypes.CDLL(sys.argv[1]); assert l.aegis_init()==0 and l.fcr_bench_aegis_width()==int(sys.argv[2])' "$out/aegis.so" "$width"
    cc -O3 -Iopt5 -Igen29-r5-opt5 -I"$out/src/include" "$d/short.c" "$target/reader.so" "$out/aegis.so" -ldl -lcrypto -o "$target/short"
    echo process,bytes,count,round,engine,records,elapsed_ns > "$target/short.csv"
    for p in 1 2 3 4 5; do taskset -c "$cpu" "$target/short" "$out/base/reader.so" "$p" >> "$target/short.csv"; done
    python3 "$d/short-summary.py" "$target/short.csv" > "$target/short-summary.csv"
    for engine in gcm aegis; do
        src=opt2
        if [ "$engine" = aegis ]; then src=benchmarks/aegis-open; fi
        sed 's/128 \/ mib/16 \/ mib/' "$src/bench.c" > "$target/$engine.c"
        cc -O3 -Iopt5 -Iopt2 -I"$lib/src/include" "$target/$engine.c" "$target/reader.so" "$out/aegis.so" -lcrypto -o "$target/$engine"
        echo process,MiB,round,slot,contract,engine,reps,elapsed_ns > "$target/$engine.csv"
        for p in 1 2 3 4 5; do
            sizes='4 16'
            if [ $((p%2)) = 0 ]; then sizes='16 4'; fi
            for n in $sizes; do taskset -c "$cpu" "$target/$engine" "$n" "$p" >> "$target/$engine.csv"; done
        done
        python3 "$src/summary.py" "$target/$engine.csv" > "$target/$engine-summary.csv"
    done
    for series in 1 2; do
        echo op,process,bytes,round,opt,reps,elapsed_ns > "$target/series$series.csv"
        for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/paired" "$out/base/reader.so" "$target/reader.so" "$p" >> "$target/series$series.csv"; done
        python3 gen29-r5-opt6/summary.py "$target/series$series.csv" | sed '1s/opt5/opt6/g' > "$target/series$series-summary.csv"
    done
); done
