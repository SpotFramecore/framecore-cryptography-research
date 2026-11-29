#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=benchmarks/aegis-open
out=$(mktemp -d "$d/run-XXXXXXXX")
lib=${1:?Supply the path to a libaegis checkout}
test "$(git -C "$lib" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
cpu=${2:-$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')}
export OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1
sh opt2/build.sh avx512 "$out"
cc -O3 -fPIC -shared -I"$lib/src/include" "$lib"/src/aegis*/*.c "$lib"/src/common/*.c "$lib"/src/raf/*.c -o "$out/libaegis.so"
python3 "$d/check_vector.py" "$out/libaegis.so" "$lib"
cc -O3 -Iopt2 -Iopt5 -I"$lib/src/include" "$d/bench.c" "$out/libaegis.so" "$out/reader.so" -lcrypto -o "$out/bench"
{ uname -a; cc --version; openssl version; grep -m1 '^model name' /proc/cpuinfo; grep -m1 '^flags' /proc/cpuinfo; echo "CPU=$cpu"; git -C "$lib" rev-parse HEAD; } > "$out/host.txt"
echo 'process,MiB,round,slot,contract,engine,reps,elapsed_ns' > "$out/raw.csv"
for p in 1 2 3 4 5; do
 sizes='4 16'
 if [ $((p%2)) = 0 ]; then sizes='16 4'; fi
 for size in $sizes; do taskset -c "$cpu" "$out/bench" "$size" "$p" >> "$out/raw.csv"; done
done
python3 "$d/summary.py" "$out/raw.csv" > "$out/summary.csv"
cat "$out/summary.csv"
