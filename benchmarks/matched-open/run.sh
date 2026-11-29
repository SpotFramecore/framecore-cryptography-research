#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=benchmarks/matched-open
cpu=${1:-$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')}
taskset -c "$cpu" true
for feature in avx512f avx512bw avx512dq avx512vl avx512vbmi vaes vpclmulqdq pclmulqdq aes sha_ni; do
    if ! grep -m1 '^flags' /proc/cpuinfo | grep -qw "$feature"; then
        echo "Missing CPU feature: $feature" >&2
        exit 1
    fi
done
out=$(mktemp -d "$d/run-XXXXXXXX")
echo "Results: $out"
export OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1
flags="-mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi -mvaes -mvpclmulqdq -mpclmul -maes -msha"
{
 date -u
 grep -m1 '^model name' /proc/cpuinfo
 grep -m1 '^flags' /proc/cpuinfo
 uname -srmo
 cc --version
 openssl version -a
 echo "CPU=$cpu OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1"
 echo "FCR: -O3 -shared -fPIC -pthread -fopenmp $flags"
} > "$out/host.txt"
cc -O3 -Wno-deprecated-declarations -shared -fPIC -pthread -fopenmp $flags opt5/fcr029r5.c opt5/reader.c -lcrypto -o "$out/reader.so"
cc -O3 -Wall -Wextra -Iopt5 "$d/bench.c" "$out/reader.so" -lcrypto -o "$out/bench"
echo 'process,MiB,round,slot,contract,engine,reps,elapsed_ns' > "$out/raw.csv"
for p in 1 2 3 4 5; do
 sizes='4 16'
 if [ $((p % 2)) = 0 ]; then sizes='16 4'; fi
 for size in $sizes; do taskset -c "$cpu" "$out/bench" "$size" "$p" >> "$out/raw.csv"; done
done
python3 "$d/summary.py" "$out/raw.csv" > "$out/summary.csv"
cat "$out/summary.csv"
rm "$out/bench" "$out/reader.so"
