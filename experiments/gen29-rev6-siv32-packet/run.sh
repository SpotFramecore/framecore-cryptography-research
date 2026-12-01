#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-rev6-siv32
b=${1:?BLAKE3 absolute checkout}
a=${2:?libaegis absolute checkout}
test "$(git -C "$b" rev-parse HEAD)" = df610ddc3b93841ffc59a87e3da659a15910eb46
test "$(git -C "$a" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
out=$(mktemp -d)
echo "$out"
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
for f in avx2 vaes vpclmulqdq ssse3 aes pclmulqdq; do grep -qm1 -w "$f" /proc/cpuinfo || exit 1; done
cc -O3 -fPIC -shared -DBLAKE3_NO_AVX512 "$b/c/blake3.c" "$b/c/blake3_dispatch.c" "$b/c/blake3_portable.c" "$b/c/blake3_sse2_x86-64_unix.S" "$b/c/blake3_sse41_x86-64_unix.S" "$b/c/blake3_avx2_x86-64_unix.S" -o "$out/blake.so"
cc -O3 -shared -fPIC -I"$a/src/include" "$a"/src/aegis*/*.c "$a"/src/common/*.c "$a"/src/raf/*.c -o "$out/aegis.so"
cc -shared -fPIC gen29-r5-opt7/dispatch.c -o "$out/dispatch.so"
export LD_PRELOAD="$out/dispatch.so" OPENSSL_ia32cap=':~0xdc230000:0:0:0'
python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$a"
flags="-O3 -Wno-deprecated-declarations -mavx2 -mvaes -mvpclmulqdq -maes -mssse3 -mpclmul -DFCR_VAES256 -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -DFCR_LIBC_RANDOM"
cc "$d/rfc-vector.c" -lcrypto -o "$out/vector"
"$out/vector"
cc $flags -Iopt5 -I"$b/c" "$d/check.c" "$out/blake.so" -lcrypto -o "$out/check"
"$out/check"
cc $flags -Iopt5 -I"$b/c" experiments/gen29-rev6-siv32-packet/trial.c "$out/blake.so" -lcrypto -o "$out/trial"
echo process,bytes,round,batch,ns > "$out/packet.csv"
for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/trial" "$p" >> "$out/packet.csv"; done
cc $flags -Iopt5 -I"$b/c" -I"$a/src/include" experiments/gen29-rev6-siv32-packet/controls.c "$out/blake.so" "$out/aegis.so" -lcrypto -o "$out/controls"
echo process,bytes,round,engine,ns > "$out/controls.csv"
for p in 1 2 3 4 5; do taskset -c "$cpu" "$out/controls" "$p" >> "$out/controls.csv"; done
cc $flags -Iopt5 -I"$b/c" experiments/gen29-rev6-siv32-packet/api-check.c "$out/blake.so" -lcrypto -o "$out/api-check"
"$out/api-check"
python3 experiments/gen29-rev6-siv32-packet/summary.py "$out/controls.csv" > "$out/summary.csv"
