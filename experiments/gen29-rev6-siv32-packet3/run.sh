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
for f in avx512f avx512bw avx512vbmi avx512dq avx2 vaes vpclmulqdq ssse3 aes pclmulqdq; do grep -qm1 -w "$f" /proc/cpuinfo || exit 1; done
cc -O3 -fPIC -shared -DBLAKE3_NO_AVX512 "$b/c/blake3.c" "$b/c/blake3_dispatch.c" "$b/c/blake3_portable.c" "$b/c/blake3_sse2_x86-64_unix.S" "$b/c/blake3_sse41_x86-64_unix.S" "$b/c/blake3_avx2_x86-64_unix.S" -o "$out/blake.so"
cc -O3 -shared -fPIC -I"$a/src/include" "$a"/src/aegis*/*.c "$a"/src/common/*.c "$a"/src/raf/*.c -o "$out/aegis.so"
cc -shared -fPIC gen29-r5-opt7/dispatch.c -o "$out/dispatch.so"
unset OPENSSL_ia32cap LD_PRELOAD
python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$a"
flags="-O3 -Wno-deprecated-declarations -mavx2 -mvaes -mvpclmulqdq -maes -mssse3 -mpclmul -DFCR_VAES256 -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -DFCR_LIBC_RANDOM"
cc "$d/rfc-vector.c" -lcrypto -o "$out/vector"
"$out/vector"
cc $flags -Iopt5 -I"$b/c" "$d/check.c" "$out/blake.so" -lcrypto -o "$out/check"
"$out/check"

dir=experiments/gen29-rev6-siv32-packet2
wide="-mavx512f -mavx512bw -mavx512vbmi -mavx512dq"
patch -s -o "$out/hash8.c" "$b/c/blake3_avx2.c" < "$dir/hash8.patch"
cc $flags $wide -I"$b/c" -c "$out/hash8.c" -o "$out/hash8.o"
. experiments/gen29-rev6-siv32-packet3/measure.sh
. experiments/gen29-rev6-siv32-packet3/rotate.sh
. experiments/gen29-rev6-siv32-packet3/final.sh
