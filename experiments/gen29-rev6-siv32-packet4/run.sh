#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
d=experiments/gen29-rev6-siv32-packet4
p=experiments/gen29-rev6-siv32-packet3
b=$(realpath "${1:?BLAKE3 checkout}")
a=$(realpath "${2:?libaegis checkout}")
test "$(git -C "$b" rev-parse HEAD)" = df610ddc3b93841ffc59a87e3da659a15910eb46
test "$(git -C "$a" rev-parse HEAD)" = bf8f2dd6bff54b2293ee3afb934ce903932f1be5
out=$(mktemp -d)
echo "Results directory $out"
for feature in avx512f avx512bw avx512dq avx512vl avx512vbmi vaes vpclmulqdq pclmulqdq aes ssse3 avx2; do
    grep -qm1 -w "$feature" /proc/cpuinfo || { echo "Missing CPU feature $feature"; exit 1; }
done
unset OPENSSL_ia32cap LD_PRELOAD
cpu=$(python3 -c 'import os;print(min(os.sched_getaffinity(0)))')
flags="-O3 -Wno-deprecated-declarations -mavx2 -mvaes -mvpclmulqdq -maes -mssse3 -mpclmul -DFCR_VAES256 -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -DFCR_LIBC_RANDOM -mavx512f -mavx512bw -mavx512dq -mavx512vbmi -mavx512vl -DFCR_FULL_ROTATE"
cc -O3 -fPIC -shared -DBLAKE3_NO_AVX512 "$b/c/blake3.c" "$b/c/blake3_dispatch.c" "$b/c/blake3_portable.c" "$b/c/blake3_sse2_x86-64_unix.S" "$b/c/blake3_sse41_x86-64_unix.S" "$b/c/blake3_avx2_x86-64_unix.S" -o "$out/blake.so"
cc -O3 -shared -fPIC -I"$a/src/include" "$a"/src/aegis*/*.c "$a"/src/common/*.c "$a"/src/raf/*.c -o "$out/aegis.so"
python3 benchmarks/aegis-open/check_vector.py "$out/aegis.so" "$a"
patch -s -o "$out/hash.c" "$b/c/blake3_avx2.c" < experiments/gen29-rev6-siv32-packet2/hash8.patch
patch -s -o "$out/base.c" "$out/hash.c" < "$p/rotations.patch"
cat "$out/base.c" "$d/parts.c" > "$out/new.c"
# The common harness resolves packet.c from the selected include directory.
cp "$d/bench.c" "$out/harness.c"
for v in base new; do
    dir=$p
    if [ "$v" = new ]; then dir=$d; fi
    cc $flags -I"$b/c" -I"$a/src/include" -Iopt5 -I"$dir" "$out/harness.c" "$out/$v.c" "$out/blake.so" "$out/aegis.so" -lcrypto -o "$out/$v"
done
cc $flags -I"$b/c" -Iopt5 "$d/check.c" "$out/new.c" "$out/blake.so" -lcrypto -o "$out/check"
"$out/check"
cc $flags -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -I"$b/c" -Iopt5 "$d/check.c" "$out/new.c" "$out/blake.so" -lcrypto -o "$out/sanitized"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$out/sanitized"
{ cc --version; openssl version -a; grep -m1 'model name' /proc/cpuinfo; echo "logical CPU $cpu"; echo "$flags"; } > "$out/environment.txt"
for series in a b; do
    for v in base new; do echo process,bytes,op,engine,round,ns > "$out/$series-$v.csv"; done
    for i in 1 2 3 4 5 6 7 8; do
        order='base new'
        case "$series-$i" in a-[1357]|b-[2468]) order='new base';; esac
        for v in $order; do taskset -c "$cpu" "$out/$v" "$i" >> "$out/$series-$v.csv"; done
    done
done
