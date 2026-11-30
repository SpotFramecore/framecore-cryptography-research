#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
backend=${1:-auto}
out=${2:-opt2/local}
os=$(uname -s)
arch=$(uname -m)
flags=
src=opt2/portable.c
features=$(sed -n '/^flags/{p;q;}' /proc/cpuinfo 2>/dev/null || true)
has() { case " $features " in *" $1 "*) return 0;; *) return 1;; esac; }
fast=yes
for flag in avx512f avx512bw avx512dq avx512vl avx512vbmi vaes vpclmulqdq pclmulqdq aes sha_ni; do
    if ! has "$flag"; then fast=no; fi
done
if [ "$backend" = auto ]; then
    backend=scalar
    if [ "$os" = Linux ] && [ "$arch" = x86_64 ]; then
        if [ "$fast" = yes ]; then backend=avx512; elif has aes; then backend=aesni; fi
    elif [ "$os/$arch" = Darwin/arm64 ]; then backend=arm-aes
    fi
fi
case "$backend" in
    scalar) ;;
    aesni) has aes || { echo 'AES-NI unavailable'; exit 1; }; flags="-DFCR_AESNI -maes";;
    arm-aes) [ "$os/$arch" = Darwin/arm64 ] || exit 1; flags="-DFCR_ARM_AES -march=armv8-a+crypto";;
    avx512) [ "$fast" = yes ] || { echo 'AVX-512 backend unavailable'; exit 1; }
        src=opt5/fcr029r5.c
        flags="-pthread -fopenmp -mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi -mvaes -mvpclmulqdq -mpclmul -maes -msha";;
    *) echo "Expected auto, scalar, aesni, arm-aes or avx512"; exit 1;;
esac
mkdir -p "$out"
if [ "$os" = Darwin ] && command -v brew >/dev/null; then
    export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
fi
case ${FCR_BUILD_OPT:-2} in
    3|4|5) flags="$flags -DFCR_OS_SALT";;
esac
if [ "${FCR_BUILD_OPT:-2}" -ge 4 ] && [ "$backend" = aesni ] && has pclmulqdq; then
    flags="$flags -DFCR_PCLMUL -mpclmul"
fi
if [ "${FCR_BUILD_OPT:-2}" = 5 ]; then
    flags="$flags -DFCR_BATCH -DFCR_FAST_MASK"
    if [ "$backend" = aesni ] && has ssse3; then flags="$flags -DFCR_SIMD_SKEW -mssse3"; fi
fi
ssl=$(pkg-config --cflags --libs libcrypto)
shared=-shared
if [ "$os" = Darwin ]; then shared=-dynamiclib; fi
for variant in reader test; do
    testflag=
    if [ "$variant" = test ]; then testflag=-DR5_TEST_API; fi
    cc -std=gnu11 -O3 -fPIC "$shared" -Wno-deprecated-declarations -Wall -Wextra $flags $testflag -Iopt5 "$src" opt2/retained.c opt5/reader.c $ssl -o "$out/$variant.so"
done
echo "$backend" > "$out/backend.txt"
echo "Built $backend in $out"
