#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
backend=${1:-auto}
out=${2:-gen29-r5-opt7/local}
rng=${3:-libc}
has(){ grep -m1 '^flags' /proc/cpuinfo 2>/dev/null | grep -qw "$1"; }
all(){ for feature do has "$feature" || return 1; done; }
if [ "$backend" = auto ]; then
    if [ "$(uname -sm)" != 'Linux x86_64' ]; then exec sh gen29-r5-opt6/build.sh auto "$out"; fi
    if all avx512f avx512bw avx512dq avx512vl avx512vbmi vaes vpclmulqdq pclmulqdq aes sha_ni; then exec sh gen29-r5-opt6/build.sh avx512 "$out"; fi
    if all avx2 vaes vpclmulqdq aes pclmulqdq ssse3; then backend=vaes256
    elif all aes ssse3 pclmulqdq; then backend=aesni
    else exec sh gen29-r5-opt6/build.sh auto "$out"; fi
fi
case "$backend" in
    aesni) flags=;;
    vaes256) all avx2 vaes vpclmulqdq || exit 1; flags="-mavx2 -mvaes -mvpclmulqdq -DFCR_VAES256";;
    scalar|avx512|arm-aes) exec sh gen29-r5-opt6/build.sh "$backend" "$out";;
    *) exit 1;;
esac
all aes ssse3 pclmulqdq || exit 1
case "$rng" in libc) flags="$flags -DFCR_LIBC_RANDOM";; syscall) ;; *) exit 1;; esac
mkdir -p "$out"
for variant in reader test; do
    testflag=
    if [ "$variant" = test ]; then testflag=-DR5_TEST_API; fi
    cc -std=gnu11 -O3 -Wall -Wextra -Wno-deprecated-declarations -shared -fPIC -maes -mssse3 -mpclmul -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT $flags $testflag -Iopt5 gen29-r5-opt7/portable.c opt2/retained.c opt5/reader.c $(pkg-config --cflags --libs libcrypto) -o "$out/$variant.so"
done
echo "$backend" > "$out/backend.txt"
