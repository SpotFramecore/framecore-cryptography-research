#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
backend=${1:-auto}
out=${2:-gen29-r5-opt6/local}
if [ "$backend" = aesni ] && [ "$(uname -sm)" = "Linux x86_64" ] && grep -qw aes /proc/cpuinfo && grep -qw pclmulqdq /proc/cpuinfo && grep -qw ssse3 /proc/cpuinfo; then
    mkdir -p "$out"
    for variant in reader test; do
        testflag=
        if [ "$variant" = test ]; then testflag=-DR5_TEST_API; fi
        cc -std=gnu11 -O3 -fPIC -shared -Wno-deprecated-declarations -Wall -Wextra -maes -mssse3 -mpclmul -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT $testflag -Iopt5 gen29-r5-opt6/portable.c opt2/retained.c opt5/reader.c $(pkg-config --cflags --libs libcrypto) -o "$out/$variant.so"
    done
    echo aesni > "$out/backend.txt"
else
    if [ "$backend" = auto ] && [ "$(uname -sm)" = "Linux x86_64" ] && grep -qw aes /proc/cpuinfo; then
        flags=$(sed -n '/^flags/{p;q;}' /proc/cpuinfo)
        for feature in avx512f avx512bw avx512dq avx512vl avx512vbmi vaes vpclmulqdq pclmulqdq aes sha_ni; do
            case " $flags " in *" $feature "*) ;; *) exec sh gen29-r5-opt6/build.sh aesni "$out";; esac
        done
    fi
    exec sh gen29-r5-opt5/build.sh "$backend" "$out"
fi
