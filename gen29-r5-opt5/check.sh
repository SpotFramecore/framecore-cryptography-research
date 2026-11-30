#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=${2:-gen29-r5-opt5/local}
FCR_BUILD_OPT=5 sh opt2/check.sh "${1:-auto}" "$out"
if [ "$(uname -s)" = Linux ]; then
 cc -O2 gen29-r5-opt4/test_salt_reads.c -o "$out/check-salt"
 "$out/check-salt"
 cc -O2 -Iopt5 gen29-r5-opt5/test_entropy.c "$out/reader.so" -o "$out/check-entropy"
 "$out/check-entropy"
 echo 'PASS interrupted, partial and failed entropy reads; seal refuses unavailable entropy'
fi
if [ "$(cat "$out/backend.txt")" = aesni ] && grep -qw pclmulqdq /proc/cpuinfo; then
 cc -O2 -Wno-deprecated-declarations -DFCR_PCLMUL -DFCR_AESNI -maes -mpclmul -Iopt5 gen29-r5-opt4/test_polyval.c $(pkg-config --cflags --libs libcrypto) -o "$out/check-polyval"
 "$out/check-polyval"
 echo 'PASS POLYVAL dot on all 16,384 ordered pairs of basis vectors'
fi
python3 gen29-r5-opt5/test_batch.py "$out/test.so"
if [ "$(cat "$out/backend.txt")" = aesni ] && grep -qw ssse3 /proc/cpuinfo; then
 cc -O2 -Wno-deprecated-declarations -DFCR_AESNI -DFCR_SIMD_SKEW -DFCR_FAST_MASK -maes -mssse3 -Iopt5 gen29-r5-opt5/test_layers.c $(pkg-config --cflags --libs libcrypto) -o "$out/check-layers"
 "$out/check-layers"
 echo 'PASS mask reduction and forward/inverse mixing on 512 basis vectors'
fi
