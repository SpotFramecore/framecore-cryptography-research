#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt6
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
sh "$d/build.sh" aesni "$out/new"
sh gen29-r5-opt5/build.sh aesni "$out/old"
python3 opt2/check.py "$out/new/test.so"
python3 gen29-r5-opt5/test_batch.py "$out/new/test.so"
python3 "$d/compare.py" "$out/new/test.so" "$out/old/test.so"
cc -Iopt2 -Iopt5 opt2/test_retained.c "$out/new/reader.so" -o "$out/check-retained"
"$out/check-retained"
cc -O2 -Iopt5 gen29-r5-opt5/test_entropy.c "$out/new/reader.so" -o "$out/check-entropy"
"$out/check-entropy"
cc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Wno-deprecated-declarations -maes -mssse3 -mpclmul -DFCR_AESNI -DFCR_PCLMUL -DFCR_SIMD_SKEW -DFCR_FAST_MASK -DFCR_BATCH -DFCR_OS_SALT -Iopt2 -Iopt5 opt2/test_retained.c opt2/retained.c opt5/reader.c "$d/portable.c" $(pkg-config --cflags --libs libcrypto) -o "$out/sanitized"
ASAN_OPTIONS=detect_leaks=0 "$out/sanitized"
echo 'PASS retained API, entropy failures, ASan/UBSan retained test'
