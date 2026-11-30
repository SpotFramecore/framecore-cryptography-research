#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
d=gen29-r5-opt7
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
sh gen29-r5-opt6/build.sh aesni "$out/base"
for b in "${@:-aesni}"; do
    sh "$d/build.sh" "$b" "$out/$b"
    python3 opt2/check.py "$out/$b/test.so"
    python3 gen29-r5-opt6/compare.py "$out/$b/test.so" "$out/base/test.so"
    python3 gen29-r5-opt5/test_batch.py "$out/$b/test.so"
    cc -Iopt2 -Iopt5 opt2/test_retained.c "$out/$b/reader.so" -o "$out/ret"
    "$out/ret"
    cc -Wl,--export-dynamic -Igen29-r5-opt5 -Iopt5 "$d/random-test.c" "$out/$b/reader.so" -o "$out/entropy"
    "$out/entropy"
    sh "$d/build.sh" "$b" "$out/raw" syscall
    cc -Igen29-r5-opt5 -Iopt5 gen29-r5-opt5/test_entropy.c "$out/raw/reader.so" -o "$out/entropy-raw"
    "$out/entropy-raw"
    echo "PASS $b reader lifetime, partial and failed libc entropy reads, raw syscall denial"
done
if [ -f "$out/aesni/test.so" ] && [ -f "$out/vaes256/test.so" ]; then
    python3 "$d/large-check.py" "$out/base/test.so" "$out/aesni/test.so" "$out/vaes256/test.so"
fi
