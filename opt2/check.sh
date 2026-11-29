#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=${2:-opt2/local}
sh opt2/build.sh "${1:-auto}" "$out"
python3 opt2/check.py "$out/test.so"
cc -Iopt5 -Iopt2 opt2/test_retained.c "$out/reader.so" -o "$out/test-retained"
"$out/test-retained"
echo 'PASS retained result lifetime and rejection'
