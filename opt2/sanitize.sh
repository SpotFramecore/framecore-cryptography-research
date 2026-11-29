#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ "$(uname -s)" = Darwin ] && command -v brew >/dev/null; then
    export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
fi
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -Wno-deprecated-declarations -Iopt5 -Iopt2 opt2/test_retained.c opt2/retained.c opt5/reader.c opt2/portable.c $(pkg-config --cflags --libs libcrypto) -o "$out/test"
"$out/test"
echo 'PASS scalar retained test under ASan and UBSan'
