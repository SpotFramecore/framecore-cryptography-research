#!/bin/sh
# Builds FCR-029 Rev5 (candidate). Run from the package root: sh rev5/build.sh
set -eu
SIMD="-mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi -mvaes -mvpclmulqdq -mpclmul -maes -msha"
FLAGS="-O3 -Wall -Wextra -Wno-deprecated-declarations $SIMD -shared -fPIC -pthread -fopenmp"
O=opt5
cc $FLAGS opt5/fcr029r5.c opt5/reader.c -lcrypto -o opt5/reader.so
cc $FLAGS -DR5_TEST_API opt5/fcr029r5.c opt5/reader.c -lcrypto -o opt5/test.so
cc -O3 -fopenmp opt5/bench.c opt5/reader.so -lcrypto -ldl -o opt5/bench
