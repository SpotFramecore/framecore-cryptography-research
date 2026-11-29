#!/bin/sh
set -eu
flags="-O3 -fPIC -shared -pthread -fopenmp -mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi -mvaes -mpclmul -mvpclmulqdq -maes -Wno-deprecated-declarations"
cc $flags opt4/fcr029r4.c -lcrypto -o opt4/r4.so
cc $flags -DR4_TEST_API opt4/fcr029r4.c -lcrypto -o opt4/test.so
