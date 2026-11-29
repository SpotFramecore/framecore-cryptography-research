#!/bin/sh
# Builds FCR-029 Rev5 (candidate). Run from the package root: sh rev5/build.sh
set -eu
SIMD="-mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx512vbmi -mvaes -mvpclmulqdq -mpclmul -maes -msha"
FLAGS="-O3 -Wall -Wextra -Wno-deprecated-declarations $SIMD -shared -fPIC -pthread -fopenmp"
O=rev5
cc $FLAGS $O/fcr029r5.c -lcrypto -o $O/r5.so                              # release: no caller-chosen salt
cc $FLAGS -DR5_TEST_API $O/fcr029r5.c -lcrypto -o $O/test.so              # the same code with r5_test_seal
cc $FLAGS -DR5_TEST_API -DR5_SIMPLE $O/fcr029r5.c -lcrypto -o $O/simple.so
# the same format with three carry-less multiplications per block in the long loops; which one is faster
# depends on the processor: R5_LIB=rev5/r5k.so sh rev5/run.sh measures it in place of rev5/r5.so
cc $FLAGS -DR5_KARATSUBA $O/fcr029r5.c -lcrypto -o $O/r5k.so
cc $FLAGS -DR5_KARATSUBA -DR5_TEST_API $O/fcr029r5.c -lcrypto -o $O/testk.so
