#!/bin/sh
set -eu
OMP_NUM_THREADS=2 python3 rev5/verify.py opt5/test.so rev5/simple.so
cc -O1 -g -march=native -fopenmp -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -Wno-deprecated-declarations opt5/reader.c opt5/fcr029r5.c opt5/verify_reader.c -lcrypto -o opt5/check
ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0 opt5/check
