#!/bin/sh
set -eu
for i in 1 2 3 4 5; do
 OMP_NUM_THREADS=1 taskset -c "${1:-2}" opt5/bench > opt5/runs/t1-$i.csv
 OMP_NUM_THREADS=2 OMP_PLACES="{${1:-2}},{${2:-3}}" OMP_PROC_BIND=true opt5/bench budget > opt5/runs/budget-$i.csv
 OMP_NUM_THREADS=1 taskset -c "${1:-2}" opt5/bench aad > opt5/runs/aad-$i.csv
done
python3 opt5/summary.py > opt5/summary.csv
