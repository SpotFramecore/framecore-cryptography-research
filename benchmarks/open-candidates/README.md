# AVX-512 exploratory open experiments

In a disposable checkout, apply wide.patch with git apply and run sh benchmarks/open-candidates/run-candidates.sh. The experimental code is opt-in at compile time. The script prints the temporary result directory. Column order in the headerless CSV files is process, bytes, retained round, implementation (2 = Opt3 control, 3 = experimental configuration), repetitions and elapsed ns. Five processes, seven retained rounds per size, alternating engine order. See gen29-r5-opt4/results/avx-candidates for the preserved observations.
