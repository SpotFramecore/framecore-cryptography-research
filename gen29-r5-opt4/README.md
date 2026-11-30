# FCR-029 · Generation 29 · Revision 5 · Optimization 4

This candidate adds 128-bit carry-less multiplication for POLYVAL in the Linux x86-64 AES-NI backend when the OS advertises pclmulqdq. Selection occurs at build time. Build on the host where the binary will run. On an AES-NI host without that feature the arithmetic fallback remains available. A machine with all required AVX-512 features selects the existing fast backend by default. The Opt3 per-record OS salt, wire format and round counts are retained. No new E16 schedule or message-dependent salt is included.

## Build and reproduce

From the repository root run:

```sh
sh gen29-r5-opt4/check.sh
sh gen29-r5-opt4/check.sh aesni
sh gen29-r5-opt4/run.sh
python3 gen29-r5-opt4/summary.py gen29-r5-opt4/results/raw.csv
```

The second and third commands target Linux x86 with AES-NI. The check script includes a Linux process-local seccomp test which needs permission to install its own filter. For the matched AVX-512 comparisons clone libaegis and select the pinned commit, then run:

```sh
git clone https://github.com/jedisct1/libaegis.git ../libaegis
git -C ../libaegis checkout --detach bf8f2dd6bff54b2293ee3afb934ce903932f1be5
sh gen29-r5-opt4/compare-standards.sh ../libaegis
```

## AES-NI performance and correctness

The EPYC was forced to run both AES-NI backends. One pinned logical CPU, five processes, three retained rounds per process/size/operation, alternating versions in the same process. Timings cover committing seal including OS salt, or strict open into caller storage, warm buffers and empty AAD. See results/summary.csv for all eight rows. At 4 and 16 MiB seal throughput increased 7.52x and 7.63x. Strict open throughput increased 6.41x and 6.88x. Separate hardware validation on a laptop and on ARM remains pending.

OpenSSL and AEGIS comparisons in results/gcm and results/aegis use the default AVX-512 implementation. They measure authenticated opening under copy and exchange with equivalent output lifetime. These are separate paired experiments; cross-series absolute times should not be divided. The published historical results are preserved in their original directories.

The scalar, AES-NI and AVX-512 builds passed the 44 format/vector pairs and retained-result tests. The AES-NI candidate matched the Opt3 AES-NI build and the AVX-512 backend on 156 further combinations each. The new POLYVAL dot operation passed a bitwise differential check for all 16,384 pairs of polynomial basis elements. Multiplication, reduction, and both sides of this comparison are bilinear over GF(2); basis agreement establishes the algebraic identity under the specified instruction semantics. It does not prove the security of the record construction. A retained-result ASan/UBSan test on AES-NI passed with leak detection disabled. The Linux entropy tests cover interrupted and partial reads, zero-length progress, hard failure and refusal to seal when entropy is unavailable. No VM snapshot was restored.

## AVX-512 experiments

Three explored configurations (four stripes per POLYVAL reduction, existing Karatsuba option, both) are documented in benchmarks/open-candidates. Their raw paired timings are in results/avx-candidates. They were not enabled in the candidate. The measurement used one-pass private-buffer opening, valid warm records, and a per-candidate Opt3 control. The observed gains varied across configurations, sizes and baseline runs; no new fast-backend speed claim is made.
