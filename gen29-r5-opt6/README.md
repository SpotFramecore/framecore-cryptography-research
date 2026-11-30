# FCR-029 · Generation 29 · Revision 5 · Optimization 6 candidate

Public research candidate by SPOTFRAMECORE. The candidate accelerates the AES-NI backend on Linux x86-64 with SSSE3 and PCLMUL. Other backends use the Optimization 5 implementations. The public format and API are Revision 5.

## Implementation

E16 now computes the full-block mask only for records with complete blocks and the tail mask only for records with a tail. It always computes the authentication role. The implementation interleaves the required roles by round. Sub-block records bypass full-block mask setup. For larger inputs, mask doubling uses 64-bit words and the implementation clears the initialized portion of the mask increment table. POLYVAL handles full 16-byte inputs directly. From 1 KiB, eight inputs share a reduction with precomputed powers of the per-record hash key. The last partial block retains its original padding rule. These are scheduling and representation changes. The number of rounds in each consumed permutation, salt source, committing and ordinary encodings, and repeated nonce/salt limitations follow Revision 5. Misuse resistance, additional cryptographic strength and independent verification are open.

## Build, check and reproduce

From the root of this snapshot on a compatible Linux x86-64 host:

```sh
sh gen29-r5-opt6/build.sh aesni
sh gen29-r5-opt6/check.sh
sh gen29-r5-opt6/run.sh
```

The first command writes reader.so and test.so under gen29-r5-opt6/local. Explicit aesni selects this candidate on the benchmark hardware. Auto follows the historical priority, selecting the original AVX-512 path on a fully capable host. Timing commands select the first allowed logical CPU and print new output directories. Requirements include GCC, libc and OpenSSL 3 development packages, pkg-config, Python 3 and taskset. The sanitizer check requires the GCC sanitizer runtimes.

For direct comparisons, use libaegis commit bf8f2dd6bff54b2293ee3afb934ce903932f1be5. Supply its absolute checkout path to short.sh; use the final printed directory for bulk.sh.

```sh
sh gen29-r5-opt6/short.sh /absolute/path/to/libaegis
sh gen29-r5-opt6/bulk.sh /absolute/path/to/libaegis /directory/printed/by/short.sh
```

## Measurements

One AMD EPYC 9V74 guest logical CPU, GCC 14.2, OpenSSL 3.5.9. Empty associated data and prepared keys. Median of five process medians. The two single-call series retain three rounds per process per cell. Throughput ratios compare the candidate with Opt5 within each series. The source harness opens a warm record for strict open and uses real OS salt for seal. Both implementations opened each other's output.

| Bytes | Seal throughput ratio (two series) | Strict open throughput ratio (two series) |
|---:|---:|---:|
| 32 | 1.599, 1.681 | 2.222, 2.135 |
| 256 | 1.480, 1.405 | 1.600, 1.619 |
| 4194304 | 1.820, 1.901 | 1.677, 1.650 |
| 16777216 | 1.713, 1.831 | 1.598, 1.678 |

The short standards experiment retains five rounds. OpenSSL was run with OPENSSL_ia32cap=:~0xdc230000 and libaegis with its AVX-512F dispatch test overridden. The AEGIS vector passed under that override. AVX2/VAES below 512 bits remain available to the controls. The CPU physically supports AVX-512. The standards use single-record APIs with eight records ready. FCR includes its 32-byte salt, 16-byte tag and 32-byte commitment. Queueing is excluded.

| Short seal, ns/record, batch of 8 | Opt5 batch | Candidate batch | AES-256-GCM | AEGIS-256X4 |
|---:|---:|---:|---:|---:|
| 32 B | 597.2 | 332.0 | 124.1 | 100.1 |
| 256 B | 869.6 | 569.3 | 166.7 | 107.4 |

The matched large-record runner uses the existing warm-reader benchmarks with 16 MiB of input per timed cell and eight retained rounds. See results/gcm-summary.csv and results/aegis-summary.csv for copy and exchange. At 16 MiB with exchange, median FCR/OpenSSL times were 10.587/4.177 ms. In the separate FCR/AEGIS pair they were 10.362/1.390 ms. Strict open into a fixed caller buffer and exchange of a verified buffer are different contracts.

The results directory contains every retained timing, environment details and checks. iteration-1.csv uses the legacy harness labels 4 = Opt5, 5 = first candidate. Apply reconstruct-iteration-1.patch to the candidate in a separate copy to reconstruct that first trial. The final series use 5 = Opt5 and 6 = final candidate. Differences between iterations include mask setup and cleanup; no individual component was isolated by profiling. Files from earlier generations, the preprint, and the Opt5 interleave experiment remain historical records.
