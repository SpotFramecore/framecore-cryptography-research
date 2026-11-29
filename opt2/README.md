# FCR Generation 29 · Revision 5 · Optimization 2

SPOTFRAMECORE's experimental research software. The Opt1 paper and its measurements are historical artifacts. This note reports the new experiment. The record encoding, E16, P, tag length, salt length and key commitment are the same as in Revision 5. Opt2 provides native builds for more CPUs and an optional retained-plaintext API.

## Correctness and portability

From the project root, on 64-bit Linux install a C compiler, Python 3, pkg-config and OpenSSL 3 development headers. GCC with OpenMP is needed for the accelerated AVX-512 build. On Apple Silicon install the Xcode command line tools and, with Homebrew, openssl@3 and pkg-config. Run:

```sh
sh opt2/check.sh
sh opt2/sanitize.sh
python3 opt2/local_timing.py > local-timings.csv
```

The runner prints its backend. On Linux x86-64 it selects the original fast implementation when the required features are reported, otherwise AES-NI when available, otherwise scalar. On Apple Silicon it selects arm-aes. For arithmetic-only rounds use `sh opt2/check.sh scalar opt2/local-scalar`; pass that directory to local_timing.py. The small benchmark records native seal and strict open at 256 B, 4 KiB and 64 KiB including Python call overhead. It is a local diagnostic, with no AES-GCM control. The optimized POLYVAL and one-pass large-message pipeline remain specific to the original fast backend. The portable implementation verifies the tag before writing plaintext. It draws salts from OpenSSL for each seal.

On the Linux EPYC, scalar, AES-NI and AVX-512 each matched 22 published vectors in both formats and passed valid opens, modified-record rejection, and result-lifetime checks. The two fallback builds were forced on this processor. Both matched the AVX-512 implementation at another 156 key/message/AAD combinations each, up to 65,537-byte messages. Reproduce a differential check with:

```sh
sh opt2/check.sh aesni opt2/local-aesni
sh opt2/check.sh avx512 opt2/local-avx512
python3 opt2/compare.py opt2/local-avx512/test.so opt2/local-aesni/test.so
```

The scalar retained-output regression passed ASan and UBSan on Linux with leak detection disabled due to the traced runner. The historical Opt1 check also passed, including 110 reader size/AAD pairs and 440 rejection checks. Native macOS compilation, sanitizer and execution are pending. The Mac report concerned Opt1.

## Retaining a verified result

See [retained.h](retained.h) and the small [executable example](test_retained.c). Allocate one scratch reader and one result per simultaneously retained record. Call r5_open_retained with the address of the scratch handle. Read r5_result_data after success; it returns a pointer and optionally the length. Further calls using other result objects leave this result alive. A failed replacement preserves its previous value. Successful replacement or freeing the result ends its lifetime. No input may alias a previous view. Synchronization is the caller's responsibility. Resident storage includes a scratch allocation and one per live result, sized to their high-water marks.

Opt2 exchanges reader handles after successful authentication. This supports applications that can consume library-owned allocations. Applications requiring output at a predetermined destination address still incur the copy. Opt1 users could implement reader rotation themselves.

## Matched experiment

One Linux logical CPU, AMD EPYC 9V74, GCC 14.2, OpenSSL 3.5.9. Valid warm committing records, empty AAD, prepared keys, preallocated/reused storage after warm-up, one worker. Copy uses the Opt1 reader plus memcpy. Exchange uses the Opt2 retained API. AES-256-GCM gets the corresponding copy or exchange with authentication before publication. Every mode checks tamper rejection before timing. Each series uses five processes per size; each process retains eight rounds. Each result below is the median of five per-process medians in milliseconds per record. Series are repeat runs on one host.

| Series | MiB | FCR copy | FCR exchange | EVP copy | EVP exchange | FCR/EVP exchange throughput* |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 4 | 0.439207 | 0.333246 | 0.526219 | 0.424459 | 1.274 |
| 2 | 4 | 0.424305 | 0.319753 | 0.513385 | 0.412386 | 1.290 |
| 1 | 16 | 2.360497 | 1.349361 | 2.769217 | 1.654373 | 1.226 |
| 2 | 16 | 2.323127 | 1.327692 | 2.630798 | 1.660828 | 1.251 |

*EVP exchange time divided by FCR exchange time, equivalently FCR throughput divided by EVP throughput. Across the two series exchange reduced FCR time by 24–25% at 4 MiB and approximately 43% at 16 MiB relative to copying retained output. Both engines benefit from the API contract. Broader CPU, concurrency, cold-data, long-AAD and seal performance comparisons remain open.

On compatible Linux run `sh opt2/run.sh` from the project root. Each execution writes a fresh opt2/run-* directory. [Series 1](results/series-1/raw.csv) and [series 2](results/series-2/raw.csv) preserve 640 retained timing rows in total; adjacent files identify the host and derived metrics. Recompute a table with `python3 opt2/summary.py opt2/results/series-1/raw.csv`.

## Independent report and open security questions

The supplied Opt1 report on Apple M4 Max reproduced the Python vectors and the historical timing aggregation. It reported 108 additional boundary round trips, rejection of 2,064 selected bit flips and 136 wrong-context changes. The report also describes accepted fresh forgeries in both formats when the same key, external nonce and salt were reused. Opt2 retains this misuse boundary. Correct operation requires fresh random salts; applications should use unique nonces under each key. Production entry points generate salts internally. Deterministic test-salt entry points are compiled only into test.so. Keep it out of applications. The visible commitment repeats for a repeated key/nonce/AAD context. The 32-byte commitment is separate from the 16-byte authentication tag. Independent analysis of full E16 and masked P, side-channel evaluation and testing on further native hosts remain open.
