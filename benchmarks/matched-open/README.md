# Matched authenticated opening on one logical CPU

FCR-029, Generation 29, Revision 5, Optimization 1. This follow-up measures the published implementation with an additional OpenSSL EVP AES-256-GCM control. The comparison measures successful opens of valid warm records with empty AAD and prepared 256-bit keys. FCR uses its committing format with an 80-byte overhead. AES-GCM uses a 96-bit nonce and a 16-byte tag.

| Body | Output contract | FCR (ms) | AES-GCM (ms) | FCR throughput / AES throughput |
|---|---|---:|---:|---:|
| 4 MiB | Verified view | 0.320 | 0.412 | 1.289 |
| 4 MiB | Verified view plus copy | 0.429 | 0.513 | 1.196 |
| 16 MiB | Verified view | 1.314 | 1.690 | 1.286 |
| 16 MiB | Verified view plus copy | 2.172 | 2.585 | 1.190 |

In each configuration FCR had a shorter process median in all five paired comparisons. The copy reduced the relative throughput advantage on this host. The measurements concern the complete calls tested here. The copy contract evaluates a specific implementation strategy: each reader copies verified bytes to a preallocated caller buffer. It does not measure native strict r5_open or establish the fastest possible persistent-output implementation for either scheme.

## Reproduce

From the repository root on Linux x86-64 with the instruction set required by opt5:

```sh
sh benchmarks/matched-open/run.sh
```

The script selects the lowest logical CPU allowed by process affinity. Supply a logical CPU ID as an optional argument. It checks the CPU flags, builds the published reader with GCC-compatible flags, and writes to a new run directory under benchmarks/matched-open. The run requires a C compiler with OpenMP, OpenSSL development headers and libcrypto, taskset, the openssl command and Python 3.

## Method

For each size, five separate processes use fresh keys and warm up all four variants. Each process uses the same generated plaintext in both engines. Each engine repeatedly opens its own valid ciphertext. Both readers reuse private buffers and return a pointer only after verification. The lifetime ends on the next call to that reader. In copy mode both perform memcpy after verification inside the timed loop. Setup, allocation, sealing and plaintext comparison are outside the timed loop. Scratch space is reused across opens. The runner pins the process and limits OpenMP to one thread.

Every retained timing covers 128 MiB of payload (32 opens at 4 MiB or 8 opens at 16 MiB). One warm-up round precedes eight retained rounds. Position rotates over four variants. Each round checks the recovered plaintext. Before timing, the harness checks rejection of a modified tag, null result on failure, preservation of the caller copy across rejection and successful reuse after rejection. No failure timings are reported.

The summary takes each process median and then the median across five processes. The ratio divides AES time by FCR time. Raw elapsed times, repetitions and ordering are in [raw.csv](epyc-9v74/raw.csv), environment in [host.txt](epyc-9v74/host.txt) and unrounded-to-milliseconds results in [summary.csv](epyc-9v74/summary.csv). The CPU is an AMD EPYC 9V74 with OpenSSL 3.5.9. Host contention, cache behavior and CPU frequency can differ between runs. Results do not measure other hardware, cold data, encryption speed or security strength.

To recalculate the supplied results:

```sh
python3 benchmarks/matched-open/summary.py benchmarks/matched-open/epyc-9v74/raw.csv
```
