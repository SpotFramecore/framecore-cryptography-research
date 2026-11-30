# FCR-029 · Generation 29 · Revision 5 · Optimization 7 RC1

Generation 29 Revision 5 Optimization 7 adds a VAES-256 backend for Linux x86-64 and an updated AES-NI implementation. Both produce the existing Revision 5 wire format.

On one AMD EPYC 9V74 logical CPU, two series measured 1.90–1.96× Opt6 AES-NI throughput for 16 MiB seal and 2.08–2.13× for strict open using VAES-256. With verified-buffer exchange at 16 MiB, FCR took 5.03 ms versus 3.87 ms for OpenSSL AES-256-GCM. In a separate comparison FCR took 5.02 ms versus 1.48 ms for AEGIS-256X4.

The release includes short-record comparisons with CTX and with the separate Revision 5 context field, the benchmark sources and raw observations. Results are specific to the measured host and workloads. Repeating the external nonce and salt under one key remains unsafe. Independent performance replication and cryptographic review are welcome.

[Build and reproduce Opt7](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r5-opt7-rc1/gen29-r5-opt7) · [Commitment benchmarks](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r5-opt7-rc1/experiments/gen29-commitment-controls)

# FCR-029 · Generation 29 · Revision 5 · Optimization 5 (candidate)

This research release preserves the Revision 5 wire format and adds faster AES-NI processing and an optional short-record batch seal API. On one AMD EPYC 9V74 with AES-NI forced, 16 MiB seal and strict open reached 2.74x and 2.77x Opt4 throughput. On the AVX-512 path, sealing eight already available 256-byte records took 242 ns per record in the first series versus 405 ns for eight Opt4 single calls. AES-GCM and AEGIS-256X4 remained faster for short records in this test.

Batch calls acquire OS salts for at most eight records. A snapshot during an active batch can duplicate multiple in-flight salts. Repeating a nonce and salt under one key remains unsafe. Independent cryptanalysis of E16 and P and native Apple Silicon validation remain open.

[Methods and raw data](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r5-opt5/gen29-r5-opt5)

# FCR-029 · Generation 29 · Revision 5 · Optimization 4 (candidate)

Hardware POLYVAL on AES-NI Linux x86-64 with PCLMULQDQ. See [experimental results and limitations](gen29-r5-opt4/README.md).

# FCR-029 · Generation 29 · Revision 5 · Optimization 3 (candidate)

Per-record OS salt generation. See [scope, correctness and performance](opt3/README.md).

# FCR-029 · Generation 29 · Revision 5 · Optimization 2

Adds a verified retained-result API and native fallback implementations compatible with Revision 5. On one AMD EPYC 9V74, retained-output exchange reduced FCR median opening time by 24–25% at 4 MiB and about 43% at 16 MiB compared with copying a verified view. Two five-process series, with equivalent AES-256-GCM controls, are included. Linux scalar, AES-NI and AVX-512 paths passed the supplied correctness checks. Native Apple Silicon validation is pending. The published Opt1 preprint remains the reference for the earlier benchmark. See [the Opt2 experimental report](opt2/README.md) for commands, raw data and security limitations.

# FCR-029 · Generation 29 · Revision 5 · Optimization 1

First public research snapshot. Includes the executable specification, known-answer vectors, original and optimized Rev5 implementations, raw benchmark rounds and a technical manuscript. Wire format is compatible with Rev5. The reader returns a borrowed view only after successful authentication.

On one AMD EPYC 9V74 logical CPU, the median time for a warm 16 MiB open was 1.427 ms for the reader, 1.692 ms for strict Rev5, and 1.794 ms for OpenSSL EVP AES-256-GCM. See the paper for ownership requirements, slower configurations and limitations. Independent implementations, replication on other CPUs and review of the E16/P assumptions are welcome.
