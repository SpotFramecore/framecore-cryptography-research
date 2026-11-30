Generation 29 Revision 5 Optimization 7 adds a VAES-256 backend for Linux x86-64 and an updated AES-NI implementation. Both produce the existing Revision 5 wire format.

On one AMD EPYC 9V74 logical CPU, two series measured 1.90–1.96× Opt6 AES-NI throughput for 16 MiB seal and 2.08–2.13× for strict open using VAES-256. With verified-buffer exchange at 16 MiB, FCR took 5.03 ms versus 3.87 ms for OpenSSL AES-256-GCM. In a separate comparison FCR took 5.02 ms versus 1.48 ms for AEGIS-256X4.

The release includes short-record comparisons with CTX and with the separate Revision 5 context field, the benchmark sources and raw observations. Results are specific to the measured host and workloads. Repeating the external nonce and salt under one key remains unsafe. Independent performance replication and cryptographic review are welcome.

[Build and reproduce Opt7](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r5-opt7-rc1/gen29-r5-opt7) · [Commitment benchmarks](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r5-opt7-rc1/experiments/gen29-commitment-controls)
