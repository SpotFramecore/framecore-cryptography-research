# FCR-029 · Generation 29 · Revision 5 · Optimization 4 (candidate)

Hardware POLYVAL on AES-NI Linux x86-64 with PCLMULQDQ. See [experimental results and limitations](gen29-r5-opt4/README.md).

# FCR-029 · Generation 29 · Revision 5 · Optimization 3 (candidate)

Per-record OS salt generation. See [scope, correctness and performance](opt3/README.md).

# FCR-029 · Generation 29 · Revision 5 · Optimization 2

Adds a verified retained-result API and native fallback implementations compatible with Revision 5. On one AMD EPYC 9V74, retained-output exchange reduced FCR median opening time by 24–25% at 4 MiB and about 43% at 16 MiB compared with copying a verified view. Two five-process series, with equivalent AES-256-GCM controls, are included. Linux scalar, AES-NI and AVX-512 paths passed the supplied correctness checks. Native Apple Silicon validation is pending. The published Opt1 preprint remains the reference for the earlier benchmark. See [the Opt2 experimental report](opt2/README.md) for commands, raw data and security limitations.

# FCR-029 · Generation 29 · Revision 5 · Optimization 1

First public research snapshot. Includes the executable specification, known-answer vectors, original and optimized Rev5 implementations, raw benchmark rounds and a technical manuscript. Wire format is compatible with Rev5. The reader returns a borrowed view only after successful authentication.

On one AMD EPYC 9V74 logical CPU, the median time for a warm 16 MiB open was 1.427 ms for the reader, 1.692 ms for strict Rev5, and 1.794 ms for OpenSSL EVP AES-256-GCM. See the paper for ownership requirements, slower configurations and limitations. Independent implementations, replication on other CPUs and review of the E16/P assumptions are welcome.
