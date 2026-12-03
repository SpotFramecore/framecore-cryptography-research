# FCR — Framecore Cryptography Research

Framecore Cryptography Research (FCR) is an experimental authenticated-encryption project developed by **SPOTFRAMECORE** since the first version.

**Current research candidate: FCR-029 · Generation 29 · Revision 5 · Optimization 7 (RC1).**
**Published preprint: FCR-029 · Generation 29 · Revision 5 · Optimization 1.**

Optimization 7 adds a Linux x86-64 VAES-256 backend and updates the AES-NI path. On one AMD EPYC 9V74, the VAES-256 backend delivered 1.90–1.96× Opt6 AES-NI throughput for 16 MiB seal and 2.08–2.13× for strict open. Short-record results depend on the comparison and output format.

## Generation 29 · Revision 6 · SIV32 Packet 4

Packet 4 speeds up both sealing and verified opening for batches of eight ready records. On one AMD EPYC 9V74 logical CPU it reduced the 1500-byte seal-and-open time by 21–22% against a fresh Packet 3 build. At 256 bytes the full cycle was within 2% of the tested OpenSSL AES-256-GCM implementation. AEGIS-256X4 was faster on the full cycle at all eight measured sizes.

[Implementation, reproduction and results](experiments/gen29-rev6-siv32-packet4/README.md)

## Generation 29 · Revision 6 · SIV32 Packet 3

Packet 3 adds verified eight-record opening by buffer exchange and a faster BLAKE3 kernel for sealing and opening. On one AMD EPYC 9V74 core, 1500-byte records took 638–648 ns per record to open. With eight records ready, FCR completed sealing and verified opening in less time per record than the tested OpenSSL AES-256-GCM implementation at 32 and 64 bytes in both series. The OpenSSL benchmark processed each record individually. AEGIS-256X4 had the lowest seal-and-open time at every tested record size.

[Build, method and results](experiments/gen29-rev6-siv32-packet3/README.md) · [Full-round activity model](experiments/gen29-rev6-siv32-packet3/MODEL.md)

**Tried FCR?** I’d like to hear which version you tested, which CPU you used, and what you found. A few lines in a [GitHub issue](https://github.com/SpotFramecore/framecore-cryptography-research/issues) or an email to [support@spotframecore.com](mailto:support@spotframecore.com) are enough. Results where another implementation was faster are welcome too.

## Generation 29 · Revision 6 · SIV32 Packet 2

Packet 2 adds an eight-record VAES-512 seal implementation compatible with the Packet 1 wire format. On one AMD EPYC 9V74 logical CPU, the batch took 82–86 ns per 32-byte record and 90–93 ns per 64-byte record with 16 bytes of associated data. OpenSSL AES-256-GCM took 104–119 ns and 109–111 ns respectively. AEGIS-256X4 was faster at every measured size. Independent cryptographic review remains open.

[Method, raw observations and build instructions](experiments/gen29-rev6-siv32-packet2/README.md) · [Security scope](experiments/gen29-rev6-siv32-packet2/SECURITY.md)


## Generation 29 · Revision 6 · SIV32 Packet 1

SIV32 Packet 1 is an experimental Revision 6 implementation for sealing eight ready records of equal length. Revision 5 Opt7 remains the main software candidate.

On one AMD EPYC 9V74 logical CPU with VAES-256 and 16 bytes of associated data, sealing eight 32-byte records took 143–146 ns per record, compared with 270–284 ns for Revision 5 Opt7 and 133–136 ns for OpenSSL AES-256-GCM. Opt7 was faster at 1200 and 1500 bytes. These timings exclude the time spent waiting for eight records to arrive.

In the same 32-byte benchmark, AEGIS-256X4 took 106–109 ns per record. Nonce-misuse resistance and key commitment for the complete Revision 6 construction remain open to independent analysis.

[Packet implementation, reproduction instructions and raw measurements](experiments/gen29-rev6-siv32-packet/README.md) · [Revision 6 design and security assumptions](experiments/gen29-rev6-siv32/README.md)


## Generation 29 · Revision 5

[Opt7 build, tests and timings](gen29-r5-opt7/README.md) · [Key-commitment benchmark and raw data](experiments/gen29-commitment-controls/README.md)

[Optimization 6 implementation, tests and benchmark results](gen29-r5-opt6/README.md)

Optimization 5 accelerates the existing AES-NI backend and provides an optional API for sealing up to eight equal-length records together. [Build instructions, limitations and performance comparisons](gen29-r5-opt5/README.md).

Optimization 4 accelerates POLYVAL on x86-64 AES-NI systems with PCLMULQDQ. On one EPYC with this backend forced, 16 MiB committing seal and strict open were 7.63x and 6.88x faster than Opt3 on the same backend. The default AVX-512 path is measured separately against OpenSSL AES-256-GCM and AEGIS-256X4. [Build, methodology and raw data](gen29-r5-opt4/README.md).

Optimization 3 draws each salt directly from the operating system, removing the process salt pool from the fast backend. Short seals cost more on the measured Linux host. Build and test with `sh opt3/check.sh`. [Scope, limitations and measurements](opt3/README.md).

Optimization 2 keeps the Revision 5 wire format and adds a way for applications to retain authenticated plaintext without copying an entire record. It also adds native implementations for systems without the full AVX-512 feature set required by the original benchmark.

[Opt2 report and results](opt2/README.md) · [Preprint on Zenodo](https://zenodo.org/records/24662170) · [Paper (PDF)](paper/FCR029-paper.pdf) · [Research history from the first prototypes](HISTORY.md)

## What improved in Optimization 2?

The Opt1 reader returns a borrowed view that expires on the next call to that reader. An application that needs to keep the plaintext can copy it into its own buffer. Opt2 adds `r5_open_retained`, which transfers the verified buffer to a result object. The application can keep that result while opening another record. If a replacement record fails authentication, the previous result remains available.

On one AMD EPYC 9V74 logical CPU, two benchmark series measured the following median times per record. Each column covers the same two series. Both FCR and OpenSSL AES-256-GCM authenticated the record before making the plaintext available to the caller.

| Record size | FCR retaining output by copy | FCR retaining output by buffer exchange | AES-256-GCM retaining output by buffer exchange |
|---|---:|---:|---:|
| 4 MiB | 0.424–0.439 ms | 0.320–0.333 ms | 0.412–0.424 ms |
| 16 MiB | 2.323–2.360 ms | 1.328–1.349 ms | 1.654–1.661 ms |

Buffer exchange reduced FCR opening time by **24–25% at 4 MiB** and **about 43% at 16 MiB** relative to the explicit-copy path. With both implementations using buffer exchange, FCR achieved **1.27–1.29× the throughput of AES-256-GCM at 4 MiB** and **1.23–1.25× at 16 MiB**.

These measurements cover single-threaded opening of warm records with empty associated data, prepared keys and OpenSSL 3.5.9. Applications that require plaintext at a predetermined address still need to copy it. The Opt1 preprint also reports configurations in which AES-GCM was faster, including 256-byte records and the two-worker 16 MiB median.

[Benchmark method and full results](opt2/README.md) · [Raw data, series 1](opt2/results/series-1/raw.csv) · [Raw data, series 2](opt2/results/series-2/raw.csv) · [Retained-result API](opt2/retained.h) · [Usage example](opt2/test_retained.c)

### Comparison with AEGIS-256X4

On one AMD EPYC 9V74 logical CPU, AEGIS-256X4 was faster than FCR-029 Generation 29, Revision 5, Optimization 2 in all four authenticated-opening comparisons.

| Record size | AEGIS-256X4 throughput relative to FCR, buffer exchange | AEGIS-256X4 throughput relative to FCR, explicit copy |
|---|---:|---:|
| 4 MiB | 2.21× | 1.75× |
| 16 MiB | 1.34× | 1.19× |

Both implementations verified each record before releasing plaintext. The measurements used one thread, warm records and empty associated data.

[Benchmark method, source code and raw measurements](benchmarks/aegis-open/README.md)

## Build and check Optimization 2

Run all commands from the repository root. For the native correctness checks, use a 64-bit system with a C compiler, Python 3, `pkg-config` and OpenSSL 3 development headers. The fast Linux AVX-512 build also requires GCC with OpenMP support.

```sh
sh opt2/check.sh
```

The script prints the selected backend, builds it, checks the published records byte for byte and tests the retained-result API. On Linux x86-64 it selects AVX-512, AES-NI or scalar according to the available CPU features. All three builds passed on the Linux test host. The AES-NI and scalar paths were explicitly selected on that host for verification.

On Apple Silicon, install the Xcode Command Line Tools and the Homebrew dependencies, then run:

```sh
brew install openssl@3 pkg-config
sh opt2/check.sh
sh opt2/sanitize.sh
```

The expected backend on Apple Silicon is `arm-aes`. Native macOS validation is pending. The earlier independent check on Apple M4 Max exercised the Opt1 Python reference.

To collect local timings for native `seal` and strict `open` at 256 B, 4 KiB and 64 KiB:

```sh
python3 opt2/local_timing.py > local-timings.csv
```

To reproduce the **4 and 16 MiB comparison with AES-256-GCM**, use a compatible AVX-512 Linux host:

```sh
sh opt2/run.sh
```

Each run writes to a new directory under `opt2/`. To recompute a published summary directly from its raw timings:

```sh
python3 opt2/summary.py opt2/results/series-1/raw.csv
```

## Published preprint and Optimization 1

The public series opened with **FCR-029 · Generation 29 · Revision 5 · Optimization 1**. The preprint describes that version. Table 4 compares FCR and OpenSSL AES-256-GCM with matched output lifetimes, including an explicit copy when the caller retains plaintext. The buffer-exchange measurements introduced in Opt2 are documented separately in the Opt2 report.

[Preprint on Zenodo](https://zenodo.org/records/24662170) · [PDF](paper/FCR029-paper.pdf) · [Manuscript source](paper/manuscript.md) · [Table 4 benchmark and runner](benchmarks/matched-open/README.md) · [Opt1 measurements](opt5/summary.csv)

### Reproduce the original Opt1 checks

Use Linux x86-64 with the CPU features listed in `opt5/build.sh`, including the required AVX-512, VBMI, VAES, carry-less multiply and SHA instructions. The historical build used GCC 14.2 and OpenSSL 3.5.9. On Debian or Ubuntu, the build environment also needs libc development headers, `libssl-dev`, OpenMP, binutils, util-linux and Python 3.

```sh
sh opt4/build.sh
sh rev5/build.sh
sh opt5/build.sh
sh opt5/check.sh
python3 opt5/summary.py | diff - opt5/summary.csv
```

Compare the check output with [reproduction.txt](reproduction.txt). To collect new Opt1 timings, use a fresh checkout: `opt5/run.sh` overwrites `opt5/runs` and `opt5/summary.csv`. Select two allowed logical CPUs on distinct physical cores and substitute their IDs for `2` and `3`:

```sh
taskset -pc $$
lscpu -e=CPU,CORE,SOCKET
sh opt5/run.sh 2 3
```

The original `t1` and `budget` series measure opening with empty associated data. In the `aad` series, the CSV byte count denotes the associated-data length; the message is always 256 bytes. Each configuration uses five processes and five retained timing rounds per process.

## Wire format and security

Revision 5 uses the experimental E16 and P permutations. Its ordinary authentication tag is 16 bytes. The committing format adds a separate 32-byte value that binds the key, external nonce and associated data. Reusing that context produces the same visible commitment.

The independent Opt1 report found that reusing **both the external nonce and the salt under the same key** allowed fresh forgeries in both record formats. Opt2 preserves the Revision 5 format and this limitation. Production seal entry points generate the salt internally. Independent analysis of the complete E16 and P constructions remains open, and production suitability has not been established.

[Wire format](rev5/SPEC.md) · [Security assumptions](rev5/SECURITY.md) · [Independent review requests](paper/independent-review.md)

## Repository guide

| Path | Contents |
|---|---|
| `opt2/` | Optimization 2 backends, retained-result API, tests, benchmark runner and raw measurements |
| `opt5/` | Original Optimization 1 implementation, borrowed-view reader, tests and historical timings |
| `rev5/` | Revision 5 specification, Python reference, known-answer vectors and security assumptions |
| `opt4/`, `rev4/`, `fcr029/` | Earlier compatibility implementation and modules used by the reference |
| `benchmarks/matched-open/` | Matched-output benchmark reported in Table 4 of the Opt1 preprint |
| `paper/` | Preprint PDF, manuscript source, rebuild instructions and review requests |
| [`HISTORY.md`](HISTORY.md) | Development history from the early prototypes to FCR-029 |

## License and citation

The [MIT License](LICENSE) applies to the original code, data files and accompanying documentation, including the manuscript. External dependencies retain their respective licenses; see [third-party notices](THIRD_PARTY_NOTICES.md).

To cite the software, use [CITATION.cff](CITATION.cff) and identify the release you tested. To cite the published Opt1 measurements, use the [preprint on Zenodo](https://zenodo.org/records/24662170). For the Opt2 buffer-exchange measurements, cite the Opt2 software release and its [experimental report](opt2/README.md).