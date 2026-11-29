# FCR — Framecore Cryptography Research

Developed by SPOTFRAMECORE since the first version. This repository opens the public series with **FCR-029 · Generation 29 · Revision 5 · Optimization 1**. The version label identifies the code and measurements discussed in the accompanying paper.

Research implementation of an experimental authenticated record format. The release compares authenticated opening into caller storage with publishing a borrowed view from a reusable private buffer. Independent analysis of E16 and P is welcome. Production suitability has not been established.

[Paper (PDF)](paper/FCR029-paper.pdf) · [Manuscript source](paper/manuscript.md) · [Wire format](rev5/SPEC.md) · [Security assumptions](rev5/SECURITY.md) · [Measurements](opt5/summary.csv) · [Reader API](opt5/reader.h)

## Reproduce

Use Linux x86-64 on hardware supporting the AVX-512, VBMI, VAES, carry-less multiply and SHA instructions in opt5/build.sh. The C code has no general-purpose CPU dispatch. A Debian/Ubuntu build environment needs gcc, libc development headers, libssl-dev, OpenMP, binutils, util-linux and Python 3. The historical run used GCC 14.2 and OpenSSL 3.5.9.

```sh
sh opt4/build.sh
sh rev5/build.sh
sh opt5/build.sh
sh opt5/check.sh
python3 opt5/summary.py | diff - opt5/summary.csv
```

Run from the repository root. Compare against reproduction.txt. For new timings, work in a fresh checkout; opt5/run.sh overwrites opt5/runs and opt5/summary.csv. Select two allowed logical CPUs on distinct cores, check their topology, and substitute their IDs for 2 and 3:

```sh
taskset -pc $$
lscpu -e=CPU,CORE,SOCKET
sh opt5/run.sh 2 3
```

Source CSV series t1 and budget measure opens with empty AAD. In the aad series the CSV byte count is the associated-data length; message length is always 256 bytes. Five processes, five retained timing rounds per configuration.

The Python reference and KAT are in rev5/. Its dependency modules are in rev4/ and fcr029/. opt4/ contains the earlier compatibility build. opt5/ contains the candidate library, benchmark, tests and measurements. A reader belongs to one consumer; every previous view expires at the next call. For caller-owned persistent output use r5_open.

## License and citation

MIT applies to the original code, data files and accompanying documentation including the manuscript. External dependencies retain their respective licenses. See LICENSE and CITATION.cff. The paper source and rebuild command are under paper/ (Pandoc, python-docx, ReportLab, DejaVu fonts).

## Follow-up experiment

[Matched authenticated opening at 4 and 16 MiB](benchmarks/matched-open/README.md) compares the FCR reader and OpenSSL AES-256-GCM with the same output lifetime, including an explicit copy for applications that retain plaintext. The follow-up includes its own raw data and runner.

The [updated preprint](paper/FCR029-paper.pdf) reports the matched results in Table 4. [Independent review requests](paper/independent-review.md) cover replication on a second CPU and review of the E16 and P assumptions.

[Read the preprint on Zenodo](https://zenodo.org/records/24662170)

[Research history — from early prototypes to FCR-029](HISTORY.md)