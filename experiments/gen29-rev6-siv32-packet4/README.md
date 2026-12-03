# FCR-029 · Generation 29 · Revision 6 · SIV32 Packet 4

Packet 4 reduces scratch memory traffic with the existing eight-record interface. For a transcript up to 2048 bytes with a header and AAD of at most 64 bytes, the keyed BLAKE3 kernel reads complete interior blocks from the original message or the private decryption buffer. The implementation assembles the first and final blocks separately and preserves BLAKE3 chunk boundaries and parent hashing. Longer inputs and longer headers use the Packet 3 transcript processing rules. Opening accumulates tag differences across all eight lanes before deciding whether to transfer the verified buffer. See the [ownership contract](../gen29-rev6-siv32-packet3/README.md).

## Measured scope

Single logical CPU, AMD EPYC 9V74, GCC 14.2, OpenSSL 3.5.9, 16 bytes of associated data and eight ready warm records of the same size. Two series each used eight fresh processes per build. The order of the builds alternates and reverses between series. Each process runs one discarded and four retained rounds per cell, with 1024 batches per round. Each seal uses a fresh counter value per lane. Opening repeatedly processes a valid record already in memory. All engines verify before publishing the output buffer. Controls use eight ordinary library calls per batch with prepared OpenSSL contexts and normal libaegis runtime dispatch. Each engine writes its nonce directly to its native storage. libaegis selected its AVX-512VL implementation on the measured host. The benchmark gives batch throughput per record. Queueing, isolated request latency, cold records, bulk sizes, ARM and software-only performance are outside these measurements.

The historical Packet 3 source was rebuilt against the same libraries and harness. The table in [summary.csv](results/summary.csv) gives median process times and the median of eight paired percentage reductions. They are distinct statistics. Positive reductions mean lower elapsed time. All 24 primary cells improved in each series. Some individual pairs favored Packet 3. The controls compare complete implementations with different wire formats and authentication properties.

## Reproduce

On Linux x86-64 use GCC, binutils, patch, Python 3, OpenSSL 3 development files, git and util-linux. The runner checks CPU features and pinned source versions. From the repository root run

```sh
git clone https://github.com/BLAKE3-team/BLAKE3.git /tmp/fcr-p4-blake3
git -C /tmp/fcr-p4-blake3 checkout df610ddc3b93841ffc59a87e3da659a15910eb46
git clone https://github.com/jedisct1/libaegis.git /tmp/fcr-p4-aegis
git -C /tmp/fcr-p4-aegis checkout bf8f2dd6bff54b2293ee3afb934ce903932f1be5
sh experiments/gen29-rev6-siv32-packet4/run.sh /tmp/fcr-p4-blake3 /tmp/fcr-p4-aegis
python3 experiments/gen29-rev6-siv32-packet4/summary.py
```

The runner prints the new results directory. Pass that directory to summary.py to summarize your own run. The default summarizes the supplied raw data. The runner checks the AEGIS vector, FCR byte equivalence and authenticated opening over payload lengths 0–2048, retained output and scratch wiping. Additional tests cover all 49 supported AAD lengths at 18 boundary and benchmark sizes, corrupting each lane. The final code and hash kernel also run under ASan and UBSan. Shared dependencies are built separately.

The supplementary study-pipe.csv and study-new.csv compare the earlier unpublished fused-open prototype with this candidate in a separate eight-process series. The primary comparisons only require the Packet 3 and Packet 4 sources in this repository.

The parts.c compression code adapts the pinned BLAKE3 AVX2 backend and the Packet 3 rotations. The upstream CC0 license option and text are supplied in [Packet 2](../gen29-rev6-siv32-packet2/BLAKE3-LICENSE-CC0.txt). This experiment changes the implementation and provides no additional cryptographic security bound.
