# FCR-029 · Generation 29 · Revision 6 · SIV32 Packet 2

Research pre-release for sealing eight ready, equal-length records on Linux x86-64 with VAES-512 and VBMI. The entry uses the same bounds, disjoint-buffer contract and wire format as Packet 1. This separately built experiment requires the listed CPU features; use Packet 1 for the VAES-256 path. Opening uses the existing Rev6 verifier.

Eight independent E16 states share a round key in a ZMM round. The P loop advances eight records through the same block position. The crossing round reuses the established Opt1 byte permutations. Each 512-bit body state spans four 128-bit AES lanes. Full-block masks are advanced with vector shifts and XOR. The partial BLAKE3 block uses an eight-input AVX2 kernel adapted at build time from pinned upstream C. The patch adapts the final block length, drops prefetch and exports a private fixture entry. The BLAKE3 upstream CC0 license option and text accompany the patch. Permutation tables originate in opt5/fcr029r5.c. No protocol parameters changed.

## Measurements

Nanoseconds per record, median of five process medians, five measured rounds per process, two series. One AMD EPYC 9V74 guest logical CPU, prepared keys, warm messages, 16 bytes AAD, 8 ready inputs, empty queueing delay. OpenSSL 3.5.9 and libaegis use eight single-record calls, with native dispatch allowed. Both FCR packet implementations use a batch call. Opt7 is the VAES-256 batch control. These figures measure amortized seal throughput. They do not measure single-record latency, authenticated open or MiB workloads. series files retain every round. The column SIV32-packet8 in each summary denotes the implementation named in its filename. The single-record SIV32 and Opt7 entries can also be found there. The RFC 8452 control uses the explicit key/context reinitialization described in Packet 1.

| Bytes | Packet 1 | Packet 2 | Opt7 | AES-256-GCM | AEGIS-256X4 |
|---:|---:|---:|---:|---:|---:|
| 32 | 140.0–147.3 | 82.2–86.0 | 288.3–295.3 | 104.0–119.2 | 60.2–60.6 |
| 64 | 183.7–191.2 | 89.8–92.7 | 335.9–344.5 | 108.8–110.8 | 53.5–53.7 |
| 128 | 207.3–211.4 | 125.4–125.6 | 385.1–392.3 | 112.4–113.2 | 55.1–55.5 |
| 256 | 281.6–284.0 | 189.2–191.8 | 451.8–455.3 | 125.7–127.2 | 59.1–59.2 |
| 512 | 394.9–404.5 | 320.6–327.0 | 628.3–632.7 | 187.4–187.6 | 66.9–67.4 |
| 972 | 649.1–652.8 | 575.3–590.7 | 979.0–987.5 | 241.6–242.8 | 85.6–90.4 |
| 1200 | 764.5–781.6 | 577.7–631.7 | 712.3–739.0 | 257.9–263.3 | 94.3–97.3 |
| 1500 | 886.0–886.6 | 723.4–724.2 | 812.3–833.5 | 294.7–298.6 | 102.3–105.7 |

The first trial retained scalar setup for block masks and the original hash finalization (results/first-trial.csv). The final build changes both. Comparing Packet 1 and Packet 2 measures their combined effect. Performance counter access was unavailable (see pmu.c and results/pmu.txt), so no IPC, port utilization or clock-frequency measurement is reported.

## Reproduce

Use the pinned BLAKE3 1.8.2 and libaegis checkouts from the Packet 1 instructions, GCC, GNU patch, OpenSSL development files, Python and taskset. Execute from the repository root:

    sh experiments/gen29-rev6-siv32-packet2/run.sh /absolute/path/BLAKE3 /absolute/path/libaegis
    sh experiments/gen29-rev6-siv32-packet2/verify.sh /temporary/output/from/run /absolute/path/BLAKE3
    python3 experiments/gen29-rev6-siv32-packet2/activity.py

The third command requires SciPy with milp. Run the first command again for another independent series. A new temporary directory receives the raw data. Both controls and both FCR builds are checked before timing. The second command runs ASan/UBSan and the timing smoke test. See [security scope and model](SECURITY.md).
