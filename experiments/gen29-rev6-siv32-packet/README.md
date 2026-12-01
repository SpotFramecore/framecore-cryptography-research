# FCR-029 · Generation 29 · Revision 6 · SIV32 packet experiment 1

Private research build based on the Rev5 Opt7 RC1 release tree and the existing private Rev6-SIV32 wire experiment. Start here for the packet results. The repository root README describes Rev5. The public Rev5 code, format and archived observations are preserved. No public release is proposed.

## Change and scope

Eight ready records of equal message length and equal AAD length share one prepared key. Each record has its own nonce, AAD, synthetic field and output. The checked internal packet_seal8 entry in packet.c accepts contiguous buffers, messages of 0 through 2048 bytes, AAD of 0 through 48 bytes and exactly eight 12-byte nonces. The timing includes its bounds checks. No waiting time to accumulate eight records is measured. This is a private Linux/x86-64 VAES-256 fixture requiring a pinned BLAKE3 internal API. The single-record open path is the original Rev6 private-buffer verifier.

The transcript matches the parent prototype byte for byte. The code processes equal-position full BLAKE3 blocks across records. For transcripts over one chunk it uses the standard BLAKE3 two-child tree and processes all eight parent blocks together. Transcripts beyond two chunks take the reference path. Only the required portion of each temporary transcript is filled and wiped. The body uses the original Opt7 permutations. This version performs no per-record RNG call. Rev6 already had that property. Identical key, nonce, AAD and plaintext give identical wire bytes.

## Results and limitations

results/alt-summary.csv and results/repeat-summary.csv contain the two series for the final code. Each value is nanoseconds per sealed record. The matching raw data is alt.csv and repeat.csv. series1/series2 measured the earlier version with scalar parent finalization. one-chunk.csv and two-chunk.csv are development runs of the internal digest/body path. They omit the checked entry cost. The final control harness times the checked call. It uses 8 ready warm records, 16 bytes of AAD, one pinned logical CPU, prepared keys, rotating order, five processes and five retained rounds per cell. Each round seals 4096 records per engine. Outside the timer it verifies and compares the plaintext of every lane in the last batch. Opt7 uses its native eight-record API. OpenSSL and libaegis use eight single-record calls. These implementations offer different security properties and carry different wire overhead. The benchmark excludes transport scheduling and describes throughput amortized per record.

The OpenSSL AES-256-GCM-SIV control resets and reinitializes its EVP context with the key for each record. During harness development, nonce-only EVP reinitialization with AAD failed the cross-record opening check. Treat the GCM-SIV timings as specific to this provider and initialization pattern. The AES-GCM control reuses its prepared EVP context. The inherited bulk benchmark runs a separate empty-AAD, single-record workload and uses the original prototype for large records. Its OpenSSL results do not isolate the cost of the second pass. Comparing complete Rev5 and Rev6 includes all differences between the designs.

Host: AMD EPYC 9V74 guest, logical CPU 0, GCC 14.2.0, OpenSSL 3.5.9, Linux 6.18.64. The benchmark disables AVX-512 in BLAKE3, libaegis and the OpenSSL dispatch configuration. No native Intel, ARM or VM-restore result is reported. aesni.csv and vaes256.csv record a fresh run of the public Opt7 random.sh entropy-route experiment.

## Checks and interpretation

api-check.c compares every byte of 114744 records to the original Rev6 implementation for all message lengths from 0 through 2048 and seven AAD lengths. This includes shared nonces. It also checks bounds, overlap and caller output preservation on authentication failure. trial.c checks more AAD lengths around chunk transitions. The runner checks upstream AEGIS and RFC 8452 vectors and the original Rev6 rejection tests. The repeat script instruments the packet test and included FCR code with ASan and UBSan. Dependency shared objects are uninstrumented. 

The full-message keyed digest and absence of an independent salt change the reuse scenario relative to Rev5. Matching the reference, rejection tests and passing vectors do not establish misuse resistance or key commitment for the E16/P composition. Faster seal on eight ready inputs does not establish lower single-packet latency. The Rev5 result and the single-record and bulk tradeoffs should be reported alongside any packet result.

## Reproduce

From the repository root, clone the pinned dependencies as described in experiments/gen29-rev6-siv32/README.md. Run:

    sh experiments/gen29-rev6-siv32-packet/run.sh /absolute/path/BLAKE3 /absolute/path/libaegis

The first line prints a fresh output directory. Use that directory as the first argument below:

    sh experiments/gen29-rev6-siv32-packet/verify-and-repeat.sh /path/to/output /absolute/path/BLAKE3 /absolute/path/libaegis

Recompute either final summary, for example:

    python3 experiments/gen29-rev6-siv32-packet/summary.py experiments/gen29-rev6-siv32-packet/results/alt.csv

Rerun the Rev5 entropy experiment separately with sh gen29-r5-opt7/random.sh. All timing scripts create new temporary output directories.
