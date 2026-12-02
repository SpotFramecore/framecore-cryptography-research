# FCR-029 · Generation 29 · Revision 6 · SIV32 Packet 3

Experimental VAES-512 sealing and verified eight-record opening. Packet 3 preserves the Packet 2 wire format. The final configuration uses AVX-512VL rotates in the eight-input BLAKE3 kernel, including the complete first chunk and parent block on the two-chunk path. It keeps all P and E16 rounds. The main release candidate and historical preprint are still Rev5.

## Buffer ownership

packet.c is a research C fixture with internal functions. Initialize a lab_key and a separate packet_buffer for the reader and for each retained result using buffer_init. These owning handles must be distinct and never shallow-copied. They each reserve 16 KiB, covering eight records up to 2048 bytes. The fixed-size batch accepts independent nonces and per-lane AAD (equal lengths, 0 to 48 bytes). The caller must supply valid disjoint storage and an exclusive reader. The packet_open8 arguments are key, reader, result, input wire bytes and their length, payload length per lane, concatenated AAD and its available size, AAD length per lane and eight 12-byte nonces.

On success result.data points to eight consecutive verified plaintexts and result.length equals eight times the payload length. The reader takes the previous result allocation. The caller can keep a result across calls targeting other result handles. On tag failure all eight checks finish, the candidate plaintext is wiped and the previous result is preserved. Structural input errors return before decryption. Read only the published length. Release every handle exactly once with buffer_free and destroy the key with lab_free. The returned pointer expires when its result is successfully replaced or freed. Verification and hashing still read the plaintext; buffer exchange removes the final application-output copy.

## Reproduce

Use the pinned BLAKE3 and libaegis checkouts documented in Packet 2. Run from the repository root on Linux x86-64 with AVX-512F/BW/DQ/VBMI/VL, VAES, VPCLMULQDQ and the earlier Packet 2 build prerequisites:

    sh experiments/gen29-rev6-siv32-packet3/run.sh /absolute/path/BLAKE3 /absolute/path/libaegis

The first line names the temporary output directory. Final benchmark binaries use FCR_FULL_ROTATE, the patched rotate object and the build flags in final.sh. The two patches are applied sequentially to the pinned BLAKE3 source; the upstream license option and notice for that source ship with Packet 2. The runner also builds the base, unroll and intermediate rotation variants, executes known-answer and boundary checks, instruments the final packet code and rotation kernel with ASan/UBSan, and produces raw CSV. Shared dependencies are uninstrumented.

    python3 experiments/gen29-rev6-siv32-packet3/series.py /temporary/output/directory
    python3 experiments/gen29-rev6-siv32-packet3/summary.py /temporary/output/directory
    python3 experiments/gen29-rev6-siv32-packet3/activity-full.py

## Results

results/final.csv contains both final series and all three operations. Raw inputs are full-a/b.csv and benchbase-a/b.csv. AMD EPYC 9V74, one logical CPU, GCC 14.2, OpenSSL 3.5.9, native dispatch for both controls. Each series has five fresh processes, one warmup and four retained rounds per cell. A round runs 128 batches of eight ready warm records, equal payload length, 16 bytes AAD per lane. Per-cell values are the median of the five per-process medians in ns/record. Cycle is timed directly and includes seal and verified open of the resulting record. Seal uses fresh sequential nonces within each process. Open alone reuses a valid warm batch. Every timed cell verifies the final plaintext. Key setup, allocation and queueing are outside the timer.

OpenSSL AES-256-GCM and libaegis AEGIS-256X4 each use eight single-record operations, private writable storage and one batch-level verified buffer exchange. Packet 2 uses its native eight-record seal and eight original single-record opens that copy verified output; its baseline exposes an engineering difference in both cryptography implementation and output ownership. The controls and Packet 3 have matched publication semantics; intrinsic API batching differs. The benchmark does not measure eight-stream optimized GCM, transport latency or MiB workloads.

The unroll-summary.csv trials use the earlier hash kernel and compare compiler unroll factors 2 and 4 against the default schedule. Their effects depend on size and operation. The final build retains the default length schedule. Rotation trials and the final all-chunk configuration are retained separately. The register file cannot hold eight 1500-byte payloads, and full-message SIV sealing retains its two-stage dependency.

All 114744 reference records matched; the same cases opened with pointer exchange. Tests include corruption in every lane, wrong key/nonce/AAD, retained output and scratch clearing. Sanitizers found a fallback buffer error during development; the final build recomputes tags only in that fallback and passed the instrumented run. See MODEL.md for full-round activity limits. Misuse resistance, key commitment and general side-channel security for the entire construction remain open.
