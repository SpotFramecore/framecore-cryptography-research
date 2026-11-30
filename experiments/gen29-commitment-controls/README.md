# FCR-029 · Generation 29 · Revision 5 · Optimization 7 — commitment controls

Measurements from one guest logical CPU of an AMD EPYC 9V74, Linux on x86-64, GCC 14.2, OpenSSL 3.5.9. Empty AAD, fresh keys per process, prepared keys, distinct nonces during sealing. The short workload has eight ready records. FCR takes one bounded OS entropy request per batch. EVP and libaegis use their single-record APIs. Only seal is timed in this comparison. The long workload uses one 16 MiB record per timing observation. Evidence for the separate strict-open and buffer-exchange contracts is in gen29-r5-opt7/results.

## Compare the properties

The CTX control sends C followed by SHA-256(K || N || A || T), replacing the underlying 16-byte tag T. Keys are fixed at 32 bytes, native nonces at 12 bytes for AES-GCM and 32 bytes for AEGIS. This seal-only benchmark checks the output against an independently assembled SHA-256 input after timing. It supplies neither a CTX decryption implementation nor a security reduction for FCR. The construction is described in On Committing Authenticated-Encryption, https://eprint.iacr.org/2022/1260.

The second control keeps the native tag and appends the exact independent Rev5 context field, SHA-256(prepared key prefix || 32-byte external nonce || A). The AES-GCM native nonce is the first 12 bytes and the remaining external nonce bytes are zero. This mode is a cost control for the same field. FCR sends 80 overhead bytes, CTX 32, and these additive controls 48. Rev5's separate field repeats for the same key, nonce and AAD; CTX includes the message-dependent native tag. Matching field cost does not establish equivalence in an adversarial key-selection game.

## Reproduce

From the repository root on Linux with the Opt7 VAES-256 features, clone libaegis at bf8f2dd6bff54b2293ee3afb934ce903932f1be5. Use its absolute path below.

    sh experiments/gen29-commitment-controls/run.sh /absolute/path/to/libaegis
    CTX_FLAGS=-DFCR_FAST_CTX sh experiments/gen29-commitment-controls/run.sh /absolute/path/to/libaegis
    CTX_FLAGS=-DFCR_CONTEXT_FIELD sh experiments/gen29-commitment-controls/run.sh /absolute/path/to/libaegis
    sh experiments/gen29-commitment-controls/phases.sh
    sh experiments/gen29-commitment-controls/sample.sh

Each script prints a new output directory. results contains the regular CTX, repeat contains the same digest with SHA-256 padding assembled directly for the two fixed empty-AAD transcript lengths. field contains the independent context-field control (column labels ending in CTX in these raw CSVs denote that alternate wrapper). Five processes, five retained rounds per cell, median of process medians. Short timings include nonce updates and do not include waiting to fill a batch. For the control salts, each batch consumes fresh bytes fetched before the timer. FCR-prepared-batch replaces just the entropy read with a copy. FCR-test-seal calls the test API once per record with externally supplied salt. Neither is offered as a deployment mode.

Phase timings are isolated calls compiled with GCC noipa and contain harness overhead. Phase 0 uses the two E16 roles needed at 32 bytes. Timing of SHA-256 includes state finalization and cleanup. Isolated phase medians need not sum to a full call. The sampled 16 MiB VAES-256 run uses a nominal 1 ms ITIMER_PROF on pinned full seal and strict open; Linux may coalesce ticks. It attributes sampled program counters to compiled symbols. It measures neither hardware cycles nor individual execution ports. The body symbol includes P, S5 and mask updates; absorb_bulk is the large-input POLYVAL loop.
