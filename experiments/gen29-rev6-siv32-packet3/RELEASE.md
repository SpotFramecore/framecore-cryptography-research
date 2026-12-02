Generation 29 Revision 6 SIV32 Packet 3 adds verified eight-record opening on VAES-512. All eight tags must pass before the output buffer is transferred to the caller. The wire format matches Packet 2.

On one AMD EPYC 9V74 logical CPU, eight ready 1500-byte records with 16 bytes of associated data took 638–648 ns per record to open. The measured seal-and-open cycle took 1292–1364 ns versus 626 ns for OpenSSL AES-256-GCM (rounded) and 201 ns for AEGIS-256X4. At 32 and 64 bytes Packet 3 had a faster cycle than this OpenSSL control in both series. Packet 2 timings, raw data, matched output semantics and all eight record sizes are included.

The optimized implementation passed 114744 byte-equivalence and opening checks and ASan/UBSan. The research artifact also includes a full-round truncated activity model. Its counts apply to fixed-offset single trails. Full AEAD security and key commitment remain open to independent review.
