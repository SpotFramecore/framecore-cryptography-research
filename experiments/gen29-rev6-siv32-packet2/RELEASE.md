Packet 2 adds an eight-record VAES-512 sealing path for the Generation 29 Revision 6 SIV32 experimental record format. Packet 1 and Packet 2 produce byte-identical records.

On one AMD EPYC 9V74 logical CPU, with eight ready records and 16 bytes of associated data, Packet 2 measured 82–86 ns per 32-byte record and 90–93 ns per 64-byte record. OpenSSL AES-256-GCM measured 104–119 ns and 109–111 ns respectively using eight single-record calls. At 1200 and 1500 bytes Packet 2 was faster than Rev5 Opt7. AEGIS-256X4 led at every measured size.

All 114,744 byte-equivalence cases passed. The release includes the runner, raw timings, sanitizer check, timing smoke test and a four-round AES-lane activity model. Full nonce-misuse resistance and key commitment for the E16/P composition remain open research questions.

[Reproduction and full results](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r6-siv32-packet2/experiments/gen29-rev6-siv32-packet2)
