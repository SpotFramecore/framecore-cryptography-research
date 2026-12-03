FCR-029 Generation 29 Revision 6 SIV32 Packet 4 reduces the cost of sealing and opening eight ready records. BLAKE3 reads complete interior blocks directly from each record, and opening combines the eight tag comparisons before releasing verified plaintext.

Across two series on one AMD EPYC 9V74 logical CPU, Packet 4 had lower median seal, open and full-cycle times than Packet 3 at each tested payload size from 32 to 1500 bytes. The paired median reduction in full-cycle time was 17–19% at 256 bytes and 21–22% at 1500 bytes. At 256 bytes the full cycle was within 2% of the tested OpenSSL AES-256-GCM control in both series. AEGIS-256X4 remained faster on the full cycle at every size.

The research implementation retains the Revision 6 SIV32 record format and the full E16 and P round counts. Security assumptions remain open to independent analysis. Build instructions, eight-lane correctness checks, sanitizer checks and raw timings are under experiments/gen29-rev6-siv32-packet4/.
