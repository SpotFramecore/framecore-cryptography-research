This research release preserves the Revision 5 wire format and adds faster AES-NI processing and an optional short-record batch seal API. On one AMD EPYC 9V74 with AES-NI forced, 16 MiB seal and strict open reached 2.74x and 2.77x Opt4 throughput. On the AVX-512 path, sealing eight already available 256-byte records took 242 ns per record in the first series versus 405 ns for eight Opt4 single calls. AES-GCM and AEGIS-256X4 remained faster for short records in this test.

Batch calls acquire OS salts for at most eight records. A snapshot during an active batch can duplicate multiple in-flight salts. Repeating a nonce and salt under one key remains unsafe. Independent cryptanalysis of E16 and P and native Apple Silicon validation remain open.

[Methods and raw data](https://github.com/SpotFramecore/framecore-cryptography-research/tree/fcr029-r5-opt5/gen29-r5-opt5)
