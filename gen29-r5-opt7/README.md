# FCR-029 · Generation 29 · Revision 5 · Optimization 7

Research release candidate built from main commit 72c5ae43be2a44e2c463422745391bef1070fa3e. The AES-NI and VAES-256 backends implement the ordinary and committing Revision 5 formats. Revision 5 assumes safe salt generation and remains vulnerable to simultaneous key, external nonce and salt reuse. This work concerns implementation speed.

## Build and reproduce

Use supported Linux x86-64, GCC, OpenSSL 3 development files, pkg-config, util-linux and Python 3. Run from the repository root:

```sh
sh gen29-r5-opt7/build.sh auto
sh gen29-r5-opt7/check.sh aesni
```

On a machine with AVX2, VAES, VPCLMULQDQ, AES-NI, SSSE3 and PCLMULQDQ:

```sh
sh gen29-r5-opt7/build.sh vaes256
sh gen29-r5-opt7/check.sh aesni vaes256
sh gen29-r5-opt7/random.sh
sh gen29-r5-opt7/profile.sh
git clone https://github.com/jedisct1/libaegis.git ../libaegis
git -C ../libaegis checkout --detach bf8f2dd6bff54b2293ee3afb934ce903932f1be5
sh gen29-r5-opt7/bench.sh "$(cd ../libaegis && pwd)"
```

The build produces reader.so and test.so under gen29-r5-opt7/local by default. Auto prefers the historical AVX-512 path on fully capable machines. Explicit vaes256 selects the candidate on the benchmark machine. Platforms outside the two new x86 backends use the Opt6 build. Compiled libraries are backend-specific. Select on the target machine before loading one. The benchmark scripts print fresh results directories. The two-width comparison requires both instruction sets.

## Measured single-call throughput

One pinned guest logical CPU, AMD EPYC 9V74, GCC 14.2, OpenSSL 3.5.9, glibc 2.41. Empty AAD, prepared keys, warmed buffers. Relative to the AES-NI Opt6 RC1 in the same process, the VAES-256 candidate achieved these ratios in two series:

| Operation | 32 B | 256 B | 4 MiB | 16 MiB |
|---|---:|---:|---:|---:|
| Seal, series 1 / 2 | 1.64 / 1.61 | 1.53 / 1.51 | 2.09 / 1.94 | 1.96 / 1.90 |
| Strict open, series 1 / 2 | 1.09 / 1.05 | 1.22 / 1.24 | 1.95 / 1.98 | 2.13 / 2.08 |

The AES-NI-only candidate approximately maintained bulk sealing speed. At 4 MiB the two observed throughput ratios were 1.031 and 0.984. Each series summarizes five process medians, three retained rounds per cell. Source CSV labels 5 and 6 designate the baseline and candidate slots inherited from the Opt6 harness. Full results include individual process wins.

## Standards comparison with AES-NI cipher paths

| Workload | FCR | OpenSSL AES-256-GCM | FCR in AEGIS pair | libaegis AEGIS-256X4 |
|---|---:|---:|---:|---:|
| 32 B seal, batch 8, ns/record | 232.6 | 124.5 | same series | 143.0 |
| 256 B seal, batch 8, ns/record | 453.6 | 170.7 | same series | 159.7 |
| 4 MiB verified exchange, ms | 1.923 | 1.149 | 2.048 | 0.523 |
| 16 MiB verified exchange, ms | 7.647 | 4.641 | 8.141 | 2.281 |

## Standards comparison with VAES-256 available

| Workload | FCR | OpenSSL AES-256-GCM | FCR in AEGIS pair | libaegis AEGIS-256X4 |
|---|---:|---:|---:|---:|
| 32 B seal, batch 8, ns/record | 263.9 | 124.6 | same series | 98.7 |
| 256 B seal, batch 8, ns/record | 441.4 | 166.3 | same series | 108.4 |
| 4 MiB verified exchange, ms | 1.216 | 0.960 | 1.210 | 0.317 |
| 16 MiB verified exchange, ms | 5.026 | 3.869 | 5.021 | 1.483 |

For short seals all engines run in one series. The standards use their single-record APIs on eight ready records. FCR includes a 32-byte salt and a 32-byte commitment in addition to the 16-byte tag. For bulk opens the two controls run in separate series with matched output ownership. Both copy and exchange observations are retained. The host physically supports AVX-512. OpenSSL dispatch masks and resulting capability words are recorded in each results folder. The narrow configuration disables wide AES and carry-less multiply; libaegis uses its AES-NI backend, which can use AVX encoding. The wide configuration allows VAES and VPCLMUL through 256 bits. OpenSSL chooses per-size kernels internally. The runner checks the actual libaegis selection and the upstream test vector in both configurations. FCR disassembly confirms YMM AES encryption, decryption and carry-less multiplication on the wide path. The static counts in assembly.txt concern instruction sites.

## Implementation and entropy policy

VAES-256 processes one 512-bit body state in two YMM registers. S5 exchanges and rotates bytes in paired lanes. Large POLYVAL inputs accumulate eight products before reduction, processing two inputs per vector multiply. An initial build mixed XMM and YMM operations across S5; the retained first-trial data shows its bulk seal regression. Both final paths specialize the common two-role E16 schedules by message length. The inverse P path precomputes six transformed keys (384 bytes per prepared key).

On the two new backends the default libc path requests OS randomness through getrandom(). There is no library-owned persistent salt pool. Each batch requests 32 bytes per record in one bounded request, retrying interruptions or partial returns. Support for avoiding a system call depends on libc and kernel. The warm-path diagnostic in results/random-path.txt observed 4096/4096 successful seals after the getrandom syscall was denied on this host. The direct syscall variant returned a failure immediately. Applications that require syscall-denial semantics can build explicitly:

```sh
sh gen29-r5-opt7/build.sh vaes256 gen29-r5-opt7/local-raw syscall
```

For eight 32-byte records on the same AES-NI implementation, switching just the entropy route reduced the median from 284.3 to 242.6 ns per record. The VAES-256 pair measured 306.5 and 257.7 ns. The RNG experiment and standards races were separate runs. random-test.c injects interruption, short reads and errors for API-boundary testing. A real VM snapshot test and independent replication are pending.

## Trials and verification

trials/group2.patch implements a second interleaved body block. In the AES-NI trial it increased 16 MiB seal throughput by 3.4% and reduced open throughput by 4.9%. On VAES-256 the results favored selected bulk opens and were mixed across sizes. The default uses the single-block schedule. trials/reconstruct-first.patch reconstructs the first VAES implementation from the candidate in a separate worktree. First-trial data and all final timing rounds are included.

profile.sh times the isolated forward body, inverse body and tag calculations on 16 MiB. The profile does not model cache interactions of a full operation. Hardware cycle counters were unavailable in this environment (zero sentinel in the CSV). No measured cycles/byte result is claimed.

Each backend passed 44 vector/format cases, 384 compatibility comparisons and 112 batch configurations. Extra coverage includes both key lengths, both formats, long AAD and 16 MiB + 1 payloads, with byte-exact Opt6 agreement and rejection checks. Retained-result sanitizer tests used ASan/UBSan with leak detection disabled. See results/checks.txt. Independent native Intel/ARM measurements and security review remain open.
