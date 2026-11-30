# Generation 29 · Revision 5 · Optimization 3 — OS salt candidate

Build with `sh opt3/build.sh` and run `sh opt3/check.sh` at the repository root. Both default to opt3/local. Historical opt2 commands build the historical entropy policy. Both ordinary and committing seal calls in the candidate draw a fresh 32-byte salt from the operating system after argument validation. Linux calls SYS_getrandom with flags zero, retries interruptions and handles short reads. Darwin uses getentropy. Failure returns zero; the candidate has no process pool or fallback to a process PRNG. Fixed salts are available only in the test build.

This change removes reuse of unused FCR pool bytes from a restored process image. It depends on the OS entropy state having diverged before the request. Identical guest RNG states, an in-flight call after its salt has been obtained, application replay and rollback of already sealed records are outside this guarantee. No VM snapshot/restore experiment was performed. The wire encoding and E16, P, authentication and commitment calculations are unchanged. Under one key a repeated external nonce and salt still repeat the per-record secrets. The collision union bound q(q-1)/2^257 for a fixed nonce assumes independent uniform salts. It is not a bound on failures of randomness. No SIV property is claimed.

Opt2's AVX-512 implementation used a 64 KiB thread-local allocation; each refill supplied 2,046 32-byte salts. Its Linux fork handling did not invalidate that allocation on VM restore. The Opt2 portable paths already called OpenSSL RAND_bytes per seal. Apple Silicon validation is pending.

## Tests and timing

Linux scalar, AES-NI and AVX-512 passed the 44 published record/vector pairs, real-salt opens, rejection and retained lifetime checks. On Linux, opt3/test_entropy.c first warms the normal API, denies getrandom in its own test process, then checks that both seal functions fail and a previously sealed record can still open. To run it after opt3/check.sh:

```sh
cc -O2 opt3/test_entropy.c opt3/local/reader.so -o opt3/local/test-entropy
opt3/local/test-entropy
```

Run `sh opt3/run.sh` on compatible Linux AVX-512 to compare Opt2 and Opt3 production committing seal with empty AAD. Both libraries are loaded into one process. One pinned logical AMD EPYC 9V74 CPU, one thread, reusable buffers and fixed external nonce. Five processes, seven retained rounds per engine and size, alternating engine order. Each batch's last output is opened by the other version outside the timer. The published median of per-process medians is in results/summary.csv, with raw data and host details alongside. Time includes salt generation. This is a seal-only experiment on one host; the timings do not independently estimate syscall latency.
