# Generation 29 · Revision 5 · Optimization 5

This research candidate preserves the Opt4 format and security assumptions. Its two changes target different workloads.

* On Linux x86 with AES-NI and SSSE3, vector operations implement the existing cross-lane mixing and inverse mixing. Portable builds now initialize the first mask with a single 64-bit polynomial shift and reduction; messages shorter than one full body block skip this computation. The historical paths are selected by the Opt4 build. CPU feature selection happens at build time.
* The optional r5_seal_batch API seals one to eight independent equal-length records already available to the caller. It reads 32 OS bytes per record in one bounded request (retrying interrupted/short reads). Salts are consumed within the call and the local array is cleansed. No persistent salt pool, seeded expansion, queue or changes to record overhead. Each record opens independently using Opt4. Single-record seal retains its existing entropy policy.

## API

See batch.h. Supply packed messages, a shared AAD, a packed 32-byte external nonce per message and capacity for count times (message length + 80). Inputs must stay immutable during the call and disjoint from output. Return 1 indicates success. A validation or entropy failure returns 0 without writing output. For unrelated AAD, arbitrary sizes or latency-sensitive individual arrivals use r5_seal. Batch throughput excludes the time an application might spend waiting for additional records.

Repeated (key,nonce,salt) is still unsafe. A VM snapshot taken during a batch after the OS read can copy up to eight in-flight salts; for single seal the corresponding exposure is one. No snapshot/restore test or independent security proof was performed. The batch interface changes the in-flight exposure and is opt-in. The experimental deterministic format is outside this release.

## Reproduce

From the project root, sh gen29-r5-opt5/check.sh builds and checks the default backend. On compatible Linux x86 run:

```sh
sh gen29-r5-opt5/check.sh aesni
sh gen29-r5-opt5/run.sh
```

The latter compares ordinary single calls against Opt4 on forced AES-NI. For AVX-512 and the standards comparisons:

```sh
git clone https://github.com/jedisct1/libaegis.git ../libaegis
git -C ../libaegis checkout --detach bf8f2dd6bff54b2293ee3afb934ce903932f1be5
sh gen29-r5-opt5/compare-standards.sh "$(cd ../libaegis && pwd)"
sh gen29-r5-opt5/short.sh "$(cd ../libaegis && pwd)"
```

Use the gen29-r5-opt5/run-* directory printed by short.sh as the first argument to gen29-r5-opt5/workers.sh and the same absolute libaegis path as the second. New runs use fresh directories. Requires Linux with GCC, OpenMP, Python 3, OpenSSL development libraries and the relevant CPU features. Native Apple Silicon and independent laptop measurements are pending.

## Evidence

On one AMD EPYC 9V74 logical CPU, forced AES-NI gave 2.74x Opt4 throughput for 16 MiB seal and 2.77x for strict open. See results/summary.csv for all sizes, results/raw.csv for all observations and results/skew-only for the intermediate optimization. Each size/operation won five out of five process-level comparisons. The compiled Opt4 control text sections matched pristine Opt4 on this host.

AVX-512 single-worker short seal: at 256 bytes with eight records available, Opt5 batch took 242.3 ns per record, Opt4 single calls 405.1 ns, EVP AES-256-GCM 122.9 ns and AEGIS-256X4 53.9 ns. The controls used ordinary single-record APIs on the same number of already available records, with no multibuffer API comparison. At batch size one Opt5 batch took 402.5 ns versus 390.2 ns for Opt4. Raw timing includes nonce-counter updates and excludes queueing. See results/short-summary.csv. Five processes, five retained rounds per cell.

Single-worker AVX-512 verified-buffer exchange: AES-GCM and AEGIS-256X4 were measured in separate paired comparisons with matched ownership. See results/gcm and results/aegis. No change was made to the long AVX-512 open kernel. The separate two-worker test measures amortized elapsed time per 16 MiB record with independent worker keys, warm buffers, empty AAD and a fixed caller output address; it is not a retained-buffer or single-request latency test. CPU affinity is to logical CPUs in a guest. See results/workers-summary.csv. No general throughput or security superiority is claimed.

Scalar, AES-NI and AVX-512 builds passed 44 existing vector/format pairs, retained output checks and 112 batch configurations per build. The batch tests used both master key lengths, every batch size, empty and nonempty payloads, nonempty common AAD, reconstruction with the emitted salt and unchanged output on invalid input. Linux entropy denial was verified for single and batch sealing. AES-NI matched AVX-512 on another 156 boundary combinations. All 512 basis vectors passed checks for mask folding and forward/inverse mixing. The AES-NI entropy regression ran under ASan/UBSan with leak detection disabled.

In a second five-process short-seal series using the same binary, eight 256-byte records took 235.2 ns per record with batch seal versus 391.3 ns for Opt4 single calls. See results/repeat-short for every row.
