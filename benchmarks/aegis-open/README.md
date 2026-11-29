# Authenticated opening with FCR-029 and AEGIS-256X4

Generation 29, Revision 5, Optimization 2. This is a follow-up benchmark of the existing format and implementation. The comparator is libaegis 0.10.7, commit bf8f2dd6bff54b2293ee3afb934ce903932f1be5, built at -O3 with normal runtime selection. The upstream ciphertext and 128-bit tag vector passed. Each path also checked successful decryption and rejection of a modified tag before timing.

One pinned AMD EPYC 9V74 logical CPU, one worker, valid warm records, empty associated data. Independent random 256-bit keys. The FCR committing record includes a 32-byte salt, a 16-byte authentication tag and a 32-byte commitment. AEGIS uses its ordinary detached 16-byte tag and a supplied 32-byte nonce. Key preparation, record creation and correctness comparisons are outside the timed loop. AEGIS uses its ordinary one-shot API. For copy, both engines copy verified plaintext to fixed caller storage. For exchange both transfer the private buffer after verification. Both retain the previous result on failed replacement. This measures the released interfaces, which have different wire overhead and commitment semantics.

| MiB | Output | FCR ms | AEGIS-256X4 ms | AEGIS throughput / FCR throughput |
|---:|---|---:|---:|---:|
| 4 | Copy | 0.438 | 0.250 | 1.75 |
| 4 | Exchange | 0.323 | 0.146 | 2.21 |
| 16 | Copy | 2.493 | 2.087 | 1.19 |
| 16 | Exchange | 1.365 | 1.022 | 1.34 |

AEGIS was faster in all five process-level comparisons per row. Values are medians of five per-process medians, eight retained rounds each after warm-up, 128 MiB processed per timed batch. The two message sizes alternate order between processes, and the four modes rotate between rounds. See results/raw.csv and results/host.txt. The machine-readable summary reports the inverse throughput ratio. These measurements cover authenticated opening on one CPU; they provide no cross-CPU or security ranking.

## Reproduce from the FCR repository root

Requires a compatible Linux AVX-512 host, the Opt2 build dependencies, Git and taskset. Place this directory at benchmarks/aegis-open/.

```sh
git clone https://github.com/jedisct1/libaegis.git ../libaegis
git -C ../libaegis checkout --detach bf8f2dd6bff54b2293ee3afb934ce903932f1be5
sh benchmarks/aegis-open/run.sh ../libaegis
```

The script creates a fresh run directory. To recompute the published summary without native CPU support, run:

```sh
python3 benchmarks/aegis-open/summary.py benchmarks/aegis-open/results/raw.csv
```
