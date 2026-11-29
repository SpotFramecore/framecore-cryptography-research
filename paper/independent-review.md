# Independent review requests

## Reproduce matched FCR and AES-GCM opens on a second CPU

Can someone with a compatible Linux x86-64 CPU (ideally Intel) reproduce the Generation 29, Revision 5, Optimization 1 results at 4 and 16 MiB? From the repository root, run:

```sh
sh benchmarks/matched-open/run.sh
```

Please reply with the four summary rows, the commit ID (git rev-parse HEAD), CPU model and OpenSSL version. If possible, attach raw.csv, summary.csv and host.txt from the new run directory. The two contracts are a verified borrowed view and an explicit copy into caller-owned storage. Slower results and unsupported-CPU reports are welcome. If preflight stops, please quote its message and report the run as unsupported.

## Review the assumptions behind E16 and masked P in FCR-029

I am seeking an independent cryptographic assessment of Generation 29, Revision 5, Optimization 1. Start with rev5/SECURITY.md, rev5/SPEC.md and the executable reference rev5/spec5.py; rev4/spec4.py defines the inherited E16 operations.

For authenticity, which assumptions are needed to apply the ideal-key POLYVAL collision bound when the hash key and tag mask are slices of one E16 output? How should the analysis account for record-pair repetition and multiple verification queries? For confidentiality, what assumption on P under position-dependent masks suffices for multiple records? Please identify the property being assessed, the adversary model, and which steps are established or still conjectural. Comments on any one question are useful.

## Community post

Title: Can you reproduce FCR and OpenSSL AES-GCM opening times on Intel at 4 and 16 MiB?

I maintain Framecore Cryptography Research. On one AMD EPYC 9V74, FCR achieved 1.29 times OpenSSL AES-256-GCM throughput when returning a verified plaintext view. With an explicit copy at 16 MiB, the ratio was 1.19. I am looking for a second CPU measurement. The Linux runner checks CPU features and produces four summary rows. Results in either direction are welcome.

Reproduction instructions and results thread: paste the URL of the first GitHub issue here before posting.
