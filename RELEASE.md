# FCR-029 · Generation 29 · Revision 5 · Optimization 1

First public research snapshot. Includes the executable specification, known-answer vectors, original and optimized Rev5 implementations, raw benchmark rounds and a technical manuscript. Wire format is compatible with Rev5. The reader returns a borrowed view only after successful authentication.

On one AMD EPYC 9V74 logical CPU, the median time for a warm 16 MiB open was 1.427 ms for the reader, 1.692 ms for strict Rev5, and 1.794 ms for OpenSSL EVP AES-256-GCM. See the paper for ownership requirements, slower configurations and limitations. Independent implementations, replication on other CPUs and review of the E16/P assumptions are welcome.
