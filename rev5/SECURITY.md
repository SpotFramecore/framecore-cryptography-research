# Security assumptions and scope

Generation 29, Revision 5, Optimization 1 uses experimental E16 and masked P. Independent analysis of the full construction remains open. Optimization 1 changes scheduling and plaintext ownership. It adds no security reduction.

* Authentication uses a per-record POLYVAL key H and tag mask W derived from E16. For two distinct encoded inputs of at most d blocks including the length block, and an ideal uniform H, a prescribed hash difference has probability at most d / 2^128 by the polynomial root bound. Extending this statement to the implementation requires assumptions about joint E16 outputs, key separation, repeated inputs and adaptive verification. The polynomial term alone is not a forgery bound for the deployed code.
* Confidentiality of full blocks additionally assumes security of P with position-dependent masks derived from a fresh record seed. Tests of reduced rounds and selected differentials do not quantify the advantage against the complete construction.
* The E16 input is the concatenation of nonce and salt. Repeating that pair under one key repeats record parameters. Under independent uniform 256-bit salts and a fixed external nonce, the probability of any salt collision among q seals is at most q(q-1)/2^257. Applying this model to the implementation also depends on its salt generator and state management.
* The committing trailer hashes the key prefix, nonce and AAD. A cross-key opening with the same trailer requires a SHA-256 collision on differently encoded inputs. Repeated use of the same key, nonce and AAD yields the same visible trailer even with a fresh salt. This can link records.
* Strict open and the borrowed-view API provide different buffer ownership contracts. Consumers must release all aliases before reusing a reader. Private storage is a process-level convention. Timing leakage, process memory disclosure and multi-user security require separate analysis.

The tests and raw timings concern behavior and speed. The release contains no independent audit or proof that FCR offers greater security than AES-GCM.
