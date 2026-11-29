# Generation 29, Revision 1 reference

The executable definition is in spec.py. Later revisions import its AES rounds, lane mixing, body permutation and mask arithmetic.

A block has four 16-byte lanes. Each AES instruction operates on the lanes independently. S5 first applies the circulant (2,3,1,1) matrix over the AES byte field across the four lanes at each byte position p. Byte (i,p) then moves to (j,(p+j) mod 16), where j = i XOR (p mod 4). Mask arithmetic uses little-endian field elements modulo x^512 + x^8 + x^5 + x^2 + 1.

P applies three AESENC rounds, AESENCLAST followed by S5, three more AESENC rounds and a final AESENCLAST. The mode supplies the last round key. For full plaintext block j, mask D = (x^64 + j(x)) L, where j(x) has the bits of j as coefficients. The ciphertext is P(M_j XOR D, last=D).

In Rev1, E12 uses initial whitening, twelve AESENC rounds and S5 after rounds four and eight. The SHAKE256 input for a schedule is the ASCII label FCR029-R1-KDF, a zero byte, a one-byte role, a one-byte key length and the key. Roles 1 and 2 each yield 832 bytes for E12. Role 3 yields 448 bytes for P.

For i = 0,1,2, apply the role-1 E12 to the 32-byte nonce, the AAD and message byte lengths (each little-endian uint64), the ASCII label FCR029, nine zero bytes and byte i. The three outputs supply L, a keystream for the partial final block, and a tag mask. AAD blocks use masks (x^65 + j(x)) L, zero padding for the last partial block and P with final key zero. XOR their outputs with the full plaintext blocks and the zero-padded plaintext tail. Encrypt this checksum with role-2 E12 and XOR its first 32 bytes with the first 32 bytes of the tag mask to obtain T. The basic record is C || T. The committing record replaces T with SHA-256 of the padded key prefix, nonce, first 23 bytes of T and AAD. Its prefix is the ASCII label FCR029-R1-COMMIT, zero, the one-byte key length and the key, padded with zeros to a multiple of 64 bytes. Rev1 requires nonce uniqueness under a key. See rev5/SPEC.md for the measured format.
