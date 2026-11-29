# Generation 29, Revision 4 record

See spec4.py for the executable definition. Keys are 32 or 64 bytes. The external nonce N and the generated salt S are 32 bytes each. Message and AAD sizes are each limited to 2^36 bytes.

SHAKE256 takes the ASCII label FCR029-R4-KDF, a zero byte, a one-byte role, a one-byte key length and the key. Roles 1 through 3 each yield 1088 bytes (17 E16 round keys). Role 4 yields the seven 64-byte P round keys.

E16 starts by XORing the whitening key. Rounds 4, 8 and 12 apply lane-wise AESENCLAST followed by S5. The other rounds through round 16 use lane-wise AESENC. S5, P and mask multiplication are described in ../fcr029/SPEC.md.

Apply each of the first three schedules to N || S. The first output supplies L for the full-block masks. The second supplies the keystream for a partial final block. The first and second 16-byte slices of the third output give H and W. Encrypt full blocks with masked P as in Rev1. XOR the partial tail with the beginning of the second output.

With A the AAD and C the encrypted body, compute POLYVAL under H over A padded with zeros to a multiple of 16 bytes, then C padded separately, followed by their bit lengths as two little-endian uint64 values. POLYVAL uses the field and dot operation in RFC 8452 section 3. XOR its output with W to obtain the 16-byte T.

AEAD encoding is S || C || T. The Rev4 committing encoding replaces T with B = SHA-256(prefix || N || T || A). The prefix consists of the ASCII label FCR029-R4-COMMIT, a zero byte, one byte for key length and the key, zero-padded to a multiple of 64 bytes. Strict open authenticates before writing plaintext. The one-pass API can write tentative plaintext and wipes that output on failure.
