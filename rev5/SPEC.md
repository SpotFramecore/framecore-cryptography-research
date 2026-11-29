# Generation 29, Revision 5, Optimization 1

The executable definition is spec5.py. The AEAD encoding and body transformation follow [Revision 4](../rev4/SPEC.md). Keys are 32 or 64 bytes. The external nonce N and fresh salt S are 32 bytes each. AAD A and plaintext may each contain at most 2^36 bytes.

| Encoding | Fields in transmission order | Overhead |
|---|---|---:|
| AEAD | S, ciphertext, 16-byte tag T | 48 bytes |
| Committing | S, ciphertext, T, 32-byte Kc | 80 bytes |

Kc = SHA-256(prefix || N || A). The prefix consists of the ASCII label FCR029-R5-COMMIT, one zero byte, the key length encoded as one byte and the key itself. Pad the prefix with zeros to a multiple of 64 bytes. Standard SHA-256 padding applies to the entire transcript. Kc can be computed alongside record initialization because it uses neither S nor T. On a committing record, open checks both T and Kc.

Use r5_open for authenticated output in caller storage. The lower-level one-pass API may write tentative plaintext before checking the trailer. Opt1's r5_reader_open wraps that API in private reusable storage. On success it returns 1 and makes the view available. On failure it returns 0 and publishes NULL. The previous view expires at the start of the next call on that reader. Use one reader per simultaneous consumer and bound incoming record size before requesting a buffer. Copy a view before its expiry if the data must be retained. The reader API is in ../opt5/reader.h. Optimization 1 preserves the Revision 5 wire format and test vectors.
