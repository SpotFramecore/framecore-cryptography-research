#ifndef FCR029_R5_H
#define FCR029_R5_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* FCR-029 Rev5 (candidate). Key 32 or 64 bytes, external nonce 32 bytes, one-shot calls.
 *   r5_aead_seal/open: record S[32] || C || T[16]              (no key commitment; identical to Rev4)
 *   r5_seal/open:      record S[32] || C || T[16] || Kc[32]    (committing; Kc = SHA-256(key prefix || nonce || aad))
 * The salt S is drawn inside seal. open checks the whole record before it writes any plaintext; on failure
 * the output buffer is not touched. Return 1 on success, 0 on failure. out must not overlap the inputs, and
 * the inputs must not change during a call. */
#define R5_AEAD_OVERHEAD 48
#define R5_OVERHEAD 80
#define R5_LIMIT ((size_t)1 << 36)
typedef struct r5_key r5_key;
r5_key *r5_create(const uint8_t *key, size_t key_bytes);
void r5_free(r5_key *key);
int r5_seal(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad, size_t an,
            const uint8_t nonce[32]);
int r5_open(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad, size_t an,
            const uint8_t nonce[32]);
int r5_aead_seal(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                 size_t an, const uint8_t nonce[32]);
int r5_aead_open(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                 size_t an, const uint8_t nonce[32]);
/* One-pass open for long records: hashes and decrypts together, so plaintext reaches out before the check is
 * complete; if the check fails, everything written is erased and 0 is returned. Faster than r5_open, which
 * reads the record twice. Use it only where nothing else can read out during the call. */
int r5_open_onepass(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                    size_t an, const uint8_t nonce[32]);
int r5_aead_open_onepass(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                         size_t an, const uint8_t nonce[32]);
/* For tests and known-answer vectors only: seal with a salt chosen by the caller. */
#ifdef R5_TEST_API
int r5_test_seal(const r5_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                 size_t an, const uint8_t nonce[32], const uint8_t salt[32], int commit);
#endif
#ifdef __cplusplus
}
#endif
#endif
