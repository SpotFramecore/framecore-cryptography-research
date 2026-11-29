#ifndef FCR029_R4_H
#define FCR029_R4_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* FCR-029 Rev4 (candidate). Key 32 or 64 bytes, external nonce 32 bytes, one-shot calls.
 *   r4_aead_seal/open: record S[32] || C || T[16]            (no key commitment)
 *   r4_seal/open:      record S[32] || C || B[32]            (committing)
 * The salt S is drawn inside seal. open checks the whole record before it writes any plaintext; on failure
 * the output buffer is not touched. Return 1 on success, 0 on failure. out must not overlap the inputs, and
 * the inputs must not change during a call. */
#define R4_AEAD_OVERHEAD 48
#define R4_OVERHEAD 64
#define R4_LIMIT ((size_t)1 << 36)
typedef struct r4_key r4_key;
r4_key *r4_create(const uint8_t *key, size_t key_bytes);
void r4_free(r4_key *key);
int r4_seal(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad, size_t an,
            const uint8_t nonce[32]);
int r4_open(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad, size_t an,
            const uint8_t nonce[32]);
int r4_aead_seal(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                 size_t an, const uint8_t nonce[32]);
int r4_aead_open(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                 size_t an, const uint8_t nonce[32]);
/* One-pass open for long records: hashes and decrypts together, so plaintext reaches out before the check is
 * complete; if the check fails, everything written is erased and 0 is returned. Faster than r4_open, which
 * reads the record twice. Use it only where nothing else can read out during the call. */
int r4_open_onepass(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                    size_t an, const uint8_t nonce[32]);
int r4_aead_open_onepass(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                         size_t an, const uint8_t nonce[32]);
/* For tests and known-answer vectors only: seal with a salt chosen by the caller. */
#ifdef R4_TEST_API
int r4_test_seal(const r4_key *, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                 size_t an, const uint8_t nonce[32], const uint8_t salt[32], int commit);
#endif
#ifdef __cplusplus
}
#endif
#endif
