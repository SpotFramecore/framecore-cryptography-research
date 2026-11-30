/* FCR-029 Rev5 (candidate): AVX-512 implementation (VAES, VPCLMULQDQ, AVX512VBMI, SHA-NI).
 * The format is defined by SPEC.md and spec5.py; verify.py checks this file against them.
 * Built on FCR-029 Rev4 Opt1. The AEAD record is the Rev4 record, byte for byte. The committing record is new:
 * S || C || T || Kc with Kc = SHA-256(key prefix || nonce || aad). Kc does not depend on the tag, so it is
 * computed while E16 runs instead of after the tag.
 *
 * Build switches:
 *   -DR5_SIMPLE        no eight-block loops, no register-only short paths, SHA-256 from OpenSSL (second
 *                      implementation for the tests)
 *   -DR5_KARATSUBA     three carry-less multiplications per block in the long loops instead of four, at the
 *                      price of a shuffle and an xor; same result. Which is faster depends on the processor.
 *   -DR5_TEST_API      adds r5_test_seal (salt chosen by the caller) for known-answer tests
 *   Reduced rounds, for cryptanalysis only (attack5/), accepted only together with -DR5_ANALYSIS:
 *   -DR5_P_A=a -DR5_P_MIX=m -DR5_P_B=b   rounds of P before, at and after S5 (default 3, 1, 3)
 *   -DR5_E_ROUNDS=r    rounds of E16 (default 16); rounds 4, 8, 12 are mixing rounds when more rounds follow
 */
#define _DEFAULT_SOURCE
#include "fcr029r5.h"
#include <immintrin.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <pthread.h>
#include <omp.h>

#ifndef R5_P_A
#define R5_P_A 3
#endif
#ifndef R5_P_MIX
#define R5_P_MIX 1
#endif
#ifndef R5_P_B
#define R5_P_B 3
#endif
#ifndef R5_E_ROUNDS
#define R5_E_ROUNDS 16
#endif
#if R5_P_A < 0 || R5_P_A > 3 || R5_P_B < 0 || R5_P_B > 3 || R5_E_ROUNDS < 1 || R5_E_ROUNDS > 16
#error "round counts out of range"
#endif

#if (R5_P_A != 3 || R5_P_B != 3 || R5_P_MIX != 1 || R5_E_ROUNDS != 16) && !defined(R5_ANALYSIS)
#error "reduced rounds are for analysis builds only (-DR5_ANALYSIS)"
#endif

typedef __m512i Q;
typedef __m128i V;
#define X _mm512_xor_si512
#define ENC _mm512_aesenc_epi128
#define ENCLAST _mm512_aesenclast_epi128
#define DEC _mm512_aesdec_epi128
#define DECLAST _mm512_aesdeclast_epi128
#define CL _mm512_clmulepi64_epi128
#define INLINE static inline __attribute__((always_inline))
#define EACH for (int j = 0; j < 8; j++)
INLINE Q X3(Q a, Q b, Q c) { return _mm512_ternarylogic_epi64(a, b, c, 0x96); }
INLINE void zero(void *p, size_t n)
{
    memset(p, 0, n);
    __asm__ volatile("" : : "r"(p) : "memory");
}
/* the same for 64-byte aligned state of a whole number of 64-byte words, without a call */
INLINE void zero64(void *p, size_t n)
{
    for (size_t i = 0; i < n; i += 64) {
        _mm512_store_si512((char *)p + i, _mm512_setzero_si512());
        __asm__ volatile("" : : "r"(p) : "memory");
    }
}

struct r5_key {
    Q ke[3][17];        /* E16 schedules: masks, tail keystream, hash key and tag mask; the keys of the
                           mixing rounds 4, 8, 12 are stored as MixColumns(T1(k)) */
    Q pe[8];            /* pe[1..7] = k1..k7 of P, with pe[4] = MixColumns(T1(k4)) */
    Q pd[8];            /* inverse direction: InvMixColumns(k1..k3), T1(k4), InvMixColumns(k5..k7) */
    uint32_t commit[8]; /* SHA-256 state after the key prefix */
    uint64_t bits;      /* bit length of prefix || nonce, for the one-block commitment */
    uint64_t prefix;    /* bytes hashed into that state */
    void *allocation;
};

/* ---------- S5 through the AES round (tables and derivation: fcr029/gen_tables.py) ---------- */
static const unsigned char idx_t1[64] __attribute__((aligned(64))) = {
    0,16,32,48,1,17,33,49,2,18,34,50,3,19,35,51,4,20,36,52,5,21,37,53,6,22,38,54,7,23,39,55,
    8,24,40,56,9,25,41,57,10,26,42,58,11,27,43,59,12,28,44,60,13,29,45,61,14,30,46,62,15,31,47,63};
static const unsigned char idx_t2[64] __attribute__((aligned(64))) = {
    0,5,10,15,16,21,26,31,32,37,42,47,48,53,58,63,62,1,4,11,14,17,20,27,30,33,36,43,46,49,52,59,
    56,61,2,7,8,13,18,23,24,29,34,39,40,45,50,55,54,57,60,3,6,9,12,19,22,25,28,35,38,41,44,51};
static const unsigned char idx_t1_inverse[64] __attribute__((aligned(64))) = {
    0,4,8,12,16,20,24,28,32,36,40,44,48,52,56,60,1,5,9,13,17,21,25,29,33,37,41,45,49,53,57,61,
    2,6,10,14,18,22,26,30,34,38,42,46,50,54,58,62,3,7,11,15,19,23,27,31,35,39,43,47,51,55,59,63};
static const unsigned char idx_pre[64] __attribute__((aligned(64))) = {
    0,31,42,53,5,16,47,58,10,21,32,63,15,26,37,48,4,19,46,57,9,20,35,62,14,25,36,51,3,30,41,52,
    8,23,34,61,13,24,39,50,2,29,40,55,7,18,45,56,12,27,38,49,1,28,43,54,6,17,44,59,11,22,33,60};
static const unsigned char idx_rho[64] __attribute__((aligned(64))) = {
    0,13,10,7,26,49,20,55,36,33,42,39,62,29,52,23,4,1,14,11,30,53,24,59,40,37,46,43,50,17,56,27,
    8,5,2,15,18,57,28,63,44,41,34,47,54,21,60,31,12,9,6,3,22,61,16,51,32,45,38,35,58,25,48,19};

#define SHUFFLE(table, v) _mm512_permutexvar_epi8(_mm512_load_si512(table), v)
INLINE Q mix_columns(Q y)
{
    const Q none = _mm512_setzero_si512();
    return ENC(DECLAST(y, none), none);
}

/* ---------- E16 on N || S under the three schedules ---------- */
#define E_MIXING(r) (((r) == 4 || (r) == 8 || (r) == 12) && (r) < R5_E_ROUNDS)
#define E_ROUND(r) do { \
        if ((r) <= R5_E_ROUNDS) { \
            if (E_MIXING(r)) { if (masks) a = SHUFFLE(idx_pre, a); b = SHUFFLE(idx_pre, b); e = SHUFFLE(idx_pre, e); } \
            if (masks) a = ENC(a, c->ke[0][r]); \
            b = ENC(b, c->ke[1][r]); e = ENC(e, c->ke[2][r]); \
            if (E_MIXING(r)) { if (masks) a = SHUFFLE(idx_t2, a); b = SHUFFLE(idx_t2, b); e = SHUFFLE(idx_t2, e); } \
        } } while (0)
/* d[0..2] = E16 of nonce || salt under the three schedules; d[0] (the block masks) only if masks is set: a
 * record shorter than one block has no use for it. */
INLINE void derive(const r5_key *c, const uint8_t *nonce, const uint8_t *salt, Q *d, int masks)
{
    Q x = _mm512_inserti64x4(_mm512_castsi256_si512(_mm256_loadu_si256((const __m256i *)nonce)),
                             _mm256_loadu_si256((const __m256i *)salt), 1);
    Q a = X(x, c->ke[0][0]), b = X(x, c->ke[1][0]), e = X(x, c->ke[2][0]);
    /* a mixing round is AESENCLAST + S5 written as one AESENC between two byte shuffles, as in P */
    E_ROUND(1); E_ROUND(2); E_ROUND(3); E_ROUND(4); E_ROUND(5); E_ROUND(6); E_ROUND(7); E_ROUND(8);
    E_ROUND(9); E_ROUND(10); E_ROUND(11); E_ROUND(12); E_ROUND(13); E_ROUND(14); E_ROUND(15); E_ROUND(16);
    d[0] = a; d[1] = b; d[2] = e;
}

/* ---------- E16 together with the commitment ----------
 * Kc = SHA-256(prefix || nonce || aad) does not depend on E16, and E16 does not depend on it. When the AAD
 * fits the nonce's block (at most R5_BIND_INLINE bytes) the hash is one compression, and it is written here
 * between the rounds of E16: sixteen steps of four SHA-256 rounds, one after each round of E16. Issued in
 * this order, the two chains advance together on any core, whatever the size of its scheduler.
 *
 * SHA-NI has no VEX encoding. On Intel processors a legacy SSE instruction that runs while the upper halves
 * of zmm0..zmm15 are in use costs a state transition every time. So E16 lives in zmm16..zmm20 only, whose
 * upper halves do not take part in that, the SHA-256 part uses xmm0..xmm10, and vzeroupper comes first. */
#define R5_BIND_INLINE 23       /* AAD bytes that share the nonce's SHA-256 block */
#if !defined(R5_SIMPLE) && R5_E_ROUNDS == 16
#define R5_BIND_ASM 1
static const uint32_t sha_k[64] __attribute__((aligned(64))) = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
static const uint8_t sha_swap[16] __attribute__((aligned(16))) = {3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12};
/* registers: zmm16, zmm17, zmm18 = the three E16 states; zmm19, zmm20 = the two shuffles of a mixing round;
 * xmm1, xmm2 = SHA-256 state (ABEF, CDGH); xmm3..xmm6 = message words; xmm0, xmm7 = scratch; xmm8 = byte
 * order; xmm9, xmm10 = the state before the block. */
#define A_KEY(i, r) "64*(17*" #i "+" #r ")(%[k])"
#define A_ENC(r, L) L("vaesenc " A_KEY(0, r) ", %%zmm16, %%zmm16\n") \
        "vaesenc " A_KEY(1, r) ", %%zmm17, %%zmm17\n" "vaesenc " A_KEY(2, r) ", %%zmm18, %%zmm18\n"
#define A_MIX(t, L) L("vpermb %%zmm16, %%zmm" #t ", %%zmm16\n") \
        "vpermb %%zmm17, %%zmm" #t ", %%zmm17\n" "vpermb %%zmm18, %%zmm" #t ", %%zmm18\n"
#define A_PLAIN(r, L) A_ENC(r, L)
#define A_MIXING(r, L) A_MIX(19, L) A_ENC(r, L) A_MIX(20, L)
/* four rounds of SHA-256 with message words in w; n = the next register, p = the previous one */
#define A_HEAD(q, w) "movdqa %%xmm" #w ", %%xmm0\n" "paddd 16*" #q "(%[kk]), %%xmm0\n" "sha256rnds2 %%xmm1, %%xmm2\n"
#define A_NEXT(w, n, p) "movdqa %%xmm" #w ", %%xmm7\n" "palignr $4, %%xmm" #p ", %%xmm7\n" \
        "paddd %%xmm7, %%xmm" #n "\n" "sha256msg2 %%xmm" #w ", %%xmm" #n "\n"
#define A_TAIL "pshufd $0x0E, %%xmm0, %%xmm0\n" "sha256rnds2 %%xmm2, %%xmm1\n"
#define A_PREV(w, p) "sha256msg1 %%xmm" #w ", %%xmm" #p "\n"
#define A_Q_FIRST(q, w)         A_HEAD(q, w) A_TAIL                             /* q = 0 */
#define A_Q_EARLY(q, w, p)      A_HEAD(q, w) A_TAIL A_PREV(w, p)                /* q = 1, 2 */
#define A_Q_FULL(q, w, n, p)    A_HEAD(q, w) A_NEXT(w, n, p) A_TAIL A_PREV(w, p) /* q = 3..12 */
#define A_Q_LATE(q, w, n, p)    A_HEAD(q, w) A_NEXT(w, n, p) A_TAIL             /* q = 13, 14 */
#define A_Q_LAST(q, w)          A_HEAD(q, w) A_TAIL                             /* q = 15 */
#define A_YES(text) text
#define A_NO(text) ""
#define DERIVE_BOUND(name, L) \
static __attribute__((noinline)) void name(const r5_key *c, const uint8_t *nonce, const uint8_t *salt, Q *d, \
                                           const uint8_t *half, uint8_t *bind) \
{ \
    __asm__ volatile( \
        "vzeroupper\n" \
        "vmovdqu64 (%[n]), %%ymm16\n" "vinserti64x4 $1, (%[s]), %%zmm16, %%zmm16\n" \
        "vpxorq " A_KEY(1, 0) ", %%zmm16, %%zmm17\n" "vpxorq " A_KEY(2, 0) ", %%zmm16, %%zmm18\n" \
        L("vpxorq " A_KEY(0, 0) ", %%zmm16, %%zmm16\n") \
        "vmovdqa64 (%[pre]), %%zmm19\n" "vmovdqa64 (%[t2]), %%zmm20\n" \
        "movdqa (%[swap]), %%xmm8\n" \
        "movdqu (%[st]), %%xmm1\n" "movdqu 16(%[st]), %%xmm2\n" \
        "pshufd $0xB1, %%xmm1, %%xmm1\n" "pshufd $0x1B, %%xmm2, %%xmm2\n" \
        "movdqa %%xmm1, %%xmm7\n" "palignr $8, %%xmm2, %%xmm1\n" "pblendw $0xF0, %%xmm7, %%xmm2\n" \
        "movdqa %%xmm1, %%xmm9\n" "movdqa %%xmm2, %%xmm10\n" \
        "movdqu (%[n]), %%xmm3\n" "movdqu 16(%[n]), %%xmm4\n" "movdqu (%[h]), %%xmm5\n" "movdqu 16(%[h]), %%xmm6\n" \
        "pshufb %%xmm8, %%xmm3\n" "pshufb %%xmm8, %%xmm4\n" "pshufb %%xmm8, %%xmm5\n" "pshufb %%xmm8, %%xmm6\n" \
        A_PLAIN(1, L)   A_Q_FIRST(0, 3) \
        A_PLAIN(2, L)   A_Q_EARLY(1, 4, 3) \
        A_PLAIN(3, L)   A_Q_EARLY(2, 5, 4) \
        A_MIXING(4, L)  A_Q_FULL(3, 6, 3, 5) \
        A_PLAIN(5, L)   A_Q_FULL(4, 3, 4, 6) \
        A_PLAIN(6, L)   A_Q_FULL(5, 4, 5, 3) \
        A_PLAIN(7, L)   A_Q_FULL(6, 5, 6, 4) \
        A_MIXING(8, L)  A_Q_FULL(7, 6, 3, 5) \
        A_PLAIN(9, L)   A_Q_FULL(8, 3, 4, 6) \
        A_PLAIN(10, L)  A_Q_FULL(9, 4, 5, 3) \
        A_PLAIN(11, L)  A_Q_FULL(10, 5, 6, 4) \
        A_MIXING(12, L) A_Q_FULL(11, 6, 3, 5) \
        A_PLAIN(13, L)  A_Q_FULL(12, 3, 4, 6) \
        A_PLAIN(14, L)  A_Q_LATE(13, 4, 5, 3) \
        A_PLAIN(15, L)  A_Q_LATE(14, 5, 6, 4) \
        A_PLAIN(16, L)  A_Q_LAST(15, 6) \
        L("vmovdqa64 %%zmm16, (%[d])\n") "vmovdqa64 %%zmm17, 64(%[d])\n" "vmovdqa64 %%zmm18, 128(%[d])\n" \
        "paddd %%xmm9, %%xmm1\n" "paddd %%xmm10, %%xmm2\n" \
        "pshufd $0x1B, %%xmm1, %%xmm1\n" "pshufd $0xB1, %%xmm2, %%xmm2\n" \
        "movdqa %%xmm1, %%xmm7\n" "pblendw $0xF0, %%xmm2, %%xmm1\n" "palignr $8, %%xmm7, %%xmm2\n" \
        "pshufb %%xmm8, %%xmm1\n" "pshufb %%xmm8, %%xmm2\n" \
        "movdqu %%xmm1, (%[b])\n" "movdqu %%xmm2, 16(%[b])\n" \
        "vpxorq %%zmm16, %%zmm16, %%zmm16\n" "vpxorq %%zmm17, %%zmm17, %%zmm17\n" "vpxorq %%zmm18, %%zmm18, %%zmm18\n" \
        "pxor %%xmm9, %%xmm9\n" "pxor %%xmm10, %%xmm10\n" \
        : : [k] "r"(c->ke), [n] "r"(nonce), [s] "r"(salt), [d] "r"(d), [h] "r"(half), [b] "r"(bind), \
            [st] "r"(c->commit), [kk] "r"(sha_k), [pre] "r"(idx_pre), [t2] "r"(idx_t2), [swap] "r"(sha_swap) \
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", \
          "xmm13", "xmm14", "xmm15", "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "memory", "cc"); \
}
DERIVE_BOUND(derive_bound, A_YES)
DERIVE_BOUND(derive_bound_short, A_NO)      /* without the block masks */
/* the second half of the SHA-256 block: aad || 80 || 0.. || bit length, for aad of at most 23 bytes */
INLINE void bind_half(const r5_key *c, uint8_t half[32], const uint8_t *aad, size_t an)
{
    /* no masked load when there is nothing to load: with a zero mask and no valid address it would be slow */
    __m256i h = an ? _mm256_maskz_loadu_epi8(((__mmask32)1 << an) - 1, aad) : _mm256_setzero_si256();
    uint64_t bits = __builtin_bswap64(c->bits + 8 * an);
    h = _mm256_mask_blend_epi8((__mmask32)1 << an, h, _mm256_set1_epi8((char)0x80));
    _mm_storeu_si128((V *)half, _mm256_castsi256_si128(h));
    _mm_storeu_si128((V *)(half + 16), _mm_insert_epi64(_mm256_extracti128_si256(h, 1), (long long)bits, 1));
}
#else
#define R5_BIND_ASM 0
#endif

/* ---------- masks: GF(2^512) mod x^512 + x^8 + x^5 + x^2 + 1, exactly as in Rev1 ---------- */
INLINE Q dbl(Q v)
{
    const Q up = _mm512_setr_epi64(7, 0, 1, 2, 3, 4, 5, 6);
    const Q poly = _mm512_setr_epi64(0x125, 1, 1, 1, 1, 1, 1, 1);
    Q carry = _mm512_permutexvar_epi64(up, _mm512_srai_epi64(v, 63));
    return _mm512_ternarylogic_epi64(_mm512_slli_epi64(v, 1), carry, poly, 0x78);
}
INLINE Q mul_x64(Q v)
{
    const Q up = _mm512_setr_epi64(7, 0, 1, 2, 3, 4, 5, 6);
    Q r = _mm512_permutexvar_epi64(up, v);
    V fold = _mm_clmulepi64_si128(_mm512_castsi512_si128(r), _mm_set_epi64x(0, 0x125), 0x00);
    return X(_mm512_maskz_mov_epi64(0xfe, r), _mm512_zextsi128_si512(fold));
}
typedef struct {
    Q base, g[8], step[32];
    size_t steps, group;        /* group = index of the next group of eight blocks */
} Masks;
static void masks_init(Masks *m, Q L, size_t blocks)
{
    m->base = mul_x64(L);
    m->g[0] = _mm512_setzero_si512();
    m->steps = 0;
    m->group = 1;
    if (blocks < 2) return;
    Q p1 = dbl(L), p2 = dbl(p1);
    m->g[1] = L; m->g[2] = p1; m->g[3] = X(L, p1);
    m->g[4] = p2; m->g[5] = X(p2, L); m->g[6] = X(p2, p1); m->g[7] = X3(p2, p1, L);
    Q p = p2, acc = _mm512_setzero_si512();
    size_t groups = (blocks + 7) / 8;
    for (size_t t = 0; ((size_t)1 << t) < groups; t++) {
        p = dbl(p);
        acc = X(acc, p);
        m->step[t] = acc;
        m->steps = t + 1;
    }
}
INLINE void masks_next(Masks *m) { m->base = X(m->base, m->step[__builtin_ctzll(m->group++)]); }
INLINE void masks_clear(Masks *m, size_t blocks)
{
    zero64(m, blocks < 2 ? offsetof(Masks, g) + sizeof(Q) : offsetof(Masks, step) + m->steps * sizeof(Q));
}

/* ---------- P and its inverse ---------- */
INLINE Q p_core(Q x, const Q *k, Q last)
{
    for (int i = 1; i <= R5_P_A; i++) x = ENC(x, k[i]);
    if (R5_P_MIX) x = SHUFFLE(idx_t2, ENC(SHUFFLE(idx_pre, x), k[4]));
    for (int i = 5; i < 5 + R5_P_B; i++) x = ENC(x, k[i]);
    return ENCLAST(x, last);
}
INLINE Q p_inverse(Q y, const Q *k, Q last)
{
    for (int i = 4 + R5_P_B; i >= 5; i--) y = DEC(y, k[i]);
    if (R5_P_MIX) y = SHUFFLE(idx_t1_inverse, DEC(SHUFFLE(idx_rho, y), k[4]));
    for (int i = R5_P_A; i >= 1; i--) y = DEC(y, k[i]);
    return DECLAST(y, last);
}
#define P_ROUNDS_8(x, k) do { \
        for (int i = 1; i <= R5_P_A; i++) EACH x[j] = ENC(x[j], k[i]); \
        if (R5_P_MIX) { EACH x[j] = SHUFFLE(idx_pre, x[j]); EACH x[j] = ENC(x[j], k[4]); EACH x[j] = SHUFFLE(idx_t2, x[j]); } \
        for (int i = 5; i < 5 + R5_P_B; i++) EACH x[j] = ENC(x[j], k[i]); \
    } while (0)
#define P_INVERSE_8(x, k) do { \
        for (int i = 4 + R5_P_B; i >= 5; i--) EACH x[j] = DEC(x[j], k[i]); \
        if (R5_P_MIX) { EACH x[j] = SHUFFLE(idx_rho, x[j]); EACH x[j] = DEC(x[j], k[4]); EACH x[j] = SHUFFLE(idx_t1_inverse, x[j]); } \
        for (int i = R5_P_A; i >= 1; i--) EACH x[j] = DEC(x[j], k[i]); \
    } while (0)

/* ---------- POLYVAL (RFC 8452): dot(a, b) = a * b * x^-128 mod x^128 + x^127 + x^126 + x^121 + 1 ---------- */
#define PV_C 0xC200000000000000ULL          /* x^121 + x^126 + x^127 over x^64 */
/* (lo + mid * x^64 + hi * x^128) * x^-128 mod x^128 + x^127 + x^126 + x^121 + 1: Montgomery reduction in two
 * folds. With p = 1 + c * x^64 + x^128 and A = lo.low * c, the first fold leaves v = lo ^ swap(mid ^ A), whose
 * high half is the word to fold next; the result is hi ^ v ^ v.high * c. The middle part of the product is
 * never split into halves: it goes in through the one swap. */
INLINE V pv_reduce(V lo, V mid, V hi)
{
    const V c = _mm_set_epi64x(0, (long long)PV_C);
    V a = _mm_clmulepi64_si128(lo, c, 0x00);
    V v = _mm_xor_si128(lo, _mm_shuffle_epi32(_mm_xor_si128(mid, a), 0x4e));
    return _mm_ternarylogic_epi64(hi, v, _mm_clmulepi64_si128(v, c, 0x01), 0x96);
}
INLINE V pv_mul(V a, V b)
{
    V lo = _mm_clmulepi64_si128(a, b, 0x00), hi = _mm_clmulepi64_si128(a, b, 0x11);
    V mid = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01), _mm_clmulepi64_si128(a, b, 0x10));
    return pv_reduce(lo, mid, hi);
}
INLINE Q pv_reduce4(Q lo, Q mid, Q hi)      /* the same on four lanes */
{
    const Q c = _mm512_set_epi64(0, (long long)PV_C, 0, (long long)PV_C, 0, (long long)PV_C, 0, (long long)PV_C);
    Q a = CL(lo, c, 0x00);
    Q v = X(lo, _mm512_shuffle_epi32(X(mid, a), 0x4e));
    return X3(hi, v, CL(v, c, 0x01));
}
INLINE Q pv_mul4(Q a, Q b)
{
    Q lo = CL(a, b, 0x00), hi = CL(a, b, 0x11), mid = X(CL(a, b, 0x01), CL(a, b, 0x10));
    return pv_reduce4(lo, mid, hi);
}
INLINE V fold_lanes(Q a)
{
    __m256i u = _mm256_xor_si256(_mm512_castsi512_si256(a), _mm512_extracti64x4_epi64(a, 1));
    return _mm_xor_si128(_mm256_castsi256_si128(u), _mm256_extracti128_si256(u, 1));
}
/* sum of unreduced products, kept as low / middle / high parts on four lanes */
#define PV_ADD(v, key) do { Q v_ = (v), k_ = (key); \
        lo = X(lo, CL(v_, k_, 0x00)); hi = X(hi, CL(v_, k_, 0x11)); \
        mid = X3(mid, CL(v_, k_, 0x01), CL(v_, k_, 0x10)); } while (0)
#define PV_ADD2(v0, key0, v1, key1) do { Q a_ = (v0), b_ = (v1), ka_ = (key0), kb_ = (key1); \
        lo = X3(lo, CL(a_, ka_, 0x00), CL(b_, kb_, 0x00)); hi = X3(hi, CL(a_, ka_, 0x11), CL(b_, kb_, 0x11)); \
        mid = X3(mid, CL(a_, ka_, 0x01), CL(a_, ka_, 0x10)); mid = X3(mid, CL(b_, kb_, 0x01), CL(b_, kb_, 0x10)); } while (0)
#define PV_FINISH() fold_lanes(pv_reduce4(lo, mid, hi))
/* the long loops: two blocks of 64 bytes against table entries j and j + 1 */
#ifdef R5_KARATSUBA
#define PV_HALVES(v) X(v, _mm512_shuffle_epi32(v, 0x4e))
#define PV_LONG2(v0, v1, j) do { Q a_ = (v0), b_ = (v1); \
        lo = X3(lo, CL(a_, key[j], 0x00), CL(b_, key[(j) + 1], 0x00)); \
        hi = X3(hi, CL(a_, key[j], 0x11), CL(b_, key[(j) + 1], 0x11)); \
        mid = X3(mid, CL(PV_HALVES(a_), keyx[j], 0x00), CL(PV_HALVES(b_), keyx[(j) + 1], 0x00)); } while (0)
#define PV_LONG_FINISH() (mid = X3(mid, lo, hi), PV_FINISH())
#else
#define PV_LONG2(v0, v1, j) PV_ADD2(v0, key[j], v1, key[(j) + 1])
#define PV_LONG_FINISH() PV_FINISH()
#endif

/* k[t] = H^(32 - t) for t < 32 (as far as prepared), k[32..35] = 0. A chunk of r blocks uses k[32 - r ...]. */
typedef struct {
    V y;
    V k[36] __attribute__((aligned(64)));
#ifdef R5_KARATSUBA
    Q kx[8];                    /* low half ^ high half of every power, for the long loops */
#endif
    int ready;
} Poly;
static void pv_init(Poly *p, V h, size_t need)      /* need = blocks in the largest chunk, capped at 32 */
{
    /* every table entry is written as part of a whole 64-byte word and the next level is computed from
     * registers: a load never has to wait for several smaller stores */
    Q d0 = _mm512_inserti32x4(_mm512_setzero_si512(), h, 3);
    p->y = _mm_setzero_si128();
    _mm512_store_si512(&p->k[32], _mm512_setzero_si512());
    p->ready = 1;
    if (need >= 2) {
        V h2 = pv_mul(h, h);
        V h3 = pv_mul(h2, h), h4 = pv_mul(h2, h2);
        d0 = _mm512_inserti64x4(_mm512_castsi256_si512(_mm256_inserti128_si256(_mm256_castsi128_si256(h4), h3, 1)),
                                _mm256_inserti128_si256(_mm256_castsi128_si256(h2), h, 1), 1);
        p->ready = 4;
        if (need > 4) {
            Q d1 = pv_mul4(d0, _mm512_broadcast_i32x4(h4));
            _mm512_store_si512(&p->k[24], d1);
            p->ready = 8;
            if (need > 8) {
                Q h8 = _mm512_broadcast_i32x4(_mm512_castsi512_si128(d1));
                Q d2 = pv_mul4(d0, h8), d3 = pv_mul4(d1, h8);
                _mm512_store_si512(&p->k[20], d2); _mm512_store_si512(&p->k[16], d3);
                p->ready = 16;
                if (need > 16) {
                    Q h16 = _mm512_broadcast_i32x4(_mm512_castsi512_si128(d3));
                    _mm512_store_si512(&p->k[12], pv_mul4(d0, h16)); _mm512_store_si512(&p->k[8], pv_mul4(d1, h16));
                    _mm512_store_si512(&p->k[4], pv_mul4(d2, h16)); _mm512_store_si512(&p->k[0], pv_mul4(d3, h16));
                    p->ready = 32;
                }
            }
        }
    }
    _mm512_store_si512(&p->k[28], d0);
    if (p->ready < 32) return;
#ifdef R5_KARATSUBA
    for (int j = 0; j < 8; j++) {
        Q k = _mm512_load_si512(&p->k[4 * j]);
        p->kx[j] = X(k, _mm512_shuffle_epi32(k, 0x4e));
    }
#endif
}
INLINE size_t pv_chunk(const Poly *p) { return (size_t)p->ready; }
INLINE void pv_clear(Poly *p)
{
    size_t first = (32 - (size_t)p->ready) & ~(size_t)3;
    p->y = _mm_setzero_si128();
    zero64(&p->k[first], (32 - first) * 16);
#ifdef R5_KARATSUBA
    zero64(p->kx, sizeof p->kx);
#endif
}
INLINE V pv_mul2(V a, V b, V e, V f)        /* a*b + e*f with one reduction */
{
    V lo = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x00), _mm_clmulepi64_si128(e, f, 0x00));
    V hi = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x11), _mm_clmulepi64_si128(e, f, 0x11));
    V mid = _mm_ternarylogic_epi64(_mm_clmulepi64_si128(a, b, 0x01), _mm_clmulepi64_si128(a, b, 0x10),
                                   _mm_xor_si128(_mm_clmulepi64_si128(e, f, 0x01), _mm_clmulepi64_si128(e, f, 0x10)), 0x96);
    return pv_reduce(lo, mid, hi);
}
/* POLYVAL of at most four blocks held in the lanes of v (the rest of v is zero), without touching memory.
 * Up to three blocks take two multiplications in a row after H is known: (v0*H + v1) and H^2 are computed
 * side by side, then (v0*H + v1)*H^2 + v2*H. */
INLINE V pv_tiny(V h, Q v, size_t total)
{
    V v0 = _mm512_castsi512_si128(v);
    if (total == 1) return pv_mul(v0, h);
    V a = _mm_xor_si128(pv_mul(v0, h), _mm512_extracti32x4_epi32(v, 1));
    if (total == 2) return pv_mul(a, h);
    V h2 = pv_mul(h, h);
    if (total == 3) return pv_mul2(a, h2, _mm512_extracti32x4_epi32(v, 2), h);
    V e = _mm_xor_si128(pv_mul(_mm512_extracti32x4_epi32(v, 2), h), _mm512_extracti32x4_epi32(v, 3));
    return pv_mul(_mm_xor_si128(pv_mul(a, h2), e), h);
}
#define PV_TINY_MAX 48          /* bytes of data that leave room for the length block in four lanes */
#define R5_EARLY 512            /* records up to this length are decrypted before the check completes, into a local buffer */
/* absorbs data zero-padded to a multiple of 16 bytes, then the optional extra block. tail, when given, holds the
 * last partial 64 bytes of data (zero-padded) in a register: seal has just written them with a masked store,
 * and reading them back at once would wait for that store. */
/* Extend the descending H^32..H table to H^128..H for bulk data. */
#ifndef R5_SIMPLE
static void wide_keys(Q k[32],const Poly *p)
{
    memcpy(k+24,p->k,8*sizeof(Q));
    Q factor=_mm512_broadcast_i32x4(p->k[0]);
    for(int j=0;j<8;j++) k[16+j]=pv_mul4(k[24+j],factor);
    factor=pv_mul4(factor,factor);
    for(int j=0;j<16;j++) k[j]=pv_mul4(k[16+j],factor);
}
#endif
static void pv_absorb(Poly *p, const uint8_t *data, size_t len, const V *extra, const Q *tail)
{
    size_t blocks = (len + 15) / 16, cap = pv_chunk(p);
    V y = p->y;
    int pending = extra != NULL;
#ifndef R5_SIMPLE
    if (cap == 32) {
        const Q *key = (const Q *)p->k;
#ifdef R5_KARATSUBA
        const Q *keyx = p->kx;
#endif
        if (len >= 32768) {
            Q wide[32];
            wide_keys(wide,p);
            while(len>=2048) {
                Q lo=_mm512_setzero_si512(), hi=lo, mid=lo;
                for (int j=0;j<32;j+=2) {
                    Q a=_mm512_loadu_si512(data+64*j);
                    if (!j) a=X(a,_mm512_zextsi128_si512(y));
                    PV_ADD2(a,wide[j],_mm512_loadu_si512(data+64*(j+1)),wide[j+1]);
                }
                y=PV_FINISH();
                data+=2048; len-=2048; blocks-=128;
            }
            zero(wide,sizeof wide);
        }
        for (; blocks > 32 || (blocks == 32 && len == 512); blocks -= 32, data += 512, len -= 512) {
            Q lo = _mm512_setzero_si512(), hi = lo, mid = lo;
            PV_LONG2(X(_mm512_loadu_si512(data), _mm512_zextsi128_si512(y)), _mm512_loadu_si512(data + 64), 0);
            PV_LONG2(_mm512_loadu_si512(data + 128), _mm512_loadu_si512(data + 192), 2);
            PV_LONG2(_mm512_loadu_si512(data + 256), _mm512_loadu_si512(data + 320), 4);
            PV_LONG2(_mm512_loadu_si512(data + 384), _mm512_loadu_si512(data + 448), 6);
            y = PV_LONG_FINISH();
        }
    }
#endif
    if (!blocks && pending) {               /* only the length block is left: one multiplication by H */
        p->y = pv_mul(_mm_xor_si128(y, *extra), p->k[31]);
        return;
    }
    while (blocks || pending) {
        size_t r = blocks < cap ? blocks : cap;
        int joined = pending && r == blocks && r < cap;
        size_t total = r + (size_t)joined, bytes = r * 16 < len ? r * 16 : len;
        const V *key = p->k + (32 - total);
        Q lo = _mm512_setzero_si512(), hi = lo, mid = lo;
        for (size_t q = 0; 4 * q < total; q++) {
            size_t off = 64 * q;
            Q v = off + 64 <= bytes ? _mm512_loadu_si512(data + off)
                : off < bytes ? (tail ? *tail : _mm512_maskz_loadu_epi8(((__mmask64)1 << (bytes - off)) - 1, data + off))
                : _mm512_setzero_si512();
            if (joined && r / 4 == q) v = _mm512_mask_broadcast_i32x4(v, (__mmask16)(0xF << (4 * (r & 3))), *extra);
            if (!q) v = X(v, _mm512_zextsi128_si512(y));
            PV_ADD(v, _mm512_loadu_si512(key + 4 * q));
        }
        y = PV_FINISH();
        data += bytes; len -= bytes; blocks -= r;
        if (joined) pending = 0;
    }
    p->y = y;
}

/* ---------- body ---------- */
#ifndef R5_SIMPLE
/* full groups of eight blocks: encrypt and feed the ciphertext to POLYVAL in the same pass */
static void seal_groups(const r5_key *c, Masks *m, Poly *p, uint8_t *out, const uint8_t *in, size_t groups, int more)
{
    const Q *k = c->pe, *key = (const Q *)p->k;
#ifdef R5_KARATSUBA
    const Q *keyx = p->kx;
#endif
    V y = p->y;
    if (groups>=64) {
        Q wide[32];
        wide_keys(wide,p);
        while(groups>=4) {
            Q lo=_mm512_setzero_si512(), hi=lo, mid=lo;
            for(int stripe=0;stripe<4;stripe++) {
                Q x[8], d[8];
                EACH { d[j]=X(m->base,m->g[j]); x[j]=X(_mm512_loadu_si512(in+64*j),d[j]); }
                P_ROUNDS_8(x,k);
                EACH { x[j]=ENCLAST(x[j],d[j]); _mm512_storeu_si512(out+64*j,x[j]); }
                if (!stripe) x[0]=X(x[0],_mm512_zextsi128_si512(y));
                for(int j=0;j<8;j+=2)
                    PV_ADD2(x[j],wide[8*stripe+j],x[j+1],wide[8*stripe+j+1]);
                in+=512; out+=512;
                if (more || groups>4 || stripe<3) masks_next(m);
            }
            groups-=4; y=PV_FINISH();
        }
        zero(wide,sizeof wide);
    }
    for (size_t g = 0; g < groups; g++, in += 512, out += 512) {
        Q x[8], d[8];
        EACH { d[j] = X(m->base, m->g[j]); x[j] = X(_mm512_loadu_si512(in + 64 * j), d[j]); }
        P_ROUNDS_8(x, k);
        EACH { x[j] = ENCLAST(x[j], d[j]); _mm512_storeu_si512(out + 64 * j, x[j]); }
        Q lo = _mm512_setzero_si512(), hi = lo, mid = lo;
        PV_LONG2(X(x[0], _mm512_zextsi128_si512(y)), x[1], 0);
        PV_LONG2(x[2], x[3], 2);
        PV_LONG2(x[4], x[5], 4);
        PV_LONG2(x[6], x[7], 6);
        y = PV_LONG_FINISH();
        if (more || g + 1 < groups) masks_next(m);
    }
    p->y = y;
}
/* the same for the one-pass open: hash the ciphertext groups and decrypt them */
static void open_groups(const r5_key *c, Masks *m, Poly *p, uint8_t *out, const uint8_t *in, size_t groups, int more)
{
    const Q *k = c->pd, *key = (const Q *)p->k;
#ifdef R5_KARATSUBA
    const Q *keyx = p->kx;
#endif
    V y = p->y;
    for (size_t g = 0; g < groups; g++, in += 512, out += 512) {
        Q x[8], d[8];
        EACH x[j] = _mm512_loadu_si512(in + 64 * j);
        Q lo = _mm512_setzero_si512(), hi = lo, mid = lo;
        PV_LONG2(X(x[0], _mm512_zextsi128_si512(y)), x[1], 0);
        PV_LONG2(x[2], x[3], 2);
        PV_LONG2(x[4], x[5], 4);
        PV_LONG2(x[6], x[7], 6);
        y = PV_LONG_FINISH();
        EACH { d[j] = X(m->base, m->g[j]); x[j] = X(x[j], d[j]); }
        P_INVERSE_8(x, k);
        EACH _mm512_storeu_si512(out + 64 * j, DECLAST(x[j], d[j]));
        if (more || g + 1 < groups) masks_next(m);
    }
    p->y = y;
}
#endif
/* blocks one at a time (fewer than eight, or everything in the simple build) */
static void seal_blocks(const r5_key *c, Masks *m, uint8_t *out, const uint8_t *in, size_t blocks, size_t first)
{
    for (size_t j = 0; j < blocks; j++) {
        if (j && !((first + j) & 7)) masks_next(m);
        Q d = X(m->base, m->g[(first + j) & 7]);
        _mm512_storeu_si512(out + 64 * j, p_core(X(_mm512_loadu_si512(in + 64 * j), d), c->pe, d));
    }
}
/* start = blocks already handled by open_groups (a multiple of eight); the masks stand at block start */
static void open_blocks(const r5_key *c, Masks *m, uint8_t *out, const uint8_t *in, size_t blocks, size_t start)
{
    const Q *k = c->pd;
    size_t j = start;
    int positioned = 1;
#ifndef R5_SIMPLE
    for (; blocks - j >= 8; j += 8) {
        Q x[8], d[8];
        const size_t j_ = j;
        if (!positioned) masks_next(m);
        positioned = 0;
        EACH { d[j] = X(m->base, m->g[j]); x[j] = X(_mm512_loadu_si512(in + 64 * (j_ + j)), d[j]); }
        P_INVERSE_8(x, k);
        EACH _mm512_storeu_si512(out + 64 * (j_ + j), DECLAST(x[j], d[j]));
    }
#endif
    for (; j < blocks; j++) {
        if (!(j & 7)) {
            if (!positioned) masks_next(m);
            positioned = 0;
        }
        Q d = X(m->base, m->g[j & 7]);
        _mm512_storeu_si512(out + 64 * j, p_inverse(X(_mm512_loadu_si512(in + 64 * j), d), k, d));
    }
}

/* ---------- one record ---------- */
INLINE V lengths(size_t an, size_t n) { return _mm_set_epi64x((long long)(8 * n), (long long)(8 * an)); }
/* How many powers of H to prepare: more powers mean fewer reductions but cost more per record. */
INLINE size_t chunk_need(size_t an, size_t n)
{
    size_t a = (an + 15) / 16, b = (n + 15) / 16 + 1;
    size_t m = a > b ? a : b;
    return m <= 4 ? m : m <= 16 ? 8 : m <= 48 ? 16 : 32;
}
/* trailer against the expected T (and Kc): one flag, no data-dependent branch or memory access */
INLINE int trailer_ok(const uint8_t *trailer, V tag, const uint8_t *bind, int commit)
{
    V x = _mm_xor_si128(_mm_loadu_si128((const V *)trailer), tag);
    if (commit) {
        V y = _mm_xor_si128(_mm_loadu_si128((const V *)(trailer + 16)), _mm_loadu_si128((const V *)bind));
        V z = _mm_xor_si128(_mm_loadu_si128((const V *)(trailer + 32)), _mm_loadu_si128((const V *)(bind + 16)));
        x = _mm_ternarylogic_epi64(x, y, z, 0xFE);
    }
    return _mm_testz_si128(x, x);
}
/* Kc = SHA-256(prefix || nonce || aad) through OpenSSL: any AAD length */
static void commitment(const r5_key *c, uint8_t out[32], const uint8_t *nonce, const uint8_t *aad, size_t an);
/* d and, for the committing record, Kc at bind; short = no block masks needed */
INLINE void derive_record(const r5_key *c, const uint8_t *nonce, const uint8_t *salt, Q *d, int masks,
                          int commit, const uint8_t *aad, size_t an, uint8_t *bind)
{
#if R5_BIND_ASM
    if (commit && an <= R5_BIND_INLINE) {
        uint8_t half[32];
        bind_half(c, half, aad, an);
        if (masks) derive_bound(c, nonce, salt, d, half, bind);
        else derive_bound_short(c, nonce, salt, d, half, bind);
        return;
    }
    if (commit && an>23 && an<=128) {
        uint8_t first[32]={0}, state[32];
        size_t take=an<32?an:32;
        memcpy(first,aad,take);
        if (take<32) first[take]=0x80;
        if (masks) derive_bound(c,nonce,salt,d,first,state);
        else derive_bound_short(c,nonce,salt,d,first,state);
        SHA256_CTX sc={0};
        for (int i=0;i<8;i++) {
            uint32_t word;
            memcpy(&word,state+4*i,4); sc.h[i]=__builtin_bswap32(word);
        }
        if (an<32) {
            uint8_t final[64]={0};
            uint64_t bits=__builtin_bswap64(c->bits+8*an);
            memcpy(final+56,&bits,8); SHA256_Transform(&sc,final);
            for (int i=0;i<8;i++) {
                uint32_t word=__builtin_bswap32(sc.h[i]); memcpy(bind+4*i,&word,4);
            }
        } else {
            sc.Nl=(uint32_t)((c->prefix+64)*8); sc.md_len=32;
            if(an>32) SHA256_Update(&sc,aad+32,an-32);
            SHA256_Final(bind,&sc);
        }
        zero(state,sizeof state); zero(&sc,sizeof sc);
        return;
    }
#endif
    if (commit) commitment(c, bind, nonce, aad, an);
    derive(c, nonce, salt, d, masks);
}
/* encrypts n bytes into out and writes the trailer: T = POLYVAL ^ W, then Kc for the committing record */
static void seal_record(const r5_key *c, uint8_t *out, const uint8_t *in, size_t n, const uint8_t *aad, size_t an,
                        const uint8_t *nonce, const uint8_t *salt, uint8_t *trailer, int commit)
{
    Q d[3];
    Poly p;
    size_t full = n / 64, tail = n % 64, done = 0;
    V len = lengths(an, n);
#ifndef R5_SIMPLE
    if (!an && n <= PV_TINY_MAX) {          /* short record: ciphertext and length block in one register */
        derive_record(c, nonce, salt, d, 0, commit, NULL, 0, trailer + 16);
        __mmask64 keep = ((__mmask64)1 << n) - 1;
        Q o = _mm512_maskz_mov_epi8(keep, X(_mm512_maskz_loadu_epi8(keep, in), d[1]));
        size_t blocks = (n + 15) / 16;
        _mm512_mask_storeu_epi8(out, keep, o);
        o = _mm512_mask_broadcast_i32x4(o, (__mmask16)(0xF << (4 * blocks)), len);
        V y = pv_tiny(_mm512_castsi512_si128(d[2]), o, blocks + 1);
        _mm_storeu_si128((V *)trailer, _mm_xor_si128(y, _mm512_extracti32x4_epi32(d[2], 1)));
        zero64(d, sizeof d);
        return;
    }
#endif
    derive_record(c, nonce, salt, d, 1, commit, aad, an, trailer + 16);
    pv_init(&p, _mm512_castsi512_si128(d[2]), chunk_need(an, n));
    if (an) pv_absorb(&p, aad, an, NULL, NULL);
    if (full) {
        Masks m;
        masks_init(&m, d[0], full);
#ifndef R5_SIMPLE
        if (full >= 16) {
            done = full & ~(size_t)7;
            seal_groups(c, &m, &p, out, in, done / 8, done < full);
        }
#endif
        seal_blocks(c, &m, out + 64 * done, in + 64 * done, full - done, done);
        masks_clear(&m, full);
    }
    Q last = _mm512_setzero_si512();
    if (tail) {
        __mmask64 keep = ((__mmask64)1 << tail) - 1;
        last = _mm512_maskz_mov_epi8(keep, X(_mm512_maskz_loadu_epi8(keep, in + 64 * full), d[1]));
        _mm512_mask_storeu_epi8(out + 64 * full, keep, last);
    }
    pv_absorb(&p, out + 64 * done, n - 64 * done, &len, tail ? &last : NULL);
    _mm_storeu_si128((V *)trailer, _mm_xor_si128(p.y, _mm512_extracti32x4_epi32(d[2], 1)));
    zero64(d, sizeof d);
    pv_clear(&p);
}
/* checks the trailer of a record and, only if it is right, writes the plaintext */
#include "bulk.inc"
static int open_record(const r5_key *c, uint8_t *out, const uint8_t *body, size_t n, const uint8_t *aad, size_t an,
                       const uint8_t *nonce, const uint8_t *salt, const uint8_t *trailer, int commit, int one_pass)
{
    Q d[3];
    Poly p;
    Masks m;
    uint8_t expect[48];                     /* Kc at offset 16 */
    size_t full = n / 64, tail = n % 64, done = 0;
    V len = lengths(an, n);
    if (!one_pass && n >= (4u<<20) && !omp_in_parallel() && omp_get_max_threads()>=2)
        return bulk_open(c,out,body,n,aad,an,nonce,salt,trailer,commit);
    derive_record(c, nonce, salt, d, 1, commit, aad, an, expect + 16);
    if (full) masks_init(&m, d[0], full);
    /* A short record is decrypted into a local buffer while the check is still being computed, and copied
     * out only if the check succeeds: the caller's buffer stays untouched until then, and the decryption
     * does not have to wait for the hash and the commitment. */
    uint8_t early[R5_EARLY] __attribute__((aligned(64)));
    int ahead = n <= R5_EARLY;
    if (ahead) {
        if (full) open_blocks(c, &m, early, body, full, 0);
        if (tail) {
            __mmask64 keep = ((__mmask64)1 << tail) - 1;
            _mm512_mask_storeu_epi8(early + 64 * full, keep, X(_mm512_maskz_loadu_epi8(keep, body + 64 * full), d[1]));
        }
    }
    {
        pv_init(&p, _mm512_castsi512_si128(d[2]), chunk_need(an, n));
        if (an) pv_absorb(&p, aad, an, NULL, NULL);
#ifndef R5_SIMPLE
        if (one_pass && full >= 16) {       /* hash and decrypt the full groups together */
            done = full & ~(size_t)7;
            open_groups(c, &m, &p, out, body, done / 8, done < full);
        }
#endif
        pv_absorb(&p, body + 64 * done, n - 64 * done, &len, NULL);
    }
    int ok = trailer_ok(trailer, _mm_xor_si128(p.y, _mm512_extracti32x4_epi32(d[2], 1)), expect + 16, commit);
    if (ahead) {
        if (ok && n) memcpy(out, early, n);
        zero(early, n);
    } else if (ok) {
        if (full) open_blocks(c, &m, out, body, full, done);
        if (tail) {
            __mmask64 keep = ((__mmask64)1 << tail) - 1;
            Q t = _mm512_maskz_loadu_epi8(keep, body + 64 * full);
            _mm512_mask_storeu_epi8(out + 64 * full, keep, X(t, d[1]));
        }
    } else if (done) {
        zero(out, 64 * done);               /* only the one-pass open has written anything */
    }
    if (full) masks_clear(&m, full);
    zero64(d, sizeof d);
    pv_clear(&p);
    zero(expect, sizeof expect);
    return ok;
}

static void commitment(const r5_key *c, uint8_t out[32], const uint8_t *nonce, const uint8_t *aad, size_t an)
{
    SHA256_CTX s;
    memcpy(s.h, c->commit, sizeof c->commit);
    s.Nl = (uint32_t)(c->prefix << 3);
    s.Nh = 0;
    s.num = 0;
    s.md_len = SHA256_DIGEST_LENGTH;
    SHA256_Update(&s, nonce, 32);
    if (an) SHA256_Update(&s, aad, an);
    SHA256_Final(out, &s);
    zero(&s, sizeof s);
}

#ifdef FCR_OS_SALT
#include "../opt3/os_salt.h"
#define new_salt fcr_os_salt
#else
/* ---------- salts ----------
 * A salt has to be different for every record; it is public and need not be unpredictable. Each thread keeps
 * a 64 KiB pool: a fresh 32-byte seed from RAND_bytes is expanded with AES-256-CTR (OpenSSL), the seed is
 * erased, and the pool is handed out 32 bytes at a time. The pool is marked MADV_WIPEONFORK, so a child
 * process sees it empty and refills it from a new seed: parent and child never share salts. If the mark is
 * not available every salt comes straight from RAND_bytes. */
#define SALT_POOL 65536
static __thread struct { uint8_t *pool; int direct; } salts;      /* one lookup of thread-local storage per salt */
static pthread_key_t pool_owner;
static pthread_once_t owner_once=PTHREAD_ONCE_INIT;
static int owner_error;
static void release_pool(void *p)
{
    munmap(p,SALT_POOL);
}
static void create_owner(void)
{
    owner_error=pthread_key_create(&pool_owner,release_pool);
}
static int salt_refill(uint8_t *pool)
{
    uint8_t seed[32], iv[16] = {0};
    int len, ok = 0;
    EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new();
    if (e && RAND_bytes(seed, sizeof seed) == 1) {
        memset(pool + 64, 0, SALT_POOL - 64);
        ok = EVP_EncryptInit_ex(e, EVP_aes_256_ctr(), NULL, seed, iv) &&
             EVP_EncryptUpdate(e, pool + 64, &len, pool + 64, SALT_POOL - 64);
    }
    EVP_CIPHER_CTX_free(e);
    zero(seed, sizeof seed);
    return ok;
}
static __attribute__((noinline)) int new_salt_slow(uint8_t out[32])
{
    if (!salts.pool && !salts.direct) {
        uint8_t *p = mmap(NULL, SALT_POOL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) salts.direct = 1;
        else if (madvise(p, SALT_POOL, MADV_WIPEONFORK)) { munmap(p, SALT_POOL); salts.direct = 1; }
        else if (pthread_once(&owner_once,create_owner) || owner_error ||
                 pthread_setspecific(pool_owner,p)) { munmap(p,SALT_POOL); salts.direct=1; }
        else salts.pool = p;
    }
    if (salts.direct) return RAND_bytes(out, 32) == 1;
    uint32_t left;
    memcpy(&left, salts.pool, 4);               /* zero in a fresh pool and in a child after fork */
    if (!left) {
        if (!salt_refill(salts.pool)) return 0;
        left = SALT_POOL - 64;
    }
    left -= 32;
    memcpy(out, salts.pool + 64 + left, 32);
    memset(salts.pool + 64 + left, 0, 32);
    memcpy(salts.pool, &left, 4);
    return 1;
}
INLINE int new_salt(uint8_t out[32])
{
    uint8_t *pool = salts.pool;
    uint32_t left;
    if (__builtin_expect(!pool, 0)) return new_salt_slow(out);
    memcpy(&left, pool, 4);
    if (__builtin_expect(!left, 0)) return new_salt_slow(out);
    left -= 32;
    /* one 32-byte store: E16 reads the salt back from out as one 32-byte load */
    _mm256_storeu_si256((__m256i *)out, _mm256_loadu_si256((const __m256i *)(pool + 64 + left)));
    _mm256_storeu_si256((__m256i *)(pool + 64 + left), _mm256_setzero_si256());
    memcpy(pool, &left, 4);
    return 1;
}
#endif


/* ---------- public interface ---------- */
static int overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (!an || !bn) return 0;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}
static int valid(const r5_key *c, const uint8_t *out, size_t cap, size_t on, const uint8_t *in, size_t inlen,
                 const uint8_t *aad, size_t an, const uint8_t *nonce)
{
    return c && nonce && an <= R5_LIMIT && (!an || aad) && (!on || out) && (!inlen || in) && cap >= on &&
           !overlap(out, on, in, inlen) && !overlap(out, on, aad, an) && !overlap(out, on, nonce, 32) &&
           !overlap(out, on, c, sizeof *c);
}
static int seal_any(const r5_key *c, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                    size_t an, const uint8_t *nonce, const uint8_t *salt, int commit)
{
    size_t trailer = commit ? 48 : 16;
    if (n > R5_LIMIT || !valid(c, out, cap, n + 32 + trailer, in, n, aad, an, nonce)) return 0;
    if (salt) memcpy(out, salt, 32);
    else if (!new_salt(out)) return 0;
    seal_record(c, out + 32, in, n, aad, an, nonce, out, out + 32 + n, commit);
    return 1;
}
/* Keep the decrypted short tail in a register until its trailer matches. */
#ifndef R5_SIMPLE
static int open_tiny(const r5_key *c,uint8_t *out,const uint8_t *wire,
                     size_t n,const uint8_t *nonce,int commit)
{
    Q d[3];
    uint8_t expected[48];
    derive_record(c,nonce,wire,d,0,commit,NULL,0,expected+16);
    __mmask64 keep=((__mmask64)1<<n)-1;
    Q ciphertext=_mm512_maskz_loadu_epi8(keep,wire+32);
    size_t count=(n+15)/16;
    Q packed=_mm512_mask_broadcast_i32x4(ciphertext,(__mmask16)(15u<<(4*count)),lengths(0,n));
    V y=pv_tiny(_mm512_castsi512_si128(d[2]),packed,count+1);
    int ok=trailer_ok(wire+n+32,_mm_xor_si128(y,_mm512_extracti32x4_epi32(d[2],1)),expected+16,commit);
    if (ok && n) _mm512_mask_storeu_epi8(out,keep,X(ciphertext,d[1]));
    zero64(d,sizeof d); zero(expected,sizeof expected);
    return ok;
}
#endif
static int open_any(const r5_key *c, uint8_t *out, size_t cap, const uint8_t *in, size_t inlen, const uint8_t *aad,
                    size_t an, const uint8_t *nonce, int commit, int one_pass)
{
    size_t trailer = commit ? 48 : 16;
    if (inlen < 32 + trailer || inlen - 32 - trailer > R5_LIMIT) return 0;
    size_t n = inlen - 32 - trailer;
    if (!valid(c, out, cap, n, in, inlen, aad, an, nonce)) return 0;
#ifndef R5_SIMPLE
    if (!an && n<=PV_TINY_MAX) return open_tiny(c,out,in,n,nonce,commit);
#endif
    return open_record(c, out, in + 32, n, aad, an, nonce, in, in + 32 + n, commit, one_pass);
}
int r5_seal(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
            const uint8_t nonce[32]) { return seal_any(c, o, cap, i, n, a, an, nonce, NULL, 1); }
int r5_open(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
            const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 1, 0); }
int r5_aead_seal(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                 const uint8_t nonce[32]) { return seal_any(c, o, cap, i, n, a, an, nonce, NULL, 0); }
int r5_aead_open(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                 const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 0, 0); }
int r5_open_onepass(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                    const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 1, 1); }
int r5_aead_open_onepass(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a,
                         size_t an, const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 0, 1); }
#ifdef R5_TEST_API
int r5_test_seal(const r5_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                 const uint8_t nonce[32], const uint8_t salt[32], int commit)
{ return salt ? seal_any(c, o, cap, i, n, a, an, nonce, salt, commit) : 0; }

#endif

/* SHAKE256("FCR029-R4-KDF" || 00 || role || key length || key) */
static int kdf(uint8_t *out, size_t on, const uint8_t *key, size_t kn, int role)
{
    static const uint8_t label[] = "FCR029-R4-KDF";
    uint8_t header[2] = {(uint8_t)role, (uint8_t)kn};
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (!m) return 0;
    int ok = EVP_DigestInit_ex(m, EVP_shake256(), NULL) && EVP_DigestUpdate(m, label, sizeof label) &&
             EVP_DigestUpdate(m, header, sizeof header) && EVP_DigestUpdate(m, key, kn) &&
             EVP_DigestFinalXOF(m, out, on);
    EVP_MD_CTX_free(m);
    return ok;
}
static Q inverse_mix_columns(Q k)
{
    V lane[4];
    _mm512_storeu_si512(lane, k);
    for (int i = 0; i < 4; i++) lane[i] = _mm_aesimc_si128(lane[i]);
    k = _mm512_loadu_si512(lane);
    zero(lane, sizeof lane);
    return k;
}
r5_key *r5_create(const uint8_t *key, size_t kn)
{
    if (!key || (kn != 32 && kn != 64)) return NULL;
    void *p = calloc(1, sizeof(r5_key) + 63);
    if (!p) return NULL;
    r5_key *c = (r5_key *)(((uintptr_t)p + 63) & ~(uintptr_t)63);
    c->allocation = p;
    uint8_t material[1088], prefix[128] = "FCR029-R5-COMMIT";
    SHA256_CTX s;
    int ok = 1;
    for (int role = 1; ok && role <= 3; role++) {
        ok = kdf(material, 1088, key, kn, role);
        for (int i = 0; ok && i < 17; i++) {
            Q k = _mm512_loadu_si512(material + 64 * i);
            c->ke[role - 1][i] = E_MIXING(i) ? mix_columns(SHUFFLE(idx_t1, k)) : k;
        }
    }
    ok = ok && kdf(material, 448, key, kn, 4);
    if (ok) {
        for (int i = 1; i <= 7; i++) {
            Q k = _mm512_loadu_si512(material + 64 * (i - 1));
            c->pe[i] = i == 4 ? mix_columns(SHUFFLE(idx_t1, k)) : k;
            c->pd[i] = i == 4 ? SHUFFLE(idx_t1, k) : inverse_mix_columns(k);
        }
        prefix[17] = (uint8_t)kn;
        memcpy(prefix + 18, key, kn);
        c->prefix = kn == 32 ? 64 : 128;
        c->bits = 8 * (c->prefix + 32);
        ok = SHA256_Init(&s) && SHA256_Update(&s, prefix, c->prefix);
        memcpy(c->commit, s.h, sizeof c->commit);
    }
    zero(material, sizeof material);
    zero(prefix, sizeof prefix);
    zero(&s, sizeof s);
    if (!ok) { r5_free(c); return NULL; }
    return c;
}
void r5_free(r5_key *c)
{
    if (!c) return;
    void *p = c->allocation;
    zero(c, sizeof *c);
    free(p);
}

#ifdef FCR_BATCH
#include "../gen29-r5-opt5/batch.inc"
#endif
