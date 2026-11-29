/* FCR-029 Rev4 (candidate): AVX-512 implementation (VAES, GFNI not needed, VPCLMULQDQ, AVX512VBMI).
 * The format is defined by SPEC.md and spec4.py; verify.py checks this file against them.
 *
 * Build switches:
 *   -DR4_SIMPLE        no eight-block loops (second implementation for the tests)
 *   -DR4_KARATSUBA     three carry-less multiplications per block in the long loops instead of four, at the
 *                      price of a shuffle and an xor; same result. Which is faster depends on the processor.
 *   Reduced rounds, for cryptanalysis only (attack4/); the defaults are the specified cipher:
 *   -DR4_P_A=a -DR4_P_MIX=m -DR4_P_B=b   rounds of P before, at and after S5 (default 3, 1, 3)
 *   -DR4_E_ROUNDS=r    rounds of E16 (default 16); rounds 4, 8, 12 are mixing rounds when more rounds follow
 */
#define _DEFAULT_SOURCE
#include "fcr029r4.h"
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

#ifndef R4_P_A
#define R4_P_A 3
#endif
#ifndef R4_P_MIX
#define R4_P_MIX 1
#endif
#ifndef R4_P_B
#define R4_P_B 3
#endif
#ifndef R4_E_ROUNDS
#define R4_E_ROUNDS 16
#endif
#if R4_P_A < 0 || R4_P_A > 3 || R4_P_B < 0 || R4_P_B > 3 || R4_E_ROUNDS < 1 || R4_E_ROUNDS > 16
#error "round counts out of range"
#endif

#if R4_P_A!=3 || R4_P_B!=3 || R4_P_MIX!=1 || R4_E_ROUNDS!=16
#error "Opt1 requires the full Rev4 round count"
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

struct r4_key {
    Q ke[3][17];        /* E16 schedules: masks, tail keystream, hash key and tag mask; the keys of the
                           mixing rounds 4, 8, 12 are stored as MixColumns(T1(k)) */
    Q pe[8];            /* pe[1..7] = k1..k7 of P, with pe[4] = MixColumns(T1(k4)) */
    Q pd[8];            /* inverse direction: InvMixColumns(k1..k3), T1(k4), InvMixColumns(k5..k7) */
    uint32_t commit[8]; /* SHA-256 state after the key prefix */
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
#define E_MIXING(r) (((r) == 4 || (r) == 8 || (r) == 12) && (r) < R4_E_ROUNDS)
INLINE void derive(const r4_key *c, const uint8_t *nonce, const uint8_t *salt, Q *d)
{
    Q x = _mm512_inserti64x4(_mm512_castsi256_si512(_mm256_loadu_si256((const __m256i *)nonce)),
                             _mm256_loadu_si256((const __m256i *)salt), 1);
    Q a = X(x, c->ke[0][0]), b = X(x, c->ke[1][0]), e = X(x, c->ke[2][0]);
    for (int r = 1; r <= R4_E_ROUNDS; r++) {
        int mixing = E_MIXING(r);       /* AESENCLAST + S5 as one AESENC between two byte shuffles, as in P */
        if (mixing) { a = SHUFFLE(idx_pre, a); b = SHUFFLE(idx_pre, b); e = SHUFFLE(idx_pre, e); }
        a = ENC(a, c->ke[0][r]); b = ENC(b, c->ke[1][r]); e = ENC(e, c->ke[2][r]);
        if (mixing) { a = SHUFFLE(idx_t2, a); b = SHUFFLE(idx_t2, b); e = SHUFFLE(idx_t2, e); }
    }
    d[0] = a; d[1] = b; d[2] = e;
}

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
    zero(m, blocks < 2 ? offsetof(Masks, g) + sizeof(Q) : offsetof(Masks, step) + m->steps * sizeof(Q));
}

/* ---------- P and its inverse ---------- */
INLINE Q p_core(Q x, const Q *k, Q last)
{
    for (int i = 1; i <= R4_P_A; i++) x = ENC(x, k[i]);
    if (R4_P_MIX) x = SHUFFLE(idx_t2, ENC(SHUFFLE(idx_pre, x), k[4]));
    for (int i = 5; i < 5 + R4_P_B; i++) x = ENC(x, k[i]);
    return ENCLAST(x, last);
}
INLINE Q p_inverse(Q y, const Q *k, Q last)
{
    for (int i = 4 + R4_P_B; i >= 5; i--) y = DEC(y, k[i]);
    if (R4_P_MIX) y = SHUFFLE(idx_t1_inverse, DEC(SHUFFLE(idx_rho, y), k[4]));
    for (int i = R4_P_A; i >= 1; i--) y = DEC(y, k[i]);
    return DECLAST(y, last);
}
#define P_ROUNDS_8(x, k) do { \
        for (int i = 1; i <= R4_P_A; i++) EACH x[j] = ENC(x[j], k[i]); \
        if (R4_P_MIX) { EACH x[j] = SHUFFLE(idx_pre, x[j]); EACH x[j] = ENC(x[j], k[4]); EACH x[j] = SHUFFLE(idx_t2, x[j]); } \
        for (int i = 5; i < 5 + R4_P_B; i++) EACH x[j] = ENC(x[j], k[i]); \
    } while (0)
#define P_INVERSE_8(x, k) do { \
        for (int i = 4 + R4_P_B; i >= 5; i--) EACH x[j] = DEC(x[j], k[i]); \
        if (R4_P_MIX) { EACH x[j] = SHUFFLE(idx_rho, x[j]); EACH x[j] = DEC(x[j], k[4]); EACH x[j] = SHUFFLE(idx_t1_inverse, x[j]); } \
        for (int i = R4_P_A; i >= 1; i--) EACH x[j] = DEC(x[j], k[i]); \
    } while (0)

/* ---------- POLYVAL (RFC 8452): dot(a, b) = a * b * x^-128 mod x^128 + x^127 + x^126 + x^121 + 1 ---------- */
#define PV_C 0xC200000000000000ULL          /* x^121 + x^126 + x^127 over x^64 */
INLINE V pv_reduce(V t0, V t1)              /* (t1 : t0) * x^-128, a Montgomery reduction in two folds */
{
    const V c = _mm_set_epi64x(0, (long long)PV_C);
    V a = _mm_clmulepi64_si128(t0, c, 0x00);
    V b = _mm_clmulepi64_si128(_mm_xor_si128(t0, _mm_slli_si128(a, 8)), c, 0x01);
    return _mm_ternarylogic_epi64(_mm_xor_si128(t1, t0), _mm_shuffle_epi32(a, 0x4e), b, 0x96);
}
INLINE V pv_mul(V a, V b)
{
    V lo = _mm_clmulepi64_si128(a, b, 0x00), hi = _mm_clmulepi64_si128(a, b, 0x11);
    V mid = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01), _mm_clmulepi64_si128(a, b, 0x10));
    return pv_reduce(_mm_xor_si128(lo, _mm_slli_si128(mid, 8)), _mm_xor_si128(hi, _mm_srli_si128(mid, 8)));
}
INLINE Q pv_reduce4(Q t0, Q t1)             /* the same on four lanes */
{
    const Q c = _mm512_set_epi64(0, (long long)PV_C, 0, (long long)PV_C, 0, (long long)PV_C, 0, (long long)PV_C);
    Q a = CL(t0, c, 0x00);
    Q b = CL(X(t0, _mm512_bslli_epi128(a, 8)), c, 0x01);
    return X3(X(t1, t0), _mm512_shuffle_epi32(a, 0x4e), b);
}
INLINE Q pv_mul4(Q a, Q b)
{
    Q lo = CL(a, b, 0x00), hi = CL(a, b, 0x11), mid = X(CL(a, b, 0x01), CL(a, b, 0x10));
    return pv_reduce4(X(lo, _mm512_bslli_epi128(mid, 8)), X(hi, _mm512_bsrli_epi128(mid, 8)));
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
#define PV_FINISH() fold_lanes(pv_reduce4(X(lo, _mm512_bslli_epi128(mid, 8)), X(hi, _mm512_bsrli_epi128(mid, 8))))
/* the long loops: two blocks of 64 bytes against table entries j and j + 1 */
#ifdef R4_KARATSUBA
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
#ifdef R4_KARATSUBA
    Q kx[8];                    /* low half ^ high half of every power, for the long loops */
#endif
    int ready;
} Poly;
static void pv_init(Poly *p, V h, size_t need)      /* need = blocks in the largest chunk, capped at 32 */
{
    p->y = _mm_setzero_si128();
    _mm512_store_si512(&p->k[32], _mm512_setzero_si512());
    p->k[31] = h;
    p->ready = 1;
    if (need < 2) return;
    V h2 = pv_mul(h, h);
    p->k[30] = h2; p->k[29] = pv_mul(h2, h); p->k[28] = pv_mul(h2, h2);
    p->ready = 4;
    if (need <= 4) return;
    Q d0 = _mm512_load_si512(&p->k[28]);
    Q d1 = pv_mul4(d0, _mm512_broadcast_i32x4(p->k[28]));
    _mm512_store_si512(&p->k[24], d1);
    p->ready = 8;
    if (need <= 8) return;
    Q h8 = _mm512_broadcast_i32x4(_mm512_castsi512_si128(d1));
    Q d2 = pv_mul4(d0, h8), d3 = pv_mul4(d1, h8);
    _mm512_store_si512(&p->k[20], d2); _mm512_store_si512(&p->k[16], d3);
    p->ready = 16;
    if (need <= 16) return;
    Q h16 = _mm512_broadcast_i32x4(_mm512_castsi512_si128(d3));
    _mm512_store_si512(&p->k[12], pv_mul4(d0, h16)); _mm512_store_si512(&p->k[8], pv_mul4(d1, h16));
    _mm512_store_si512(&p->k[4], pv_mul4(d2, h16)); _mm512_store_si512(&p->k[0], pv_mul4(d3, h16));
    p->ready = 32;
#ifdef R4_KARATSUBA
    for (int j = 0; j < 8; j++) {
        Q k = _mm512_load_si512(&p->k[4 * j]);
        p->kx[j] = X(k, _mm512_shuffle_epi32(k, 0x4e));
    }
#endif
}
INLINE size_t pv_chunk(const Poly *p) { return (size_t)p->ready; }
/* POLYVAL of at most four blocks held in the lanes of v (the rest of v is zero), without touching memory */
INLINE V pv_tiny(V h, Q v, size_t total)
{
    Q key = _mm512_zextsi128_si512(h);
    if (total > 1) {
        V h2 = pv_mul(h, h);
        key = _mm512_inserti32x4(_mm512_zextsi128_si512(h2), h, 1);
        if (total > 2) {
            V h3 = pv_mul(h2, h);
            key = _mm512_inserti32x4(_mm512_inserti32x4(_mm512_zextsi128_si512(h3), h2, 1), h, 2);
            if (total > 3) key = _mm512_inserti32x4(_mm512_alignr_epi64(key, key, 6), pv_mul(h2, h2), 0);
        }
    }
    Q lo = _mm512_setzero_si512(), hi = lo, mid = lo;
    PV_ADD(v, key);
    return PV_FINISH();
}
#define PV_TINY_MAX 48          /* bytes of data that leave room for the length block in four lanes */
#define R4_EARLY 512            /* records up to this length are decrypted before the check completes, into a local buffer */
/* absorbs data zero-padded to a multiple of 16 bytes, then the optional extra block. tail, when given, holds the
 * last partial 64 bytes of data (zero-padded) in a register: seal has just written them with a masked store,
 * and reading them back at once would wait for that store. */
/* Extend the descending H^32..H table to H^128..H for bulk data. */
static void wide_keys(Q k[32],const Poly *p)
{
    memcpy(k+24,p->k,8*sizeof(Q));
    Q factor=_mm512_broadcast_i32x4(p->k[0]);
    for(int j=0;j<8;j++) k[16+j]=pv_mul4(k[24+j],factor);
    factor=pv_mul4(factor,factor);
    for(int j=0;j<16;j++) k[j]=pv_mul4(k[16+j],factor);
}
static void pv_absorb(Poly *p, const uint8_t *data, size_t len, const V *extra, const Q *tail)
{
    size_t blocks = (len + 15) / 16, cap = pv_chunk(p);
    V y = p->y;
    int pending = extra != NULL;
#ifndef R4_SIMPLE
    if (cap == 32) {
        const Q *key = (const Q *)p->k;
#ifdef R4_KARATSUBA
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
#ifndef R4_SIMPLE
/* full groups of eight blocks: encrypt and feed the ciphertext to POLYVAL in the same pass */
static void seal_groups(const r4_key *c, Masks *m, Poly *p, uint8_t *out, const uint8_t *in, size_t groups, int more)
{
    const Q *k = c->pe, *key = (const Q *)p->k;
#ifdef R4_KARATSUBA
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
static void open_groups(const r4_key *c, Masks *m, Poly *p, uint8_t *out, const uint8_t *in, size_t groups, int more)
{
    const Q *k = c->pd, *key = (const Q *)p->k;
#ifdef R4_KARATSUBA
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
static void seal_blocks(const r4_key *c, Masks *m, uint8_t *out, const uint8_t *in, size_t blocks, size_t first)
{
    for (size_t j = 0; j < blocks; j++) {
        if (j && !((first + j) & 7)) masks_next(m);
        Q d = X(m->base, m->g[(first + j) & 7]);
        _mm512_storeu_si512(out + 64 * j, p_core(X(_mm512_loadu_si512(in + 64 * j), d), c->pe, d));
    }
}
/* start = blocks already handled by open_groups (a multiple of eight); the masks stand at block start */
static void open_blocks(const r4_key *c, Masks *m, uint8_t *out, const uint8_t *in, size_t blocks, size_t start)
{
    const Q *k = c->pd;
    size_t j = start;
    int positioned = 1;
#ifndef R4_SIMPLE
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
/* encrypts n bytes into out and returns the 16-byte tag T = POLYVAL ^ W */
static void seal_record(const r4_key *c, uint8_t *out, const uint8_t *in, size_t n, const uint8_t *aad, size_t an,
                        const uint8_t *nonce, const uint8_t *salt, uint8_t tag[16])
{
    Q d[3];
    Poly p;
    size_t full = n / 64, tail = n % 64, done = 0;
    V len = lengths(an, n);
    derive(c, nonce, salt, d);
    if (!an && n <= PV_TINY_MAX) {          /* short record: ciphertext and length block in one register */
        __mmask64 keep = ((__mmask64)1 << n) - 1;
        Q o = _mm512_maskz_mov_epi8(keep, X(_mm512_maskz_loadu_epi8(keep, in), d[1]));
        size_t blocks = (n + 15) / 16;
        _mm512_mask_storeu_epi8(out, keep, o);
        o = _mm512_mask_broadcast_i32x4(o, (__mmask16)(0xF << (4 * blocks)), len);
        V y = pv_tiny(_mm512_castsi512_si128(d[2]), o, blocks + 1);
        _mm_storeu_si128((V *)tag, _mm_xor_si128(y, _mm512_extracti32x4_epi32(d[2], 1)));
        zero(d, sizeof d);
        return;
    }
    pv_init(&p, _mm512_castsi512_si128(d[2]), chunk_need(an, n));
    if (an) pv_absorb(&p, aad, an, NULL, NULL);
    if (full) {
        Masks m;
        masks_init(&m, d[0], full);
#ifndef R4_SIMPLE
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
    _mm_storeu_si128((V *)tag, _mm_xor_si128(p.y, _mm512_extracti32x4_epi32(d[2], 1)));
    zero(d, sizeof d);
    zero(&p, sizeof p);
}
/* checks the trailer of a record and, only if it is right, writes the plaintext */
static void commitment(const r4_key *c, uint8_t out[32], const uint8_t *nonce, const uint8_t *tag,
                       const uint8_t *aad, size_t an);
#include "bulk.inc"
static int open_record(const r4_key *c, uint8_t *out, const uint8_t *body, size_t n, const uint8_t *aad, size_t an,
                       const uint8_t *nonce, const uint8_t *salt, const uint8_t *trailer, int commit, int one_pass)
{
    Q d[3];
    Poly p;
    Masks m;
    uint8_t tag[16], expect[32];
    size_t full = n / 64, tail = n % 64, done = 0;
    V len = lengths(an, n);
    if (!one_pass && n >= (4u<<20) && !omp_in_parallel() && omp_get_max_threads()>=2)
        return bulk_open(c,out,body,n,aad,an,nonce,salt,trailer,commit);
    derive(c, nonce, salt, d);
    if (full) masks_init(&m, d[0], full);
    /* A short record is decrypted into a local buffer while the check is still being computed, and copied
     * out only if the check succeeds: the caller's buffer stays untouched until then, and the decryption
     * does not have to wait for the hash and the commitment. */
    uint8_t early[R4_EARLY] __attribute__((aligned(64)));
    int ahead = n <= R4_EARLY;
    if (ahead) {
        if (full) open_blocks(c, &m, early, body, full, 0);
        if (tail) {
            __mmask64 keep = ((__mmask64)1 << tail) - 1;
            _mm512_mask_storeu_epi8(early + 64 * full, keep, X(_mm512_maskz_loadu_epi8(keep, body + 64 * full), d[1]));
        }
    }
    if (!an && n <= PV_TINY_MAX) {
        size_t blocks = (n + 15) / 16;
        Q o = _mm512_maskz_loadu_epi8(((__mmask64)1 << n) - 1, body);
        o = _mm512_mask_broadcast_i32x4(o, (__mmask16)(0xF << (4 * blocks)), len);
        p.y = pv_tiny(_mm512_castsi512_si128(d[2]), o, blocks + 1);
    } else {
        pv_init(&p, _mm512_castsi512_si128(d[2]), chunk_need(an, n));
        if (an) pv_absorb(&p, aad, an, NULL, NULL);
#ifndef R4_SIMPLE
        if (one_pass && full >= 16) {       /* hash and decrypt the full groups together */
            done = full & ~(size_t)7;
            open_groups(c, &m, &p, out, body, done / 8, done < full);
        }
#endif
        pv_absorb(&p, body + 64 * done, n - 64 * done, &len, NULL);
    }
    _mm_storeu_si128((V *)tag, _mm_xor_si128(p.y, _mm512_extracti32x4_epi32(d[2], 1)));
    int ok;
    if (commit) {
        commitment(c, expect, nonce, tag, aad, an);
        ok = CRYPTO_memcmp(expect, trailer, 32) == 0;
    } else {
        ok = CRYPTO_memcmp(tag, trailer, 16) == 0;
    }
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
    zero(d, sizeof d);
    zero(&p, sizeof p);
    zero(tag, sizeof tag);
    zero(expect, sizeof expect);
    return ok;
}

/* B = SHA-256(prefix || nonce || T || aad); one compression when the AAD is empty */
static void commitment(const r4_key *c, uint8_t out[32], const uint8_t *nonce, const uint8_t *tag,
                       const uint8_t *aad, size_t an)
{
    SHA256_CTX s;
    memcpy(s.h, c->commit, sizeof c->commit);
    if (!an) {
        uint8_t block[64] = {0};
        uint64_t bits = __builtin_bswap64((c->prefix + 48) * 8);
        memcpy(block, nonce, 32);
        memcpy(block + 32, tag, 16);
        block[48] = 0x80;
        memcpy(block + 56, &bits, 8);
        SHA256_Transform(&s, block);
        for (int i = 0; i < 8; i++) {
            uint32_t w = __builtin_bswap32(s.h[i]);
            memcpy(out + 4 * i, &w, 4);
        }
        zero(block, sizeof block);
        zero(s.h, sizeof s.h);
    } else {
        s.Nl = (uint32_t)(c->prefix << 3);
        s.Nh = 0;
        s.num = 0;
        s.md_len = SHA256_DIGEST_LENGTH;
        SHA256_Update(&s, nonce, 32);
        SHA256_Update(&s, tag, 16);
        SHA256_Update(&s, aad, an);
        SHA256_Final(out, &s);
        zero(&s, sizeof s);
    }
}

/* ---------- salts ----------
 * A salt has to be different for every record; it is public and need not be unpredictable. Each thread keeps
 * a 64 KiB pool: a fresh 32-byte seed from RAND_bytes is expanded with AES-256-CTR (OpenSSL), the seed is
 * erased, and the pool is handed out 32 bytes at a time. The pool is marked MADV_WIPEONFORK, so a child
 * process sees it empty and refills it from a new seed: parent and child never share salts. If the mark is
 * not available every salt comes straight from RAND_bytes. */
#define SALT_POOL 65536
static __thread uint8_t *salt_pool;
static __thread int salt_direct;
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
static int new_salt(uint8_t out[32])
{
    if (!salt_pool && !salt_direct) {
        uint8_t *p = mmap(NULL, SALT_POOL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) salt_direct = 1;
        else if (madvise(p, SALT_POOL, MADV_WIPEONFORK)) { munmap(p, SALT_POOL); salt_direct = 1; }
        else if (pthread_once(&owner_once,create_owner) || owner_error ||
                 pthread_setspecific(pool_owner,p)) { munmap(p,SALT_POOL); salt_direct=1; }
        else salt_pool = p;
    }
    if (salt_direct) return RAND_bytes(out, 32) == 1;
    uint32_t left;
    memcpy(&left, salt_pool, 4);                /* zero in a fresh pool and in a child after fork */
    if (!left) {
        if (!salt_refill(salt_pool)) return 0;
        left = SALT_POOL - 64;
    }
    left -= 32;
    memcpy(out, salt_pool + 64 + left, 32);
    memset(salt_pool + 64 + left, 0, 32);
    memcpy(salt_pool, &left, 4);
    return 1;
}

/* ---------- public interface ---------- */
static int overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (!an || !bn) return 0;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}
static int valid(const r4_key *c, const uint8_t *out, size_t cap, size_t on, const uint8_t *in, size_t inlen,
                 const uint8_t *aad, size_t an, const uint8_t *nonce)
{
    return c && nonce && an <= R4_LIMIT && (!an || aad) && (!on || out) && (!inlen || in) && cap >= on &&
           !overlap(out, on, in, inlen) && !overlap(out, on, aad, an) && !overlap(out, on, nonce, 32) &&
           !overlap(out, on, c, sizeof *c);
}
static int seal_any(const r4_key *c, uint8_t *out, size_t cap, const uint8_t *in, size_t n, const uint8_t *aad,
                    size_t an, const uint8_t *nonce, const uint8_t *salt, int commit)
{
    size_t trailer = commit ? 32 : 16;
    if (n > R4_LIMIT || !valid(c, out, cap, n + 32 + trailer, in, n, aad, an, nonce)) return 0;
    if (salt) memcpy(out, salt, 32);
    else if (!new_salt(out)) return 0;
    uint8_t tag[16];
    seal_record(c, out + 32, in, n, aad, an, nonce, out, tag);
    if (commit) commitment(c, out + 32 + n, nonce, tag, aad, an);
    else memcpy(out + 32 + n, tag, 16);
    zero(tag, sizeof tag);
    return 1;
}
/* Keep the decrypted short tail in a register until its tag matches. */
static int open_tiny(const r4_key *c,uint8_t *out,const uint8_t *wire,
                     size_t n,const uint8_t *nonce,int commit)
{
    Q d[3]; derive(c,nonce,wire,d);
    __mmask64 keep=((__mmask64)1<<n)-1;
    Q ciphertext=_mm512_maskz_loadu_epi8(keep,wire+32);
    size_t count=(n+15)/16;
    Q packed=_mm512_mask_broadcast_i32x4(ciphertext,(__mmask16)(15u<<(4*count)),lengths(0,n));
    V y=pv_tiny(_mm512_castsi512_si128(d[2]),packed,count+1);
    uint8_t tag[16],expected[32];
    _mm_storeu_si128((V *)tag,_mm_xor_si128(y,_mm512_extracti32x4_epi32(d[2],1)));
    if (commit) commitment(c,expected,nonce,tag,NULL,0);
    int ok=CRYPTO_memcmp(commit?expected:tag,wire+n+32,commit?32:16)==0;
    if (ok && n) _mm512_mask_storeu_epi8(out,keep,X(ciphertext,d[1]));
    zero(d,sizeof d); zero(tag,sizeof tag); zero(expected,sizeof expected);
    return ok;
}
static int open_any(const r4_key *c, uint8_t *out, size_t cap, const uint8_t *in, size_t inlen, const uint8_t *aad,
                    size_t an, const uint8_t *nonce, int commit, int one_pass)
{
    size_t trailer = commit ? 32 : 16;
    if (inlen < 32 + trailer || inlen - 32 - trailer > R4_LIMIT) return 0;
    size_t n = inlen - 32 - trailer;
    if (!valid(c, out, cap, n, in, inlen, aad, an, nonce)) return 0;
    if (!an && n<=PV_TINY_MAX) return open_tiny(c,out,in,n,nonce,commit);
    return open_record(c, out, in + 32, n, aad, an, nonce, in, in + 32 + n, commit, one_pass);
}
int r4_seal(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
            const uint8_t nonce[32]) { return seal_any(c, o, cap, i, n, a, an, nonce, NULL, 1); }
int r4_open(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
            const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 1, 0); }
int r4_aead_seal(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                 const uint8_t nonce[32]) { return seal_any(c, o, cap, i, n, a, an, nonce, NULL, 0); }
int r4_aead_open(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                 const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 0, 0); }
int r4_open_onepass(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
                    const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 1, 1); }
int r4_aead_open_onepass(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a,
                         size_t an, const uint8_t nonce[32]) { return open_any(c, o, cap, i, n, a, an, nonce, 0, 1); }
#ifdef R4_TEST_API
int r4_test_seal(const r4_key *c, uint8_t *o, size_t cap, const uint8_t *i, size_t n, const uint8_t *a, size_t an,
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
r4_key *r4_create(const uint8_t *key, size_t kn)
{
    if (!key || (kn != 32 && kn != 64)) return NULL;
    void *p = calloc(1, sizeof(r4_key) + 63);
    if (!p) return NULL;
    r4_key *c = (r4_key *)(((uintptr_t)p + 63) & ~(uintptr_t)63);
    c->allocation = p;
    uint8_t material[1088], prefix[128] = "FCR029-R4-COMMIT";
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
        ok = SHA256_Init(&s) && SHA256_Update(&s, prefix, c->prefix);
        memcpy(c->commit, s.h, sizeof c->commit);
    }
    zero(material, sizeof material);
    zero(prefix, sizeof prefix);
    zero(&s, sizeof s);
    if (!ok) { r4_free(c); return NULL; }
    return c;
}
void r4_free(r4_key *c)
{
    if (!c) return;
    void *p = c->allocation;
    zero(c, sizeof *c);
    free(p);
}
