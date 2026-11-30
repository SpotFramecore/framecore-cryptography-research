#include "fcr029r5.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(size_t) >= 8, "FCR Rev5 requires 64-bit size_t");

#ifdef FCR_OS_SALT
#ifdef FCR_LIBC_RANDOM
#include "os_random.h"
#else
#include "../opt3/os_salt.h"
#endif
#else
static int fcr_os_salt(uint8_t out[32]) { return RAND_bytes(out,32)==1; }
#endif

typedef unsigned char byte;
typedef struct { byte x[64]; } block;
struct r5_key { block e[3][17], p[7]; SHA256_CTX prefix; block inverse_keys[2][3]; };

static void add(block *x, const block *k)
{
    for (int i=0;i<64;i++) x->x[i]^=k->x[i];
}
static inline byte xt(byte x) { return (byte)((x<<1)^((0-(x>>7))&27)); }
#if !defined(FCR_AESNI) && !defined(FCR_ARM_AES)
static byte product(byte a, byte b)
{
    byte r=0;
    for (int i=0;i<8;i++,b>>=1,a=xt(a)) r ^= a & (byte)(0-(b&1));
    return r;
}
static byte inverse(byte x)
{
    byte x2=product(x,x), x3=product(x2,x), x6=product(x3,x3);
    byte x12=product(x6,x6), v=product(x12,x3);
    for(int i=0;i<4;i++) v=product(v,v);
    return product(product(v,x12),x2);
}
static byte rot(byte x,int n) { return (byte)((x<<n)|(x>>(8-n))); }
static byte sub(byte x,int back)
{
    if(back) return inverse(rot(x,1)^rot(x,3)^rot(x,6)^5);
    x=inverse(x);
    return x^rot(x,1)^rot(x,2)^rot(x,3)^rot(x,4)^99;
}
#endif
#if defined(FCR_VAES256)
#include "skew256.h"
#elif defined(FCR_SIMD_SKEW)
#include "../gen29-r5-opt5/skew.h"
#else
static void mix(byte v[4],int back)
{
    if(back){
        byte a=xt(xt(v[0]^v[2])), b=xt(xt(v[1]^v[3]));
        v[0]^=a; v[2]^=a; v[1]^=b; v[3]^=b;
    }
    byte total=v[0]^v[1]^v[2]^v[3], first=v[0];
    for(int i=0;i<3;i++) v[i]^=total^xt(v[i]^v[i+1]);
    v[3]^=total^xt(v[3]^first);
}
static void skew(block *x,int back)
{
    block y;
    for(int p=0;p<16;p++){
        byte v[4];
        for(int i=0;i<4;i++){
            int j=i^(p&3), dst=16*j+((p+j)&15);
            v[i]=x->x[back?dst:16*i+p];
        }
        mix(v,back);
        for(int i=0;i<4;i++){
            int j=i^(p&3), dst=16*j+((p+j)&15);
            y.x[back?16*i+p:dst]=v[i];
        }
    }
    *x=y;
}
#endif
#if defined(FCR_AESNI)
#include <wmmintrin.h>
#ifdef FCR_VAES256
#include <immintrin.h>
static void round64(block *x,const block *k,int last,int back)
{
    (void)back;
    for(int i=0;i<64;i+=32){
        __m256i v=_mm256_loadu_si256((const __m256i *)(x->x+i));
        __m256i key=_mm256_loadu_si256((const __m256i *)(k->x+i));
        v=last?_mm256_aesenclast_epi128(v,key):_mm256_aesenc_epi128(v,key);
        _mm256_storeu_si256((__m256i *)(x->x+i),v);
    }
}
#else
static void round64(block *x,const block *k,int last,int back)
{
    for(int i=0;i<64;i+=16){
        __m128i v=_mm_loadu_si128((const __m128i*)(x->x+i));
        __m128i key=_mm_loadu_si128((const __m128i*)(k->x+i));
        if(back){
            v=_mm_xor_si128(v,key);
            if(!last) v=_mm_aesimc_si128(v);
            v=_mm_aesdeclast_si128(v,_mm_setzero_si128());
        } else v=last?_mm_aesenclast_si128(v,key):_mm_aesenc_si128(v,key);
        _mm_storeu_si128((__m128i*)(x->x+i),v);
    }
}
#endif
#elif defined(FCR_ARM_AES)
#include <arm_neon.h>
static void round64(block *x,const block *k,int last,int back)
{
    for(int i=0;i<64;i+=16){
        uint8x16_t v=vld1q_u8(x->x+i), key=vld1q_u8(k->x+i);
        if(back){
            v=veorq_u8(v,key);
            if(!last) v=vaesimcq_u8(v);
            v=vaesdq_u8(v,vdupq_n_u8(0));
        } else {
            v=vaeseq_u8(v,vdupq_n_u8(0));
            if(!last) v=vaesmcq_u8(v);
            v=veorq_u8(v,key);
        }
        vst1q_u8(x->x+i,v);
    }
}
#else
static void round64(block *x,const block *k,int last,int back)
{
    block y;
    if(back) add(x,k);
    for(int lane=0;lane<64;lane+=16){
        for(int c=0;c<4;c++){
            byte v[4];
            for(int r=0;r<4;r++){
                int pos=lane+4*c+r, shifted=lane+4*((c+r)&3)+r;
                v[r]=back?x->x[pos]:sub(x->x[shifted],0);
            }
            if(!last) mix(v,back);
            for(int r=0;r<4;r++){
                int pos=lane+4*c+r, shifted=lane+4*((c+r)&3)+r;
                if(back) y.x[shifted]=sub(v[r],1);
                else y.x[pos]=v[r]^k->x[pos];
            }
        }
    }
    *x=y;
}
#endif
static void derive(const r5_key *k,const byte *nonce,const byte *salt,size_t n,block d[3])
{
    if(n && (n<64 || n%64==0)){
        const int role=n<64?1:0;
        block a,b;
        memcpy(a.x,nonce,32); memcpy(a.x+32,salt,32); b=a;
        add(&a,&k->e[role][0]); add(&b,&k->e[2][0]);
        for(int start=1;start<=13;start+=4){
            for(int j=0;j<3;j++){
                round64(&a,&k->e[role][start+j],0,0);
                round64(&b,&k->e[2][start+j],0,0);
            }
            int cross=start<13;
            round64(&a,&k->e[role][start+3],cross,0);
            round64(&b,&k->e[2][start+3],cross,0);
            if(cross){skew(&a,0);skew(&b,0);}
        }
        d[role]=a; d[2]=b;
        return;
    }
    /* Role 0 masks complete blocks, role 1 masks the tail, role 2 authenticates. */
    int roles[3], count=0;
    if(n>=64) roles[count++]=0;
    if(n%64) roles[count++]=1;
    roles[count++]=2;
    for(int j=0;j<count;j++){
        int role=roles[j];
        block *b=&d[role];
        memcpy(b->x,nonce,32); memcpy(b->x+32,salt,32); add(b,&k->e[role][0]);
    }
    for(int r=1;r<=16;r++){
        int cross=(r==4 || r==8 || r==12);
        for(int j=0;j<count;j++){
            int role=roles[j];
            round64(&d[role],&k->e[role][r],cross,0);
            if(cross) skew(&d[role],0);
        }
    }
}
static void double512(block *x)
{
    uint64_t words[8];
    memcpy(words,x,sizeof words);
    uint64_t carry=words[7]>>63;
    for(int i=7;i>0;i--) words[i]=(words[i]<<1)|(words[i-1]>>63);
    words[0]=(words[0]<<1)^((0-carry)&UINT64_C(0x125));
    memcpy(x,words,sizeof words);
}
#ifdef FCR_FAST_MASK
static uint64_t load64(const byte *b);
static void store64(byte *b,uint64_t v);
static void shift_mask_64(block *mask)
{
    uint64_t carry=load64(mask->x+56);
    uint64_t first=load64(mask->x);
    memmove(mask->x+8,mask->x,56);
    /* Fold x^512 = x^8 + x^5 + x^2 + 1 into the two lowest words. */
    store64(mask->x,carry^(carry<<2)^(carry<<5)^(carry<<8));
    store64(mask->x+8,first^(carry>>62)^(carry>>59)^(carry>>56));
}
#endif
static void inverse_half(block *x,const block keys[3])
{
#ifdef FCR_VAES256
    for(int i=0;i<64;i+=32){
        __m256i v=_mm256_loadu_si256((const __m256i *)(x->x+i));
        for(int j=0;j<3;j++) v=_mm256_aesdec_epi128(v,_mm256_loadu_si256((const __m256i *)(keys[j].x+i)));
        _mm256_storeu_si256((__m256i *)(x->x+i),_mm256_aesdeclast_epi128(v,_mm256_setzero_si256()));
    }
#else
    for(int i=0;i<64;i+=16){
        __m128i v=_mm_loadu_si128((const __m128i *)(x->x+i));
        for(int j=0;j<3;j++) v=_mm_aesdec_si128(v,_mm_loadu_si128((const __m128i *)(keys[j].x+i)));
        _mm_storeu_si128((__m128i *)(x->x+i),_mm_aesdeclast_si128(v,_mm_setzero_si128()));
    }
#endif
}
static void body(const r5_key *k,byte *out,const byte *in,size_t n,const block d[3],int back)
{
    if(n<64){
        for(size_t i=0;i<n;i++) out[i]=in[i]^d[1].x[i];
        return;
    }
    static const block zero={{0}};
    block mask=d[0], increments[32];
#ifdef FCR_FAST_MASK
    if(n>=64) shift_mask_64(&mask);
#else
    for(int i=0;i<64;i++) double512(&mask);
#endif
    size_t used=0;
    if(n>=128){
        block power=d[0],sum=zero;
        for(size_t i=0; i<32 && ((size_t)1<<i)<n/64;i++){
            add(&sum,&power); increments[i]=sum; used++; double512(&power);
        }
    }
    for(size_t j=1;n>=64;j++){
        block x; memcpy(x.x,in,64); add(&x,&mask);
        if(back){
            inverse_half(&x,k->inverse_keys[0]);
            skew(&x,1);
            add(&x,&k->p[3]);
            inverse_half(&x,k->inverse_keys[1]);
            add(&x,&mask);
        } else {
            for(int r=0;r<7;r++){
                round64(&x,&k->p[r],r==3,0);
                if(r==3) skew(&x,0);
            }
            round64(&x,&mask,1,0);
        }
        memcpy(out,x.x,64); in+=64; out+=64; n-=64;
        if(n>=64){
            unsigned i=0; for(size_t v=j;!(v&1);v>>=1) i++;
            add(&mask,&increments[i]);
        }
    }
    for(size_t i=0;i<n;i++) out[i]=in[i]^d[1].x[i];
    OPENSSL_cleanse(increments,used*sizeof *increments);
    OPENSSL_cleanse(&mask,sizeof mask);
}
typedef struct { uint64_t lo,hi; } field;
static uint64_t load64(const byte *b)
{
    uint64_t n=0;
    for(int i=0;i<8;i++) n|=(uint64_t)b[i]<<(8*i);
    return n;
}
static void store64(byte *b,uint64_t n)
{
    for(int i=0;i<8;i++) b[i]=(byte)(n>>(8*i));
}
#ifdef FCR_PCLMUL
static field multiply(field a,field b)
{
    __m128i x, h;
    memcpy(&x,&a,sizeof x);
    memcpy(&h,&b,sizeof h);
    __m128i low = _mm_clmulepi64_si128(x,h,0x00);
    __m128i high = _mm_clmulepi64_si128(x,h,0x11);
    __m128i mid = _mm_xor_si128(_mm_clmulepi64_si128(x,h,0x01),
                                _mm_clmulepi64_si128(x,h,0x10));
    const __m128i c = _mm_set_epi64x(0,(long long)UINT64_C(0xc200000000000000));
    __m128i fold = _mm_clmulepi64_si128(low,c,0);
    __m128i v = _mm_xor_si128(low,_mm_shuffle_epi32(_mm_xor_si128(mid,fold),0x4e));
    __m128i result = _mm_xor_si128(high,_mm_xor_si128(v,_mm_clmulepi64_si128(v,c,1)));
    field out;
    memcpy(&out,&result,sizeof out);
    return out;
}
#else
static field multiply(field a,field b)
{
    field z={0,0};
    for(int i=0;i<128;i++){
        uint64_t keep=0-(b.lo&1),carry=0-(a.hi>>63);
        z.lo^=a.lo&keep; z.hi^=a.hi&keep;
        a.hi=((a.hi<<1)|(a.lo>>63))^(carry&UINT64_C(0xc200000000000000));
        a.lo=(a.lo<<1)^(carry&1);
        b.lo=(b.lo>>1)|(b.hi<<63); b.hi>>=1;
    }
    return z;
}
#endif
static __m128i load128(const byte *p)
{
    return _mm_loadu_si128((const __m128i *)p);
}
static field absorb_bulk(field y,field h,const byte *p,size_t groups)
{
    enum { WIDTH=8 };
    field powers[WIDTH];
    powers[0]=h;
    for(int j=1;j<WIDTH;j++) powers[j]=multiply(powers[j-1],h);
    __m128i acc;
    memcpy(&acc,&y,sizeof acc);
    const __m128i c=_mm_set_epi64x(0,(long long)UINT64_C(0xc200000000000000));
#ifdef FCR_VAES256
    __m256i weight[WIDTH/2];
    for(int j=0;j<WIDTH/2;j++){
        weight[j]=_mm256_set_m128i(load128((const byte *)&powers[WIDTH-2-2*j]),
                                   load128((const byte *)&powers[WIDTH-1-2*j]));
    }
#endif
    while(groups--){
#ifdef FCR_VAES256
        __m256i l=_mm256_setzero_si256(), hpart=l, m=l;
        for(int j=0;j<WIDTH/2;j++){
            __m256i x=_mm256_loadu_si256((const __m256i *)(p+32*j));
            if(!j) x=_mm256_xor_si256(x,_mm256_zextsi128_si256(acc));
            __m256i k=weight[j];
            l=_mm256_xor_si256(l,_mm256_clmulepi64_epi128(x,k,0));
            hpart=_mm256_xor_si256(hpart,_mm256_clmulepi64_epi128(x,k,17));
            m=_mm256_xor_si256(m,_mm256_xor_si256(_mm256_clmulepi64_epi128(x,k,1),_mm256_clmulepi64_epi128(x,k,16)));
        }
        __m128i lo=_mm_xor_si128(_mm256_castsi256_si128(l),_mm256_extracti128_si256(l,1));
        __m128i hi=_mm_xor_si128(_mm256_castsi256_si128(hpart),_mm256_extracti128_si256(hpart,1));
        __m128i mid=_mm_xor_si128(_mm256_castsi256_si128(m),_mm256_extracti128_si256(m,1));
#else
        __m128i lo=_mm_setzero_si128(), hi=lo, mid=lo;
        for(int j=0;j<WIDTH;j++){
            __m128i x=load128(p+16*j), key;
            if(j==0) x=_mm_xor_si128(x,acc);
            memcpy(&key,&powers[WIDTH-1-j],sizeof key);
            lo=_mm_xor_si128(lo,_mm_clmulepi64_si128(x,key,0));
            hi=_mm_xor_si128(hi,_mm_clmulepi64_si128(x,key,17));
            mid=_mm_xor_si128(mid,_mm_xor_si128(_mm_clmulepi64_si128(x,key,1),
                                                _mm_clmulepi64_si128(x,key,16)));
        }
#endif
        __m128i fold=_mm_clmulepi64_si128(lo,c,0);
        __m128i v=_mm_xor_si128(lo,_mm_shuffle_epi32(_mm_xor_si128(mid,fold),0x4e));
        acc=_mm_xor_si128(hi,_mm_xor_si128(v,_mm_clmulepi64_si128(v,c,1)));
        p+=16*WIDTH;
    }
    memcpy(&y,&acc,sizeof y);
#ifdef FCR_VAES256
    OPENSSL_cleanse(weight,sizeof weight);
#endif
    OPENSSL_cleanse(powers,sizeof powers);
    return y;
}
static field absorb(field y,field h,const byte *p,size_t n)
{
    if(n>=1024){
        size_t groups=n/128;
        y=absorb_bulk(y,h,p,groups);
        p+=128*groups; n%=128;
    }
    while(n>=16){
        y.lo^=load64(p); y.hi^=load64(p+8);
        y=multiply(y,h); p+=16; n-=16;
    }
    while(n){
        byte tmp[16]={0}; size_t count=n<16?n:16;
        memcpy(tmp,p,count); y.lo^=load64(tmp); y.hi^=load64(tmp+8);
        y=multiply(y,h); p+=count; n-=count;
    }
    return y;
}
static void trailer(const r5_key *k,byte *tag,const block *z,const byte *nonce,const byte *aad,size_t an,const byte *c,size_t n,int commit)
{
    field h={load64(z->x),load64(z->x+8)}, y={0,0};
#ifndef FCR_PCLMUL
    field inv={1,UINT64_C(0x9204000000000000)};
    h=multiply(h,inv);
#endif
    y=absorb(y,h,aad,an); y=absorb(y,h,c,n);
    y.lo^=(uint64_t)an*8; y.hi^=(uint64_t)n*8;
    y=multiply(y,h);
    store64(tag,y.lo^load64(z->x+16)); store64(tag+8,y.hi^load64(z->x+24));
    if(commit){
        SHA256_CTX s=k->prefix;
        SHA256_Update(&s,nonce,32);
        if(an) SHA256_Update(&s,aad,an);
        SHA256_Final(tag+16,&s); OPENSSL_cleanse(&s,sizeof s);
    }
}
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
static int seal_any(const r5_key *k,byte *out,size_t cap,const byte *in,size_t n,const byte *aad,size_t an,const byte *nonce,const byte *salt,int commit)
{
    size_t overhead=commit?80:48;
    if(n>R5_LIMIT || !valid(k,out,cap,n+overhead,in,n,aad,an,nonce)) return 0;
    if(salt) memcpy(out,salt,32); else if(!fcr_os_salt(out)) return 0;
    block d[3]; derive(k,nonce,out,n,d);
    body(k,out+32,in,n,d,0);
    trailer(k,out+32+n,&d[2],nonce,aad,an,out+32,n,commit);
    OPENSSL_cleanse(d,sizeof d);
    return 1;
}
static int open_any(const r5_key *k,byte *out,size_t cap,const byte *in,size_t len,const byte *aad,size_t an,const byte *nonce,int commit,int one_pass)
{
    (void)one_pass;
    size_t overhead=commit?80:48;
    if(len<overhead || len-overhead>R5_LIMIT) return 0;
    size_t n=len-overhead;
    if(!valid(k,out,cap,n,in,len,aad,an,nonce)) return 0;
    block d[3]; byte tag[48];
    derive(k,nonce,in,n,d);
    trailer(k,tag,&d[2],nonce,aad,an,in+32,n,commit);
    int ok=CRYPTO_memcmp(tag,in+32+n,overhead-32)==0;
    if(ok) body(k,out,in+32,n,d,1);
    OPENSSL_cleanse(d,sizeof d); OPENSSL_cleanse(tag,sizeof tag);
    return ok;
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
r5_key *r5_create(const byte *key,size_t kn)
{
    if(!key || (kn!=32 && kn!=64)) return NULL;
    r5_key *k=calloc(1,sizeof *k);
    if(!k) return NULL;
    byte prefix[128]="FCR029-R5-COMMIT";
    prefix[17]=(byte)kn; memcpy(prefix+18,key,kn);
    int ok=SHA256_Init(&k->prefix) && SHA256_Update(&k->prefix,prefix,kn==32?64:128);
    OPENSSL_cleanse(prefix,sizeof prefix);
    for(int i=0;ok && i<3;i++) ok=kdf((byte*)k->e[i],sizeof k->e[i],key,kn,i+1);
    if(ok) ok=kdf((byte*)k->p,sizeof k->p,key,kn,4);
    if(!ok){ r5_free(k); return NULL; }
    for(int half=0;half<2;half++) for(int j=0;j<3;j++){
        int r=6-half*4-j;
        for(int i=0;i<64;i+=16){
            __m128i v=_mm_loadu_si128((const __m128i *)(k->p[r].x+i));
            _mm_storeu_si128((__m128i *)(k->inverse_keys[half][j].x+i),_mm_aesimc_si128(v));
        }
    }
    return k;
}
void r5_free(r5_key *k)
{
    if(k){ OPENSSL_cleanse(k,sizeof *k); free(k); }
}

#ifdef FCR_BATCH
#include "../gen29-r5-opt5/batch.inc"
#endif
