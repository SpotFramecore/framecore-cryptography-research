#include <immintrin.h>

static inline __m256i xtime_pair(__m256i x)
{
    __m256i high=_mm256_cmpgt_epi8(_mm256_setzero_si256(),x);
    return _mm256_xor_si256(_mm256_add_epi8(x,x),_mm256_and_si256(high,_mm256_set1_epi8(27)));
}

static inline __m256i exchange_neighbors(__m256i x)
{
    __m256i swapped=_mm256_permute2x128_si256(x,x,1);
    return _mm256_blendv_epi8(x,swapped,_mm256_set1_epi32((int)0xff00ff00u));
}

static inline void skew(block *x,int back)
{
    static const byte rot[2][64]={
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,15,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,
         14,15,0,1,2,3,4,5,6,7,8,9,10,11,12,13,13,14,15,0,1,2,3,4,5,6,7,8,9,10,11,12},
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,0,
         2,3,4,5,6,7,8,9,10,11,12,13,14,15,0,1,3,4,5,6,7,8,9,10,11,12,13,14,15,0,1,2}
    };
    __m256i a=_mm256_loadu_si256((const __m256i *)x->x);
    __m256i b=_mm256_loadu_si256((const __m256i *)(x->x+32));
    if(back){
        a=_mm256_shuffle_epi8(a,_mm256_loadu_si256((const __m256i *)rot[1]));
        b=_mm256_shuffle_epi8(b,_mm256_loadu_si256((const __m256i *)(rot[1]+32)));
        __m256i left=exchange_neighbors(_mm256_blend_epi16(a,b,0xaa));
        b=exchange_neighbors(_mm256_blend_epi16(b,a,0xaa)); a=left;
        __m256i v=xtime_pair(xtime_pair(_mm256_xor_si256(a,b)));
        a=_mm256_xor_si256(a,v); b=_mm256_xor_si256(b,v);
    }
    __m256i pair=_mm256_xor_si256(a,b);
    __m256i total=_mm256_xor_si256(pair,_mm256_permute2x128_si256(pair,pair,1));
    __m256i next_a=_mm256_permute2x128_si256(a,b,0x21);
    __m256i next_b=_mm256_permute2x128_si256(b,a,0x21);
    a=_mm256_xor_si256(_mm256_xor_si256(a,total),xtime_pair(_mm256_xor_si256(a,next_a)));
    b=_mm256_xor_si256(_mm256_xor_si256(b,total),xtime_pair(_mm256_xor_si256(b,next_b)));
    if(!back){
        __m256i left=exchange_neighbors(_mm256_blend_epi16(a,b,0xaa));
        b=exchange_neighbors(_mm256_blend_epi16(b,a,0xaa)); a=left;
        a=_mm256_shuffle_epi8(a,_mm256_loadu_si256((const __m256i *)rot[0]));
        b=_mm256_shuffle_epi8(b,_mm256_loadu_si256((const __m256i *)(rot[0]+32)));
    }
    _mm256_storeu_si256((__m256i *)x->x,a);
    _mm256_storeu_si256((__m256i *)(x->x+32),b);
}
