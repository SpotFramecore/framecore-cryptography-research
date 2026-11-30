#include <tmmintrin.h>
static __m128i lane_xtime(__m128i x)
{
    __m128i carry = _mm_cmpgt_epi8(_mm_setzero_si128(),x);
    return _mm_xor_si128(_mm_add_epi8(x,x),_mm_and_si128(carry,_mm_set1_epi8(27)));
}
static void lane_exchange(__m128i a[4])
{
    __m128i b[4];
    for(int j=0;j<4;j++) {
        b[j]=_mm_or_si128(_mm_and_si128(a[j],_mm_set1_epi32(0xff)),
                          _mm_and_si128(a[j^1],_mm_set1_epi32(0xff00)));
        b[j]=_mm_or_si128(b[j],_mm_and_si128(a[j^2],_mm_set1_epi32(0xff0000)));
        b[j]=_mm_or_si128(b[j],_mm_and_si128(a[j^3],_mm_set1_epi32((int)0xff000000u)));
    }
    memcpy(a,b,sizeof b);
}
static void skew(block *x,int back)
{
    __m128i a[4], b[4]; memcpy(a,x,sizeof a);
    if(back) {
        a[1]=_mm_alignr_epi8(a[1],a[1],1);
        a[2]=_mm_alignr_epi8(a[2],a[2],2);
        a[3]=_mm_alignr_epi8(a[3],a[3],3);
        lane_exchange(a);
        for(int i=0;i<2;i++) {
            __m128i v=lane_xtime(lane_xtime(_mm_xor_si128(a[i],a[i+2])));
            a[i]=_mm_xor_si128(a[i],v); a[i+2]=_mm_xor_si128(a[i+2],v);
        }
    }
    __m128i total=_mm_xor_si128(_mm_xor_si128(a[0],a[1]),_mm_xor_si128(a[2],a[3]));
    for(int i=0;i<4;i++)
        b[i]=_mm_xor_si128(_mm_xor_si128(a[i],total),lane_xtime(_mm_xor_si128(a[i],a[(i+1)&3])));
    if(!back) {
        lane_exchange(b);
        b[1]=_mm_alignr_epi8(b[1],b[1],15);
        b[2]=_mm_alignr_epi8(b[2],b[2],14);
        b[3]=_mm_alignr_epi8(b[3],b[3],13);
    }
    memcpy(x,b,sizeof b);
}
