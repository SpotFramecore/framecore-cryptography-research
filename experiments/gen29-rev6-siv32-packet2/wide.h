#include "tables.h"
typedef __m512i wide;
static inline wide mixing_key(const block *k)
{
    wide x=_mm512_permutexvar_epi8(_mm512_load_si512(idx_t1),_mm512_loadu_si512(k));
    wide z=_mm512_setzero_si512();
    return _mm512_aesenc_epi128(_mm512_aesdeclast_epi128(x,z),z);
}
static inline wide crossing(wide x,wide k)
{
    x=_mm512_permutexvar_epi8(_mm512_load_si512(idx_pre),x);
    x=_mm512_aesenc_epi128(x,k);
    return _mm512_permutexvar_epi8(_mm512_load_si512(idx_t2),x);
}
static void wide_role(const r5_key *k,int role,wide out[8],byte *wire[8],byte nonce[8][12])
{
    for(int i=0;i<8;i++){
        wide x=_mm512_maskz_loadu_epi8(0xfff,nonce[i]);
        x=_mm512_inserti64x4(x,_mm256_loadu_si256((const __m256i *)wire[i]),1);
        out[i]=_mm512_xor_si512(x,_mm512_loadu_si512(&k->e[role][0]));
    }
    for(int r=1;r<=16;r++){
        if(r==4 || r==8 || r==12){
            wide key=mixing_key(&k->e[role][r]);
            #pragma GCC unroll 8
            for(int i=0;i<8;i++)out[i]=crossing(out[i],key);
        }else{
            wide key=_mm512_loadu_si512(&k->e[role][r]);
            #pragma GCC unroll 8
            for(int i=0;i<8;i++)out[i]=_mm512_aesenc_epi128(out[i],key);
        }
    }
}
static void wide_body8(const r5_key *k,byte *wire[8],const byte *msg[8],size_t n,byte nonce[8][12])
{
    const size_t blocks=n/64, tail=n%64;
    if(blocks){
        wide mask[8],increments[5][8];
        wide_role(k,0,mask,wire,nonce);
        size_t used=0;
        while(((size_t)1<<used)<blocks)used++;
        for(int i=0;i<8;i++){
            const wide rotate=_mm512_set_epi64(6,5,4,3,2,1,0,7);
            wide power=mask[i],sum=_mm512_setzero_si512();
            wide shifted=_mm512_permutexvar_epi64(rotate,power);
            uint64_t carry=(uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(shifted));
            wide fold=_mm512_set_epi64(0,0,0,0,0,0,(carry>>62)^(carry>>59)^(carry>>56),
                                       (carry<<2)^(carry<<5)^(carry<<8));
            mask[i]=_mm512_xor_si512(shifted,fold);
            for(size_t j=0;j<used;j++){
                sum=_mm512_xor_si512(sum,power);
                increments[j][i]=sum;
                wide bits=_mm512_srli_epi64(_mm512_permutexvar_epi64(rotate,power),63);
                wide reduction=_mm512_maskz_mullo_epi64(1,bits,_mm512_set1_epi64(0x124));
                power=_mm512_xor_si512(_mm512_or_si512(_mm512_slli_epi64(power,1),bits),reduction);
            }
        }
        wide mix=mixing_key(&k->p[3]);
        for(size_t j=0;j<blocks;j++){
            #pragma GCC unroll 8
            for(int i=0;i<8;i++){
                wide x=_mm512_xor_si512(mask[i],_mm512_loadu_si512(msg[i]+64*j));
                for(int r=0;r<3;r++)x=_mm512_aesenc_epi128(x,_mm512_loadu_si512(&k->p[r]));
                x=crossing(x,mix);
                for(int r=4;r<7;r++)x=_mm512_aesenc_epi128(x,_mm512_loadu_si512(&k->p[r]));
                x=_mm512_aesenclast_epi128(x,mask[i]);
                _mm512_storeu_si512(wire[i]+32+64*j,x);
            }
            if(j+1<blocks){
                unsigned bit=__builtin_ctz((unsigned)(j+1));
                for(int i=0;i<8;i++) mask[i]=_mm512_xor_si512(mask[i],increments[bit][i]);
            }
        }
        OPENSSL_cleanse(mask,sizeof mask);
        OPENSSL_cleanse(increments,used*sizeof increments[0]);
    }
    if(tail){
        wide stream[8];
        wide_role(k,1,stream,wire,nonce);
        __mmask64 active=(UINT64_C(1)<<tail)-1;
        for(int i=0;i<8;i++){
            wide x=_mm512_maskz_loadu_epi8(active,msg[i]+blocks*64);
            _mm512_mask_storeu_epi8(wire[i]+32+blocks*64,active,_mm512_xor_si512(x,stream[i]));
        }
        OPENSSL_cleanse(stream,sizeof stream);
    }
}
