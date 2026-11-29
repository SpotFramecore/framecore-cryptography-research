#include "reader.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

int main(void)
{
    size_t lens[]={0,1,23,32,511,513,1025,4194304,4194305,16777216};
    size_t pads[]={0,23,24,31,32,33,55,56,64,120,65536};
    uint8_t key[32]={1},iv[32]={2}, *aad=calloc(1,65536);
    r5_key *k=r5_create(key,32);
    r5_reader *r=r5_reader_new();
    assert(k && r && aad);
    for(size_t i=0;i<sizeof lens/sizeof *lens;i++){
        size_t n=lens[i];
        uint8_t *m=malloc(n+1),*w=malloc(n+80);
        assert(m && w);
        for(size_t j=0;j<n;j++) m[j]=(uint8_t)(j*17);
        for(size_t j=0;j<sizeof pads/sizeof *pads;j++){
            size_t an=pads[j]; const uint8_t *p=NULL;
            assert(r5_seal(k,w,n+80,m,n,aad,an,iv));
            assert(r5_reader_open(r,k,w,n+80,aad,an,iv,&p) && p && !memcmp(m,p,n));
            size_t offsets[]={0,32,n+32,n+79};
            for(int t=0;t<4;t++){
                w[offsets[t]]^=1;
                assert(!r5_reader_open(r,k,w,n+80,aad,an,iv,&p) && !p);
                w[offsets[t]]^=1;
            }
        }
        free(w);free(m);
    }
    r5_reader_free(r);r5_free(k);free(aad);
    puts("PASS 110 size/AAD pairs, 440 rejection checks, reused reader");
}
