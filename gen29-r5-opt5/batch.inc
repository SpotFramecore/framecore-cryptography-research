#include "batch.h"
int r5_seal_batch(const r5_key *key,uint8_t *out,size_t cap,const uint8_t *messages,
                  size_t n,const uint8_t *aad,size_t an,const uint8_t *nonces,size_t count)
{
    if(!count || count>8 || n>R5_LIMIT) return 0;
    size_t stride=n+R5_OVERHEAD, total=stride*count;
    if(!valid(key,out,cap,total,messages,n*count,aad,an,nonces) ||
       overlap(out,total,nonces,count*32)) return 0;
    uint8_t salts[8*32];
    int ok=fcr_os_read(salts,count*32);
    if(ok) for(size_t i=0;i<count;i++){
        if(!seal_any(key,out+i*stride,stride,n?messages+i*n:NULL,n,aad,an,
                     nonces+32*i,salts+32*i,1)){ ok=0; break; }
    }
    OPENSSL_cleanse(salts,sizeof salts);
    return ok;
}
