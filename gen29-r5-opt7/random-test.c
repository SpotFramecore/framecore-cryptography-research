#include <sys/random.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "batch.h"
static int step,mode;
ssize_t getrandom(void *buf,size_t len,unsigned int flags){
    (void)flags;
    if(mode==0 || (mode==2 && step++)) {errno=EIO;return -1;}
    if(mode==1 && step++==0){errno=EINTR;return -1;}
    if(len>5) len=5;
    memset(buf,0x72,len);
    return len;
}
int main(void){
    uint8_t k[32]={0},m[256]={0},n[256]={0},o[896],valid[896],p[32];
    r5_key *ctx=r5_create(k,32);
    if(!ctx) abort();
    for(mode=0;mode<3;mode++){
        step=0;
        memset(o,0x55,sizeof o); memcpy(valid,o,sizeof o);
        int ok=r5_seal_batch(ctx,o,sizeof o,m,32,NULL,0,n,8);
        if(ok!=(mode==1)) abort();
        if(ok){if(!r5_open(ctx,p,sizeof p,o,112,NULL,0,n) || memcmp(p,m,32)) abort();}
        else if(memcmp(valid,o,sizeof o)) abort();
    }
    r5_free(ctx);
}
