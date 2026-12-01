#include "packet.c"
#include <stdio.h>
#include <time.h>
#define REQUIRE(x) do { if (!(x)) abort(); } while(0)
static uint64_t ticks(void) {
    struct timespec t;
    REQUIRE(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
int main(int argc,char **argv){
    REQUIRE(argc==2);
    int pid=atoi(argv[1]);
    byte master[32],nonce[8][12],messages[8][2048],associated[8][48];
    byte candidate[8][2080],reference[8][2080],plain[2048];
    byte *w[8]; const byte *m[8],*a[8];
    lab_key key;
    REQUIRE(RAND_bytes(master,sizeof master) && lab_init(&key,master));
    REQUIRE(RAND_bytes(&messages[0][0],sizeof messages) && RAND_bytes(&associated[0][0],sizeof associated));
    memset(nonce,0,sizeof nonce);
    for(int i=0;i<8;i++){w[i]=candidate[i];m[i]=messages[i];a[i]=associated[i];}
    size_t sizes[]={0,1,32,43,44,45,63,64,65,108,109,128,256,512,972,1003,1004,1005,1024,1200,1500,1980,2027,2028,2029,2048};
    for(size_t j=0;j<sizeof sizes/sizeof *sizes;j++)for(size_t an=0;an<=48;an++){
        size_t n=sizes[j];
        seal_eight(&key,w,m,n,a,an,nonce);
        for(int i=0;i<8;i++){
            REQUIRE(lab_seal(&key,reference[i],n+32,m[i],n,a[i],an,nonce[i]));
            REQUIRE(!memcmp(w[i],reference[i],n+32));
            REQUIRE(lab_open(&key,plain,n,w[i],n+32,a[i],an,nonce[i]) && !memcmp(plain,m[i],n));
        }
    }
    size_t network[]={32,64,128,256,512,972,1200,1500};
    uint64_t seq=0;
    for(int idx=0;idx<8;idx++){
        size_t n=network[(idx+pid)%8],an=16;
        for(int r=0;r<6;r++)for(int s=0;s<2;s++){
            int variant=(s+r+pid)%2;
            uint64_t start=ticks();
            for(int j=0;j<512;j++){
                for(int i=0;i<8;i++)store64(nonce[i],++seq);
                if(variant)seal_eight(&key,w,m,n,a,an,nonce);
                else for(int i=0;i<8;i++){
                    synthetic(&key,w[i],nonce[i],a[i],an,m[i],n);
                    crypt_body(&key,w[i]+32,m[i],n,nonce[i],w[i],0);
                }
            }
            uint64_t elapsed=ticks()-start;
            for(int i=0;i<8;i++) REQUIRE(lab_open(&key,plain,n,w[i],n+32,a[i],an,nonce[i]) && !memcmp(plain,m[i],n));
            if(r)printf("%d,%zu,%d,%d,%.3f\n",pid,n,r,variant,elapsed/4096.0);
        }
    }
    lab_free(&key);
}
