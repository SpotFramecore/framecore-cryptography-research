#define _GNU_SOURCE
#include "batch.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/random.h>
#define CHECK(v) do { if(!(v)) abort(); } while(0)
static uint64_t now(void){
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
int main(int argc,char **argv){
    CHECK(argc==4);
    int process=atoi(argv[3]);
    __typeof__(&r5_seal_batch) batch[2];
    __typeof__(&r5_open) open_record[2];
    r5_key *key[2];
    uint8_t secret[32],msg[2048]={0},wire[2688],nonce[256]={0},plain[256];
    CHECK(getrandom(secret,32,0)==32);
    for(int e=0;e<2;e++){
        void *lib=dlopen(argv[e+1],RTLD_NOW|RTLD_LOCAL); CHECK(lib);
        __typeof__(&r5_create) create=dlsym(lib,"r5_create");
        batch[e]=dlsym(lib,"r5_seal_batch"); open_record[e]=dlsym(lib,"r5_open");
        CHECK(create && batch[e] && open_record[e]); key[e]=create(secret,32); CHECK(key[e]);
    }
    uint64_t seq=0;
    for(int n=32;n<=256;n*=8) for(int count=1;count<=8;count*=8)
        for(int r=0;r<6;r++) for(int slot=0;slot<2;slot++){
            int e=(process+r+slot)%2;
            uint64_t start=now();
            for(int j=0;j<8192/count;j++){
                for(int i=0;i<count;i++){seq++; memcpy(nonce+32*i,&seq,8);}
                CHECK(batch[e](key[e],wire,sizeof wire,msg,n,NULL,0,nonce,count));
            }
            uint64_t elapsed=now()-start;
            for(int i=0;i<count;i++){
                CHECK(open_record[1-e](key[1-e],plain,n,wire+(n+80)*i,n+80,NULL,0,nonce+32*i));
                CHECK(!memcmp(plain,msg+i*n,n));
            }
            if(r) printf("%d,%d,%d,%d,%d,%.5f\n",process,n,count,r,e,elapsed/8192.);
        }
}
