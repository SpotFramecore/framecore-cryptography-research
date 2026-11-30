#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../opt5/fcr029r5.h"
#define CHECK(x) do { if (!(x)) abort(); } while(0)
typedef struct {
    __typeof__(&r5_create) create;
    __typeof__(&r5_free) destroy;
    __typeof__(&r5_seal) seal;
    __typeof__(&r5_open) open;
    r5_key *key;
} engine;
static uint64_t now(void) {
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000000000 + t.tv_nsec;
}
int main(int argc,char **argv) {
    CHECK(argc==4);
    int process=atoi(argv[3]);
    uint8_t key[32]={0}, nonce[32]={0};
    engine e[2];
    for(int i=0;i<2;i++){
        void *lib=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);
        CHECK(lib);
        e[i].create=dlsym(lib,"r5_create"); e[i].destroy=dlsym(lib,"r5_free");
        e[i].seal=dlsym(lib,"r5_seal"); e[i].open=dlsym(lib,"r5_open");
        CHECK(e[i].create && e[i].destroy && e[i].open && e[i].seal);
        e[i].key=e[i].create(key,32); CHECK(e[i].key);
    }
    const size_t sizes[]={32,256,4194304,16777216};
    for(int k=0;k<4;k++){
        size_t n=sizes[(k+process)%4], reps=n<512?5000:16777216/n;
        uint8_t *m=calloc(n,1),*w=malloc(n+80),*v=malloc(n);
        CHECK(m && w && v);
        CHECK(e[0].seal(e[0].key,w,n+80,m,n,NULL,0,nonce));
        for(int op=0;op<2;op++) for(int r=0;r<4;r++) for(int slot=0;slot<2;slot++){
            int i=(process+r+slot)%2;
            uint64_t start=now();
            for(size_t j=0;j<reps;j++) CHECK(op ? e[i].open(e[i].key,v,n,w,n+80,NULL,0,nonce) : e[i].seal(e[i].key,w,n+80,m,n,NULL,0,nonce));
            uint64_t elapsed=now()-start;
            if(op) CHECK(!memcmp(m,v,n));
            CHECK(e[1-i].open(e[1-i].key,v,n,w,n+80,NULL,0,nonce) && !memcmp(m,v,n));
            if(r) printf("%s,%d,%zu,%d,%d,%zu,%llu\n",op?"open":"seal",process,n,r,i+5,reps,(unsigned long long)elapsed);
        }
        free(m);free(w);free(v);
    }
    for(int i=0;i<2;i++) e[i].destroy(e[i].key);
}
