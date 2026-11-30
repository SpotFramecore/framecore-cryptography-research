#include "../../gen29-r5-opt7/portable.c"
#include <time.h>
#include <stdio.h>
#define SEPARATE __attribute__((noipa))
static SEPARATE void e16(r5_key *k,byte *nn,byte *s,block *d){derive(k,nn,s,32,d);}
static SEPARATE void tail(r5_key *k,byte *out,byte *m,block *d){body(k,out,m,32,d,0);}
static SEPARATE void poly(r5_key *k,byte *tag,block *d,byte *nn,byte *m){trailer(k,tag,&d[2],nn,NULL,0,m,32,0);}
static SEPARATE void binding(r5_key *k,byte *tag,byte *nn){
    SHA256_CTX state=k->prefix; SHA256_Update(&state,nn,32);SHA256_Final(tag,&state);OPENSSL_cleanse(&state,sizeof state);
}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char **argv){
    if(argc!=2)abort();
    int pid=atoi(argv[1]); byte master[32],nn[32]={0},s[32],m[32]={0},tag[48];block d[3];
    if(!RAND_bytes(master,32)||!RAND_bytes(s,32))abort();
    r5_key *k=r5_create(master,32);if(!k)abort();
    derive(k,nn,s,32,d);
    for(int r=0;r<6;r++)for(int slot=0;slot<4;slot++){
        int op=(r+slot+pid)%4;
        uint64_t start=ns();
        for(unsigned j=0;j<32768;j++){
            memcpy(nn,&j,4);
            switch(op){case 0:e16(k,nn,s,d);break;case 1:tail(k,tag,m,d);break;
            case 2:poly(k,tag,d,nn,m);break;default:binding(k,tag,nn);}
        }
        uint64_t dt=ns()-start;
        if(r)printf("%d,%d,%d,%.5f\n",pid,r,op,dt/32768.);
    }
    r5_free(k);
}
