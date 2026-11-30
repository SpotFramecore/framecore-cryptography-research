#define _POSIX_C_SOURCE 200809L
#include "batch.h"
#include <dlfcn.h>
#include <aegis.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do {if(!(x)) abort();} while(0)
static uint64_t now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char **argv)
{
    CHECK(argc==3 && !aegis_init());
    int process=atoi(argv[2]);
    void *base=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW); CHECK(base);
    __typeof__(&r5_create) old_create=dlsym(base,"r5_create");
    __typeof__(&r5_seal) old_seal=dlsym(base,"r5_seal");
    __typeof__(&r5_open) old_open=dlsym(base,"r5_open");
    __typeof__(&r5_free) old_free=dlsym(base,"r5_free");
    CHECK(old_create && old_seal && old_open && old_free);
    __typeof__(&r5_seal_batch) old_batch=dlsym(base,"r5_seal_batch"); CHECK(old_batch);
    uint8_t keys[5][32],msg[8*256],wire[8*336],nn[8*32]={0},plain[256+16];
    CHECK(RAND_bytes((uint8_t*)keys,sizeof keys) && RAND_bytes(msg,sizeof msg));
    r5_key *old=old_create(keys[0],32),*single=r5_create(keys[1],32),*batch=r5_create(keys[2],32);
    EVP_CIPHER_CTX *enc=EVP_CIPHER_CTX_new(),*dec=EVP_CIPHER_CTX_new();
    CHECK(old && single && batch && enc && dec && EVP_EncryptInit_ex(enc,EVP_aes_256_gcm(),NULL,keys[3],NULL));
    const char *names[]={"Opt5-single","Candidate-single","Candidate-batch","AES-GCM","AEGIS-256X4","Opt5-batch"};
    uint64_t seq=0;
    for(int n=32;n<=256;n*=8) for(int count=1;count<=8;count*=2){
        int reps=8192/count;
        for(int r=0;r<6;r++)for(int slot=0;slot<6;slot++){
            int e=(r+slot+process)%6,stride=n+((e==3||e==4)?16:80);
            uint64_t start=now();
            for(int b=0;b<reps;b++){
                for(int i=0;i<count;i++){seq++;memcpy(nn+i*32,&seq,8);}
                if(e==5){
                    CHECK(old_batch(old,wire,sizeof wire,msg,n,NULL,0,nn,count));
                    continue;
                }
                if(e==2){
                    CHECK(r5_seal_batch(batch,wire,sizeof wire,msg,n,NULL,0,nn,count));
                    continue;
                }
                for(int i=0;i<count;i++){
                    uint8_t *w=wire+i*stride,*m=msg+i*n,*nonce=nn+i*32;
                    if(e==0) CHECK(old_seal(old,w,stride,m,n,NULL,0,nonce));
                    else if(e==1) CHECK(r5_seal(single,w,stride,m,n,NULL,0,nonce));
                    else if(e==3){
                        int len,tail;
                        CHECK(EVP_EncryptInit_ex(enc,NULL,NULL,NULL,nonce) && EVP_EncryptUpdate(enc,w,&len,m,n)
                          && EVP_EncryptFinal_ex(enc,w+len,&tail) && EVP_CIPHER_CTX_ctrl(enc,EVP_CTRL_AEAD_GET_TAG,16,w+n));
                    } else CHECK(!aegis256x4_encrypt_detached(w,w+n,16,m,n,NULL,0,nonce,keys[4]));
                }
            }
            uint64_t dt=now()-start;
            for(int i=0;i<count;i++){
                uint8_t *w=wire+i*stride,*nonce=nn+i*32;
                if(e==0 || e==5) CHECK(old_open(old,plain,n,w,stride,NULL,0,nonce));
                else if(e<3) CHECK(r5_open(e==1?single:batch,plain,n,w,stride,NULL,0,nonce));
                else if(e==3){
                    int len,tail;
                    CHECK(EVP_DecryptInit_ex(dec,EVP_aes_256_gcm(),NULL,keys[3],nonce) && EVP_DecryptUpdate(dec,plain,&len,w,n)
                        && EVP_CIPHER_CTX_ctrl(dec,EVP_CTRL_AEAD_SET_TAG,16,w+n) && EVP_DecryptFinal_ex(dec,plain+len,&tail));
                } else CHECK(!aegis256x4_decrypt_detached(plain,w,n,w+n,16,NULL,0,nonce,keys[4]));
                CHECK(!memcmp(plain,msg+i*n,n));
            }
            if(r) printf("%d,%d,%d,%d,%s,%d,%llu\n",process,n,count,r,names[e],reps*count,(unsigned long long)dt);
        }
    }
    old_free(old);r5_free(single);r5_free(batch);EVP_CIPHER_CTX_free(enc);EVP_CIPHER_CTX_free(dec);dlclose(base);
}
