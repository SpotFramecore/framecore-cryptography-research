#define _GNU_SOURCE
#include "batch.h"
#include <aegis.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define CHECK(v) do { if(!(v)) abort(); } while(0)
enum { REAL, PREPARED, FIXED, GCM, GCM_CTX, AEGIS, AEGIS_CTX, ENGINES };
static const char *names[]={"FCR-batch","FCR-prepared-batch","FCR-test-seal","GCM","GCM-CTX","AEGIS","AEGIS-CTX"};
extern int prepared_batch(const r5_key *,uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *);
static uint64_t ns(void){struct timespec t;CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
#ifdef FCR_FAST_CTX
static void ctx_tag(const SHA256_CTX *prefix,uint8_t out[32],const uint8_t *nonce,size_t nn,const uint8_t tag[16]){
    SHA256_CTX s;
    uint8_t blocks[128]={0};
    memcpy(blocks,prefix->data,32);
    memcpy(blocks+32,nonce,nn); memcpy(blocks+32+nn,tag,16);
    size_t bytes=48+nn;
    blocks[bytes]=128; blocks[126]=(uint8_t)(bytes>>5); blocks[127]=(uint8_t)(bytes<<3);
    SHA256_Init(&s); SHA256_Update(&s,blocks,sizeof blocks);
    for(int j=0;j<8;j++){
        uint32_t w=__builtin_bswap32(s.h[j]); memcpy(out+4*j,&w,4);
    }
    OPENSSL_cleanse(blocks,sizeof blocks); OPENSSL_cleanse(&s,sizeof s);
}
#else
static void ctx_tag(const SHA256_CTX *prefix,uint8_t out[32],const uint8_t *nonce,size_t nn,const uint8_t tag[16]){
    SHA256_CTX s=*prefix;
    SHA256_Update(&s,nonce,nn);
    SHA256_Update(&s,tag,16);
    SHA256_Final(out,&s);
    OPENSSL_cleanse(&s,sizeof s);
}
#endif
int main(int argc,char **argv){
    CHECK(argc==2 && !aegis_init());
    int pid=atoi(argv[1]);
    uint8_t keys[3][32],nonce[256]={0},tag[16],test[32];
    CHECK(RAND_bytes((uint8_t *)keys,sizeof keys));
    r5_key *f=r5_create(keys[0],32); CHECK(f);
    SHA256_CTX prefix[2]; for(int i=0;i<2;i++){CHECK(SHA256_Init(&prefix[i])); CHECK(SHA256_Update(&prefix[i],keys[i+1],32));}
#ifdef FCR_CONTEXT_FIELD
    for(int i=0;i<2;i++){
        uint8_t seed[64]="FCR029-R5-COMMIT";seed[17]=32;memcpy(seed+18,keys[i+1],32);
        SHA256_Init(&prefix[i]);SHA256_Update(&prefix[i],seed,64);
    }
#endif
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new(); CHECK(EVP_EncryptInit_ex(ctx,EVP_aes_256_gcm(),NULL,keys[1],NULL));
    uint64_t seq=0;
    for(int idx=0;idx<3;idx++){
        size_t n=(size_t[]){32,256,16777216}[idx], count=idx==2?1:8, reps=idx==2?1:512;
        uint8_t *m=malloc(n*count),*w=malloc((n+80)*count),*tmp=malloc(n+16),*salts=malloc(32*count*reps); CHECK(m&&w&&tmp&&salts);
        CHECK(RAND_bytes(m,(int)(n*count)));
        for(int r=0;r<6;r++)for(int slot=0;slot<ENGINES;slot++){
            int e=(pid+r+slot)%ENGINES;
            size_t stride=n+(e<=FIXED?80:(e==GCM_CTX||e==AEGIS_CTX)?32:16);
#ifdef FCR_CONTEXT_FIELD
            if(e==GCM_CTX||e==AEGIS_CTX) stride=n+48;
#endif
            CHECK(RAND_bytes(salts,(int)(32*count*reps)));
            uint64_t start=ns();
            for(size_t j=0;j<reps;j++){
                for(size_t i=0;i<count;i++){seq++; memcpy(nonce+32*i,&seq,8);}
                if(e==REAL){CHECK(r5_seal_batch(f,w,stride*count,m,n,NULL,0,nonce,count));continue;}
                if(e==PREPARED){CHECK(prepared_batch(f,w,stride*count,m,n,NULL,0,nonce,count,salts+32*j*count));continue;}
                for(size_t i=0;i<count;i++){
                    uint8_t *out=w+stride*i,*iv=nonce+32*i,*msg=m+i*n;
                    if(e==FIXED){CHECK(r5_test_seal(f,out,stride,msg,n,NULL,0,iv,salts+32*(j*count+i),1));continue;}
                    if(e==GCM||e==GCM_CTX){
                        int len,tail; CHECK(EVP_EncryptInit_ex(ctx,NULL,NULL,NULL,iv)&&EVP_EncryptUpdate(ctx,out,&len,msg,n)&&EVP_EncryptFinal_ex(ctx,out+len,&tail)&&EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,tag));
                    }else CHECK(!aegis256x4_encrypt_detached(out,tag,16,msg,n,NULL,0,iv,keys[2]));
#ifdef FCR_CONTEXT_FIELD
                    if(e==GCM_CTX||e==AEGIS_CTX){
                        SHA256_CTX state=prefix[e==AEGIS_CTX]; memcpy(out+n,tag,16);
                        SHA256_Update(&state,iv,32);SHA256_Final(out+n+16,&state);
                        OPENSSL_cleanse(&state,sizeof state);
                    }
#else
                    if(e==GCM_CTX||e==AEGIS_CTX) ctx_tag(&prefix[e==AEGIS_CTX],out+n,iv,e==GCM_CTX?12:32,tag);
#endif
                    else memcpy(out+n,tag,16);
                }
            }
            uint64_t dt=ns()-start;
            for(size_t i=0;i<count;i++){
                uint8_t *out=w+stride*i,*iv=nonce+32*i,*msg=m+n*i;
                if(e<=FIXED){CHECK(r5_open(f,tmp,n,out,stride,NULL,0,iv));CHECK(!memcmp(tmp,msg,n));continue;}
                if(e==GCM||e==GCM_CTX){
                    int len,tail;CHECK(EVP_EncryptInit_ex(ctx,NULL,NULL,NULL,iv)&&EVP_EncryptUpdate(ctx,tmp,&len,msg,n)&&EVP_EncryptFinal_ex(ctx,tmp+len,&tail)&&EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,tag));
                }else CHECK(!aegis256x4_encrypt_detached(tmp,tag,16,msg,n,NULL,0,iv,keys[2]));
                CHECK(!memcmp(tmp,out,n));
                if(e==GCM_CTX||e==AEGIS_CTX){
#ifdef FCR_CONTEXT_FIELD
                    uint8_t buf[96]="FCR029-R5-COMMIT";buf[17]=32;
                    memcpy(buf+18,keys[1+(e==AEGIS_CTX)],32);memcpy(buf+64,iv,32);
                    SHA256(buf,96,test);CHECK(!memcmp(tag,out+n,16) && !memcmp(test,out+n+16,32));
#else
                    uint8_t buf[80];size_t nn=e==GCM_CTX?12:32;
                    memcpy(buf,keys[1+(e==AEGIS_CTX)],32);memcpy(buf+32,iv,nn);memcpy(buf+32+nn,tag,16);
                    SHA256(buf,48+nn,test);CHECK(!memcmp(test,out+n,32));
#endif
                }else CHECK(!memcmp(tag,out+n,16));
            }
            if(r) printf("%d,%zu,%zu,%d,%s,%zu,%llu\n",pid,n,count,r,names[e],reps*count,(unsigned long long)dt);
        }
        free(m);free(w);free(tmp);free(salts);
    }
    r5_free(f);EVP_CIPHER_CTX_free(ctx);
}
