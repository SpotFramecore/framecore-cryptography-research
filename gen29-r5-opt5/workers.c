#define _GNU_SOURCE
#include "../opt5/fcr029r5.h"
#include <aegis.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <omp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sched.h>
#include <dlfcn.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"failed line %d\n",__LINE__); abort();}} while(0)
static __typeof__(&r5_create) prior_create;
static __typeof__(&r5_free) prior_free;
static __typeof__(&r5_seal) prior_seal;
static __typeof__(&r5_open) prior_open;
typedef struct {
 int n,engine;
 uint8_t key[32],nonce[32],*msg,*wire,*out,*tmp;
 uint64_t seq;
 EVP_CIPHER_CTX *enc,*dec;
 r5_key *old;
 r5_key *current;
} job;
static int run(job *j,int open){
 int n=j->n; uint8_t *w=j->wire,*m=j->msg,*o=j->out,*nn=j->nonce;
 if(!open) { ++j->seq; memcpy(nn,&j->seq,8); }
 switch(j->engine){
 case 0:return open?prior_open(j->old,o,n,w,n+80,NULL,0,nn):prior_seal(j->old,w,n+80,m,n,NULL,0,nn);
 case 1:return open?r5_open(j->current,o,n,w,n+80,NULL,0,nn):r5_seal(j->current,w,n+80,m,n,NULL,0,nn);
 case 2:{
  int len,tail;
  if(open){
   if(!EVP_DecryptInit_ex(j->dec,NULL,NULL,NULL,nn) || !EVP_DecryptUpdate(j->dec,j->tmp,&len,w,n) ||
      !EVP_CIPHER_CTX_ctrl(j->dec,EVP_CTRL_AEAD_SET_TAG,16,w+n) || !EVP_DecryptFinal_ex(j->dec,j->tmp+len,&tail)) return 0;
   memcpy(o,j->tmp,n); return 1;
  }
  return EVP_EncryptInit_ex(j->enc,NULL,NULL,NULL,nn) && EVP_EncryptUpdate(j->enc,w,&len,m,n) &&
         EVP_EncryptFinal_ex(j->enc,w+len,&tail) && EVP_CIPHER_CTX_ctrl(j->enc,EVP_CTRL_AEAD_GET_TAG,16,w+n);
 }
 default:
  if(!open)return aegis256x4_encrypt_detached(w,w+n,16,m,n,NULL,0,nn,j->key)==0;
  if(aegis256x4_decrypt_detached(j->tmp,w,n,w+n,16,NULL,0,nn,j->key))return 0;
  memcpy(o,j->tmp,n);return 1;
 }
}
int main(int argc,char **argv){
 CHECK(argc==6 && aegis_init()==0);
 void *prior=dlopen(argv[5],RTLD_NOW|RTLD_LOCAL); CHECK(prior);
 prior_create=dlsym(prior,"r5_create"); prior_free=dlsym(prior,"r5_free");
 prior_seal=dlsym(prior,"r5_seal"); prior_open=dlsym(prior,"r5_open");
 CHECK(prior_create && prior_free && prior_seal && prior_open);
 int p=atoi(argv[1]),n=atoi(argv[2]),t=atoi(argv[3]),first=atoi(argv[4]);
 int reps=n<=256?5000:(32*1024*1024/n);
 const char *names[]={"Opt4","Opt5","AES-GCM","AEGIS-256X4"};
 #pragma omp parallel num_threads(t)
 {
 int id=omp_get_thread_num(); CHECK(omp_get_num_threads()==t);
 omp_set_num_threads(1);
 cpu_set_t mask; CPU_ZERO(&mask); CPU_SET(first+id,&mask);CHECK(sched_setaffinity(0,sizeof(mask),&mask)==0);
 for(int slot=0;slot<4;slot++){
  int e=(p+slot)%4;
  job j={.n=n,.engine=e};
  j.msg=malloc(n);j.wire=malloc(n+80);j.out=malloc(n);j.tmp=malloc(n+32);
  CHECK(j.msg && j.wire && j.out && j.tmp && RAND_bytes(j.key,32) && RAND_bytes(j.msg,n));
  j.old=prior_create(j.key,32);j.current=r5_create(j.key,32);j.enc=EVP_CIPHER_CTX_new();j.dec=EVP_CIPHER_CTX_new();
  CHECK(j.old && j.current && j.enc && j.dec);
  CHECK(EVP_EncryptInit_ex(j.enc,EVP_aes_256_gcm(),NULL,j.key,NULL) && EVP_DecryptInit_ex(j.dec,EVP_aes_256_gcm(),NULL,j.key,NULL));
  CHECK(run(&j,0) && run(&j,1) && !memcmp(j.out,j.msg,n));
  for(int op=0;op<2;op++)for(int round=0;round<4;round++){
   #pragma omp barrier
   double start=omp_get_wtime();
   for(int k=0;k<reps;k++)CHECK(run(&j,op));
   #pragma omp barrier
   double elapsed=omp_get_wtime()-start;
   if(!id && round)printf("%d,%d,%d,%s,%s,%d,%d,%.0f\n",p,n,t,names[e],op?"open":"seal",round,t*reps,elapsed*1e9);
   CHECK(run(&j,1) && !memcmp(j.out,j.msg,n));
  }
  prior_free(j.old);r5_free(j.current);EVP_CIPHER_CTX_free(j.enc);EVP_CIPHER_CTX_free(j.dec);
  free(j.msg);free(j.out);free(j.tmp);free(j.wire);
 }
 }
}
