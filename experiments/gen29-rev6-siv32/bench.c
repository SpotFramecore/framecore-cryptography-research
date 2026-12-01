#define _GNU_SOURCE
#include "lab.c"
#include <aegis.h>
#include <stdio.h>
#include <time.h>
#define CHECK(v) do { if(!(v)){fprintf(stderr,"check failed at %d\n",__LINE__);abort();} } while(0)
enum { OPT7, LAB, GCMSIV, GCM, AEGIS, COUNT };
static const char *names[]={"Opt7","SIV32","AES-256-GCM-SIV","AES-256-GCM","AEGIS-256X4"};
static size_t extra[]={80,32,16,16,16};
typedef struct {
    byte key[32],nonce[32],*private_buf;
    lab_key lab;
    r5_key *old;
    EVP_CIPHER *cipher[2];
    EVP_CIPHER_CTX *ctx[2][2];
} fixture;

static int record(fixture *f,int e,int dec,byte *out,const byte *in,size_t n)
{
    if(e==OPT7) return dec?r5_open(f->old,out,n,in,n+80,NULL,0,f->nonce):
                             r5_seal(f->old,out,n+80,in,n,NULL,0,f->nonce);
    if(e==LAB) return dec?lab_open(&f->lab,out,n,in,n+32,NULL,0,f->nonce):
                          lab_seal(&f->lab,out,n+32,in,n,NULL,0,f->nonce);
    byte *dst=dec?f->private_buf:out;
    int ok;
    if(e==AEGIS){
        ok=dec?!aegis256x4_decrypt_detached(dst,in,n,in+n,16,NULL,0,f->nonce,f->key):
               !aegis256x4_encrypt_detached(dst,dst+n,16,in,n,NULL,0,f->nonce,f->key);
    }else{
        EVP_CIPHER_CTX *ctx=f->ctx[e-GCMSIV][dec];
        int len=0,tail=0;
        ok=EVP_CipherInit_ex2(ctx,NULL,NULL,f->nonce,!dec,NULL);
        if(ok && dec) ok=EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_SET_TAG,16,(void *)(in+n));
        if(ok) ok=EVP_CipherUpdate(ctx,dst,&len,in,(int)n);
        if(ok) ok=EVP_CipherFinal_ex(ctx,dst+len,&tail);
        if(ok) ok=(size_t)(len+tail)==n;
        if(ok && !dec) ok=EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,dst+n);
    }
    if(dec){ if(ok) memcpy(out,dst,n); OPENSSL_cleanse(dst,n); }
    return ok;
}
static uint64_t ns(void){struct timespec t;CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char **argv){
    CHECK(argc==2 && !aegis_init());
    int pid=atoi(argv[1]);
    fixture f={0};
    CHECK(RAND_bytes(f.key,32) && RAND_bytes(f.nonce,12)); CHECK(lab_init(&f.lab,f.key));
    f.old=r5_create(f.key,32);CHECK(f.old);
    for(int j=0;j<2;j++){
        f.cipher[j]=EVP_CIPHER_fetch(NULL,names[GCMSIV+j],NULL);CHECK(f.cipher[j]);
        for(int op=0;op<2;op++){
            f.ctx[j][op]=EVP_CIPHER_CTX_new();CHECK(f.ctx[j][op]);
            CHECK(EVP_CipherInit_ex2(f.ctx[j][op],f.cipher[j],f.key,f.nonce,!op,NULL));
        }
    }
    size_t sizes[]={32,256,4194304,16777216};
    uint64_t sequence=0;
    for(int idx=0;idx<4;idx++){
        size_t n=sizes[(idx+pid)%4], reps=n<=256?2048:16777216/n;
        byte *msg=malloc(n),*w=malloc(n+80),*plain=malloc(n);
        f.private_buf=malloc(n+16);CHECK(msg&&w&&plain&&f.private_buf&&RAND_bytes(msg,n));
        for(int op=0;op<2;op++) for(int r=0;r<4;r++) for(int slot=0;slot<COUNT;slot++){
            int e=(pid+r+slot)%COUNT;
            store64(f.nonce,++sequence); CHECK(record(&f,e,0,w,msg,n));
            CHECK(record(&f,e,1,plain,w,n) && !memcmp(plain,msg,n));
            uint64_t start=ns();
            for(size_t j=0;j<reps;j++){
                if(!op) store64(f.nonce,++sequence);
                CHECK(record(&f,e,op,op?plain:w,op?w:msg,n));
            }
            uint64_t elapsed=ns()-start;
            if(!op) CHECK(record(&f,e,1,plain,w,n));
            CHECK(!memcmp(plain,msg,n));
            if(r) printf("%d,%zu,%d,%s,%s,%zu,%llu\n",pid,n,r,names[e],op?"open":"seal",reps,(unsigned long long)elapsed);
        }
        free(msg);free(w);free(plain);free(f.private_buf);
    }
    for(int i=0;i<2;i++){for(int j=0;j<2;j++) EVP_CIPHER_CTX_free(f.ctx[i][j]);EVP_CIPHER_free(f.cipher[i]);}
    lab_free(&f.lab);r5_free(f.old);
}
