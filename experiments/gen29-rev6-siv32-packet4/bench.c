#ifdef BASELINE
#include "../gen29-rev6-siv32-packet2/packet.c"
#else
#include "packet.c"
#endif
#include <aegis.h>
#include <stdio.h>
#include <time.h>
#define T(x) do{if(!(x))abort();}while(0)
static uint64_t now(void){struct timespec t;T(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
enum { FCR,GCM,AEGIS };
typedef struct {
    lab_key k; EVP_CIPHER_CTX *ctx[2];
    byte key[32],nonce[8][32],small[8][12],aad[128],msg[16384],wire[16640];
#ifndef BASELINE
    packet_buffer reader,result;
#else
    byte plain[16384];
#endif
    byte *stage,*out;
    uint64_t seq;
} fixture;
static int operation(fixture *f,int e,int dec,size_t n){
    if(!dec)for(int i=0;i<8;i++){
        if(e==FCR)store64(f->small[i],++f->seq);
        else store64(f->nonce[i],++f->seq);
    }
    if(e==FCR){
        if(!dec)return packet_seal8(&f->k,f->wire,sizeof f->wire,f->msg,sizeof f->msg,n,f->aad,128,16,f->small);
#ifdef BASELINE
        for(int i=0;i<8;i++)if(!lab_open(&f->k,f->plain+i*n,n,f->wire+i*(n+32),n+32,f->aad+i*16,16,f->small[i]))return 0;
        return 1;
#else
        return packet_open8(&f->k,&f->reader,&f->result,f->wire,8*(n+32),n,f->aad,128,16,f->small);
#endif
    }
    int ok=1;
    for(int i=0;i<8;i++){
        byte *w=f->wire+i*(n+16),*a=f->aad+i*16,*m=f->msg+i*n,*dst=f->stage+i*n;
        if(e==AEGIS){
            if(dec)ok &= !aegis256x4_decrypt_detached(dst,w,n,w+n,16,a,16,f->nonce[i],f->key);
            else ok &= !aegis256x4_encrypt_detached(w,w+n,16,m,n,a,16,f->nonce[i],f->key);
        }else{
            int l=0,t=0; EVP_CIPHER_CTX *c=f->ctx[dec];
            int good=EVP_CipherInit_ex2(c,NULL,NULL,f->nonce[i],!dec,NULL);
            if(dec)good=good && EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_SET_TAG,16,w+n);
            good=good && EVP_CipherUpdate(c,NULL,&l,a,16) && EVP_CipherUpdate(c,dec?dst:w,&l,dec?w:m,n);
            good=good && EVP_CipherFinal_ex(c,(dec?dst:w)+l,&t) && (size_t)(l+t)==n;
            if(!dec)good=good && EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_GET_TAG,16,w+n);
            ok &= good;
        }
    }
    if(dec){if(ok){byte *old=f->out;f->out=f->stage;f->stage=old;}else OPENSSL_cleanse(f->stage,8*n);}
    return ok;
}
int main(int argc,char **argv){
    T(argc==2);int p=atoi(argv[1]);fixture f={0};
    T(RAND_bytes(f.key,32)&&RAND_bytes(f.aad,128)&&RAND_bytes(f.msg,sizeof f.msg)&&lab_init(&f.k,f.key)&&!aegis_init());
    for(int j=0;j<2;j++){f.ctx[j]=EVP_CIPHER_CTX_new();T(f.ctx[j]&&EVP_CipherInit_ex2(f.ctx[j],EVP_aes_256_gcm(),f.key,f.nonce[0],!j,NULL));}
    f.stage=malloc(16384);f.out=malloc(16384);T(f.stage&&f.out);
#ifndef BASELINE
    T(buffer_init(&f.reader)&&buffer_init(&f.result));
#endif
    size_t sizes[]={32,64,128,256,512,972,1200,1500};
    for(int idx=0;idx<8;idx++)for(int op=0;op<3;op++)for(int r=0;r<5;r++)for(int slot=0;slot<3;slot++){
        int e=(slot+p+r)%3;
#ifdef BASELINE
        if(e!=FCR)continue;
#endif
        size_t n=sizes[(idx+p)%8];T(operation(&f,e,0,n));uint64_t start=now();
        for(int j=0;j<1024;j++){if(op!=1)T(operation(&f,e,0,n));if(op!=0)T(operation(&f,e,1,n));}
        uint64_t elapsed=now()-start;
        if(op==0)T(operation(&f,e,1,n));
#ifdef BASELINE
        byte *plain=f.plain;
#else
        byte *plain=e==FCR?f.result.data:f.out;
#endif
        T(!memcmp(plain,f.msg,8*n));
        if(r)printf("%d,%zu,%d,%d,%d,%.3f\n",p,n,op,e,r,elapsed/8192.);
    }
#ifndef BASELINE
    buffer_free(&f.reader);buffer_free(&f.result);
#endif
    free(f.stage);free(f.out);lab_free(&f.k);for(int j=0;j<2;j++)EVP_CIPHER_CTX_free(f.ctx[j]);
}
