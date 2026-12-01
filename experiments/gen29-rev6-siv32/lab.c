#include "../../gen29-r5-opt7/portable.c"
#include <blake3.h>

typedef struct {
    r5_key *body_key;
    byte auth[32];
    byte *private_buf;
    size_t capacity;
} lab_key;

static void subkey(const char *domain,const byte *master,byte out[32])
{
    blake3_hasher state;
    blake3_hasher_init_derive_key(&state,domain);
    blake3_hasher_update(&state,master,32);
    blake3_hasher_finalize(&state,out,32);
    OPENSSL_cleanse(&state,sizeof state);
}

static int lab_init(lab_key *k,const byte master[32])
{
    byte key[32];
    memset(k,0,sizeof *k);
    subkey("SPOTFRAMECORE FCR029 R6 SIV32 lab v1 body",master,key);
    k->body_key=r5_create(key,32);
    OPENSSL_cleanse(key,sizeof key);
    if(!k->body_key) return 0;
    subkey("SPOTFRAMECORE FCR029 R6 SIV32 lab v1 auth",master,k->auth);
    return 1;
}

static void lab_free(lab_key *k)
{
    r5_free(k->body_key);
    OPENSSL_clear_free(k->private_buf,k->capacity);
    OPENSSL_cleanse(k,sizeof *k);
}

static void synthetic(const lab_key *k,byte out[32],const byte nonce[12],
                      const byte *aad,size_t an,const byte *msg,size_t n)
{
    byte header[20];
    blake3_hasher state;
    memcpy(header,nonce,12);
    store64(header+12,an);
    blake3_hasher_init_keyed(&state,k->auth);
    blake3_hasher_update(&state,header,sizeof header);
    if(an) blake3_hasher_update(&state,aad,an);
    if(n) blake3_hasher_update(&state,msg,n);
    blake3_hasher_finalize(&state,out,32);
    OPENSSL_cleanse(&state,sizeof state);
}

static void crypt_body(const lab_key *k,byte *out,const byte *in,size_t n,
                       const byte nonce[12],const byte tag[32],int back)
{
    if(!n) return;
    block masks[3];
    for(int role=0;role<2;role++){
        if((role==0 && n<64) || (role==1 && n%64==0)) continue;
        block *x=&masks[role];
        memset(x->x,0,32); memcpy(x->x,nonce,12); memcpy(x->x+32,tag,32);
        add(x,&k->body_key->e[role][0]);
        for(int r=1;r<=16;r++){
            int cross=(r==4 || r==8 || r==12);
            round64(x,&k->body_key->e[role][r],cross,0);
            if(cross) skew(x,0);
        }
    }
    body(k->body_key,out,in,n,masks,back);
    OPENSSL_cleanse(masks,sizeof masks);
}

static int lab_args(const lab_key *k,byte *out,size_t cap,size_t on,
                    const byte *in,size_t inlen,const byte *a,size_t an,const byte *nonce)
{
    return k && k->body_key && nonce && cap>=on && (!on || out) && (!inlen || in)
        && (!an || a) && an<=R5_LIMIT && !overlap(out,on,in,inlen)
        && !overlap(out,on,a,an) && !overlap(out,on,nonce,12)
        && !overlap(out,on,k,sizeof *k) && !overlap(out,on,k->body_key,sizeof *k->body_key);
}

static int lab_seal(const lab_key *k,byte *out,size_t cap,const byte *m,size_t n,
                    const byte *a,size_t an,const byte nonce[12])
{
    if(n>R5_LIMIT || !lab_args(k,out,cap,n+32,m,n,a,an,nonce)) return 0;
    synthetic(k,out,nonce,a,an,m,n);
    crypt_body(k,out+32,m,n,nonce,out,0);
    return 1;
}

static int lab_open(lab_key *k,byte *out,size_t cap,const byte *wire,size_t wn,
                    const byte *a,size_t an,const byte nonce[12])
{
    if(wn<32 || wn-32>R5_LIMIT) return 0;
    size_t n=wn-32;
    if(!lab_args(k,out,cap,n,wire,wn,a,an,nonce)) return 0;
    if(n>k->capacity){
        byte *buf=OPENSSL_malloc(n);
        if(!buf) return 0;
        OPENSSL_clear_free(k->private_buf,k->capacity);
        k->private_buf=buf; k->capacity=n;
    }
    byte expected[32];
    crypt_body(k,k->private_buf,wire+32,n,nonce,wire,1);
    synthetic(k,expected,nonce,a,an,k->private_buf,n);
    int ok=CRYPTO_memcmp(expected,wire,32)==0;
    if(ok && n) memcpy(out,k->private_buf,n);
    if(n) OPENSSL_cleanse(k->private_buf,n);
    OPENSSL_cleanse(expected,sizeof expected);
    return ok;
}
