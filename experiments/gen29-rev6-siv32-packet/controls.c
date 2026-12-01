#define main siv_reference_benchmark
#define FCR_LAB_INCLUDED
#include "../gen29-rev6-siv32/bench.c"
#include "packet.c"
#undef main
static int network_record(fixture *f,int e,int dec,byte *out,const byte *in,size_t n)
{
    static const byte aad[16]={0};
    if(e==OPT7) return dec?r5_open(f->old,out,n,in,n+80,aad,16,f->nonce):
                             r5_seal(f->old,out,n+80,in,n,aad,16,f->nonce);
    if(e==LAB) return dec?lab_open(&f->lab,out,n,in,n+32,aad,16,f->nonce):
                          lab_seal(&f->lab,out,n+32,in,n,aad,16,f->nonce);
    byte *dst=dec?f->private_buf:out;
    int ok;
    if(e==AEGIS){
        ok=dec?!aegis256x4_decrypt_detached(dst,in,n,in+n,16,aad,16,f->nonce,f->key):
               !aegis256x4_encrypt_detached(dst,dst+n,16,in,n,aad,16,f->nonce,f->key);
    }else{
        EVP_CIPHER_CTX *ctx=f->ctx[e-GCMSIV][dec];
        int len=0,tail=0;
        if(e==GCMSIV) {
            ok=EVP_CIPHER_CTX_reset(ctx) && EVP_CipherInit_ex2(ctx,f->cipher[0],f->key,f->nonce,!dec,NULL);
        } else ok=EVP_CipherInit_ex2(ctx,NULL,NULL,f->nonce,!dec,NULL);
        if(ok && dec) ok=EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_SET_TAG,16,(void *)(in+n));
        if(ok) ok=EVP_CipherUpdate(ctx,NULL,&len,aad,16);
        if(ok) ok=EVP_CipherUpdate(ctx,dst,&len,in,(int)n);
        if(ok) ok=EVP_CipherFinal_ex(ctx,dst+len,&tail);
        if(ok) ok=(size_t)(len+tail)==n;
        if(ok && !dec) ok=EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,dst+n);
    }
    if(dec){ if(ok) memcpy(out,dst,n); OPENSSL_cleanse(dst,n); }
    return ok;
}

int main(int argc,char **argv){
    CHECK(argc==2 && !aegis_init());
    int pid=atoi(argv[1]);
    fixture f={0};
    CHECK(RAND_bytes(f.key,32));
    f.old=r5_create(f.key,32); CHECK(f.old && lab_init(&f.lab,f.key));
    for(int j=0;j<2;j++){
        f.cipher[j]=EVP_CIPHER_fetch(NULL,names[GCMSIV+j],NULL);
        CHECK(f.cipher[j]);
        for(int op=0;op<2;op++){
            f.ctx[j][op]=EVP_CIPHER_CTX_new();CHECK(f.ctx[j][op]);
            CHECK(EVP_CipherInit_ex2(f.ctx[j][op],f.cipher[j],f.key,f.nonce,!op,NULL));
        }
    }
    byte messages[8][1500], wires[8][1580],plain[1500],scratch[1516];
    f.private_buf=scratch;
    CHECK(RAND_bytes(&messages[0][0],sizeof messages));
    size_t sizes[]={32,64,128,256,512,972,1200,1500};
    byte nonces[8][12]={{0}},aad8[128]={0};
    byte flat[8*1580], old_nonces[8][32]={{0}};
    uint64_t counter=0;
    for(int idx=0;idx<8;idx++){
        size_t n=sizes[(idx+pid)%8];
        for(int r=0;r<6;r++)for(int slot=0;slot<=COUNT;slot++){
            int e=(pid+r+slot)%(COUNT+1);
            uint64_t start=ns();
            for(int j=0;j<512;j++) {
                if(e==COUNT){
                    for(int i=0;i<8;i++)store64(nonces[i],++counter);
                    CHECK(packet_seal8(&f.lab,flat,sizeof flat,(const byte *)messages,sizeof messages,n,
                                       aad8,sizeof aad8,16,nonces));
                    continue;
                }
                if(e==OPT7){
                    for(int i=0;i<8;i++)store64(old_nonces[i],++counter);
                    CHECK(r5_seal_batch(f.old,flat,sizeof flat,(const byte *)messages,n,aad8,16,
                                        (const byte *)old_nonces,8));
                    continue;
                }
                for(int i=0;i<8;i++){
                    store64(f.nonce,++counter);
                    CHECK(network_record(&f,e,0,wires[i],((const byte *)messages)+i*n,n));
                }
            }
            uint64_t elapsed=ns()-start;
            for(int i=0;i<8;i++){
                store64(f.nonce,counter-7+i);
                if(e==COUNT){
                    CHECK(lab_open(&f.lab,plain,n,flat+i*(n+32),n+32,aad8,16,f.nonce));
                    CHECK(!memcmp(plain,((const byte *)messages)+i*n,n));
                    continue;
                }
                if(e==OPT7){
                    CHECK(r5_open(f.old,plain,n,flat+i*(n+80),n+80,aad8,16,f.nonce));
                    CHECK(!memcmp(plain,((const byte *)messages)+i*n,n));
                    continue;
                }
                if (!network_record(&f,e,1,plain,wires[i],n) || memcmp(plain,((const byte *)messages)+i*n,n)) {fprintf(stderr,"roundtrip failed %s size %zu round %d lane %d\n",names[e],n,r,i); abort();}
            }
            if(r)printf("%d,%zu,%d,%s,%.3f\n",pid,n,r,e==COUNT?"SIV32-packet8":names[e],elapsed/4096.0);
        }
    }
    for(int j=0;j<2;j++){
        for(int op=0;op<2;op++)EVP_CIPHER_CTX_free(f.ctx[j][op]);
        EVP_CIPHER_free(f.cipher[j]);
    }
    lab_free(&f.lab);r5_free(f.old);
}
