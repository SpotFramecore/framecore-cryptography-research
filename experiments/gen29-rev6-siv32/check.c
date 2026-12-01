#include "lab.c"
#include <stdio.h>
#define MUST(x) do{if(!(x))abort();}while(0)
int main(void){
    byte k[32]={1}, nonce[12]={3}, aad[65]={7}, w[4160],w2[4160],out[4128],m[4128];
    lab_key ctx,other;
    MUST(lab_init(&ctx,k)); k[1]=1; MUST(lab_init(&other,k)); MUST(RAND_bytes(m,sizeof m));
    size_t sizes[]={0,1,31,32,63,64,65,255,256,257,1023,1024,4097};
    for(size_t j=0;j<sizeof sizes/sizeof *sizes;j++)for(size_t an=0;an<=65;an+=13){
        size_t n=sizes[j]; MUST(lab_seal(&ctx,w,sizeof w,m,n,aad,an,nonce));
        MUST(lab_seal(&ctx,w2,sizeof w2,m,n,aad,an,nonce)&&!memcmp(w,w2,n+32));
        MUST(lab_open(&ctx,out,sizeof out,w,n+32,aad,an,nonce)&&!memcmp(out,m,n));
        memset(out,0xa5,sizeof out);
        MUST(!lab_open(&other,out,sizeof out,w,n+32,aad,an,nonce));
        nonce[2]^=1;MUST(!lab_open(&ctx,out,sizeof out,w,n+32,aad,an,nonce));nonce[2]^=1;
        if(an){aad[an-1]^=1;MUST(!lab_open(&ctx,out,sizeof out,w,n+32,aad,an,nonce));aad[an-1]^=1;}
        if(n){m[n-1]^=1;MUST(lab_seal(&ctx,w2,sizeof w2,m,n,aad,an,nonce)&&memcmp(w,w2,32));m[n-1]^=1;}
        for(size_t pos=0;pos<n+32;pos+=(n+32>64?31:1)){
            w[pos]^=1;MUST(!lab_open(&ctx,out,sizeof out,w,n+32,aad,an,nonce));w[pos]^=1;
        }
        for(size_t i=0;i<sizeof out;i++)MUST(out[i]==0xa5);
    }
    lab_free(&ctx);lab_free(&other);puts("PASS 78 length/AAD cases, determinism, final-byte sensitivity, rejection and output preservation");
}
