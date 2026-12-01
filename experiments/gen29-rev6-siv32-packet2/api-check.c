#include "packet.c"
#include <stdio.h>
#define TEST(v) do { if(!(v)) abort(); } while(0)
int main(void){
    lab_key k;
    byte master[32]={1},nonces[8][12]={{0}},aad[8*48],msg[8*2048];
    byte wire[8*2080],expected[2080],plain[2048];
    TEST(lab_init(&k,master));
    TEST(RAND_bytes(msg,sizeof msg) && RAND_bytes(aad,sizeof aad));
    for(size_t an=0;an<=48;an+=8)for(size_t n=0;n<=2048;n++){
        TEST(packet_seal8(&k,wire,sizeof wire,msg,sizeof msg,n,aad,sizeof aad,an,nonces));
        for(size_t i=0;i<8;i++){
            TEST(lab_seal(&k,expected,sizeof expected,msg+i*n,n,aad+i*an,an,nonces[i]));
            TEST(!memcmp(expected,wire+i*(n+32),n+32));
        }
    }
    TEST(!packet_seal8(&k,wire,511,msg,256,32,aad,128,16,nonces));
    TEST(!packet_seal8(&k,msg,sizeof msg,msg,256,32,aad,128,16,nonces));
    TEST(!packet_seal8(&k,wire,sizeof wire,msg,255,32,aad,128,16,nonces));
    TEST(!packet_seal8(&k,wire,sizeof wire,msg,256,32,aad,127,16,nonces));
    TEST(!packet_seal8(&k,wire,sizeof wire,NULL,0,SIZE_MAX,NULL,0,0,nonces));
    TEST(packet_seal8(&k,wire,sizeof wire,NULL,0,0,NULL,0,0,nonces));
    TEST(packet_seal8(&k,wire,sizeof wire,msg,sizeof msg,1500,aad,sizeof aad,16,nonces));
    wire[1531]^=1;memset(plain,0xa5,sizeof plain);
    TEST(!lab_open(&k,plain,sizeof plain,wire,1532,aad,16,nonces[0]));
    for(size_t i=0;i<sizeof plain;i++) TEST(plain[i]==0xa5);
    lab_free(&k);
    puts("PASS 114744 byte-exact packet records, bounds, alias rejection and verified output preservation");
}
