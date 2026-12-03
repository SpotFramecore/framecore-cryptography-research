#include "packet.c"
#include <stdio.h>
#define T(x) do{if(!(x)){fprintf(stderr,"failed at %d\n",__LINE__);abort();}}while(0)
int main(void){
    lab_key k,wrong;
    byte master[32]={3},nonce[8][12],aad[384],msg[16384],wire[16640],ref[2080];
    packet_buffer reader,res,held;
    T(buffer_init(&reader)&&buffer_init(&res)&&buffer_init(&held));
    T(lab_init(&k,master));master[3]++;T(lab_init(&wrong,master));
    T(RAND_bytes(msg,sizeof msg)&&RAND_bytes(aad,sizeof aad)&&RAND_bytes((byte*)nonce,sizeof nonce));
    for(size_t n=0;n<=2048;n++)for(size_t an=0;an<=48;an+=8){
        size_t wn=8*(n+32);
        T(packet_seal8(&k,wire,wn,msg,8*n,n,aad,8*an,an,nonce));
        for(int i=0;i<8;i++){
            T(lab_seal(&k,ref,sizeof ref,msg+i*n,n,aad+i*an,an,nonce[i]));
            T(!memcmp(ref,wire+i*(n+32),n+32));
        }
        byte *staged=reader.data;
        T(packet_open8(&k,&reader,&res,wire,wn,n,aad,8*an,an,nonce));
        T(res.data==staged && res.length==8*n && !memcmp(res.data,msg,8*n));
    }
    const size_t edges[]={0,1,32,63,64,65,128,256,512,972,988,989,1024,1200,1500,1984,2028,2048};
    for(size_t j=0;j<sizeof edges/sizeof *edges;j++)for(size_t an=0;an<=48;an++){
        size_t n=edges[j],wn=8*(n+32);
        T(packet_seal8(&k,wire,wn,msg,8*n,n,aad,8*an,an,nonce));
        for(size_t lane=0;lane<8;lane++){
            T(lab_seal(&k,ref,sizeof ref,msg+lane*n,n,aad+lane*an,an,nonce[lane]));
            T(!memcmp(wire+lane*(32+n),ref,n+32));
            size_t pos=lane*(32+n)+(n && (an&1)?31+n:(j+an)%32);
            wire[pos]^=1;
            byte *saved=res.data;
            T(!packet_open8(&k,&reader,&res,wire,wn,n,aad,8*an,an,nonce));
            T(res.data==saved && res.length==sizeof msg && !memcmp(res.data,msg,sizeof msg));
            for(size_t t=0;t<8*n;t++)T(!reader.data[t]);
            wire[pos]^=1;
        }
    }
    T(packet_open8(&k,&reader,&held,wire,sizeof wire,2048,aad,384,48,nonce));
    byte *saved=res.data;
    for(int lane=0;lane<8;lane++)for(int part=0;part<2;part++){
        size_t at=2080*lane+(part?2079:0);
        wire[at]^=1; T(!packet_open8(&k,&reader,&res,wire,sizeof wire,2048,aad,384,48,nonce)); wire[at]^=1;
        T(res.data==saved && res.length==sizeof msg && !memcmp(res.data,msg,sizeof msg));
        for(size_t j=0;j<sizeof msg;j++)T(reader.data[j]==0);
    }
    T(!packet_open8(&wrong,&reader,&res,wire,sizeof wire,2048,aad,384,48,nonce));
    nonce[3][0]^=1;T(!packet_open8(&k,&reader,&res,wire,sizeof wire,2048,aad,384,48,nonce));nonce[3][0]^=1;
    aad[47]^=1;T(!packet_open8(&k,&reader,&res,wire,sizeof wire,2048,aad,384,48,nonce));aad[47]^=1;
    T(!packet_open8(&k,&reader,&res,wire,sizeof wire-1,2048,aad,384,48,nonce));
    T(!packet_open8(&k,&reader,&reader,wire,sizeof wire,2048,aad,384,48,nonce));
    T(!memcmp(held.data,msg,sizeof msg));
    buffer_free(&res);buffer_free(&reader);buffer_free(&held);lab_free(&k);lab_free(&wrong);
    puts("PASS 114744 reference records and batch opens, rotations, per-lane corruption, failure atomicity and scratch wiping");
}
