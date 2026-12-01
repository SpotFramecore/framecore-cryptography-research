#include "packet.c"
#include <stdio.h>
#include <math.h>
#include <time.h>
typedef struct {long count; double mean,m2;} samples;
static void observe(samples *s,double x){
    s->count++;
    double delta=x-s->mean;
    s->mean+=delta/s->count;
    s->m2+=delta*(x-s->mean);
}
static uint64_t stamp(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC_RAW,&t)) abort();
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
int main(void){
    enum {trials=100000};
    lab_key k;
    byte master[32],choice[trials],data[8*256],random[sizeof data],aad[128]={0};
    byte nonces[8][12]={{0}},wire[8*288];
    if(!RAND_bytes(master,sizeof master)||!lab_init(&k,master)||!RAND_bytes(choice,trials))abort();
    samples classes[2]={{0}};
    for(int j=0;j<trials+1000;j++){
        int group=choice[j%trials]&1;
        if(!RAND_bytes(random,sizeof random))abort();
        if(group) memcpy(data,random,sizeof data); else memset(data,0,sizeof data);
        uint64_t t=stamp();
        if(!packet_seal8(&k,wire,sizeof wire,data,sizeof data,256,aad,sizeof aad,16,nonces))abort();
        uint64_t elapsed=stamp()-t;
        if(j>=1000)observe(&classes[group],(double)elapsed);
    }
    double v=0;
    for(int i=0;i<2;i++){
        samples s=classes[i];printf("class %d count %ld mean_ns %.2f\n",i,s.count,s.mean);
        v+=s.m2/((double)s.count*(s.count-1));
    }
    printf("Welch t %.3f\n",(classes[0].mean-classes[1].mean)/sqrt(v));
    lab_free(&k);
}
