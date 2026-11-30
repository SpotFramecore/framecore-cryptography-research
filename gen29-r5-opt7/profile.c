#define _GNU_SOURCE
#include "portable.c"
#include <stdio.h>
#include <time.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

static uint64_t ns(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
int main(void){
    const size_t n=1<<24;
    byte k[32]={0},nonce[32]={0},salt[32]={0},mac[48];
    byte *in=calloc(1,n),*out=malloc(n);
    r5_key *key=r5_create(k,32);
    block derived[3];
    if(!in || !out || !key) abort();
    derive(key,nonce,salt,n,derived);
    struct perf_event_attr attr={.type=PERF_TYPE_HARDWARE,.size=sizeof attr,
        .config=PERF_COUNT_HW_CPU_CYCLES,.disabled=1,.exclude_kernel=1,.exclude_hv=1};
    int fd=syscall(SYS_perf_event_open,&attr,0,-1,-1,0);
    puts("round,component,ns,cycles");
    for(int r=0;r<8;r++) for(int slot=0;slot<3;slot++){
        int op=(slot+r)%3;
        uint64_t cycles=0;
        if(fd>=0){ioctl(fd,PERF_EVENT_IOC_RESET,0);ioctl(fd,PERF_EVENT_IOC_ENABLE,0);}
        uint64_t t=ns();
        if(op==2) trailer(key,mac,&derived[2],nonce,NULL,0,in,n,1);
        else body(key,out,in,n,derived,op);
        __asm__ volatile(""::"r"(out),"r"(mac):"memory");
        t=ns()-t;
        if(fd>=0){ioctl(fd,PERF_EVENT_IOC_DISABLE,0);if(read(fd,&cycles,8)!=8) abort();}
        if(r) printf("%d,%s,%llu,%llu\n",r,op==2?"trailer":op?"inverse_body":"forward_body",
                    (unsigned long long)t,(unsigned long long)cycles);
    }
    if(fd>=0)close(fd);
    r5_free(key); free(in); free(out);
}
