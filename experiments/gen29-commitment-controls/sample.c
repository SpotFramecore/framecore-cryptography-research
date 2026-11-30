#define _GNU_SOURCE
#include "../../gen29-r5-opt7/portable.c"
#include <signal.h>
#include <ucontext.h>
#include <sys/time.h>
#include <stdio.h>
extern char __executable_start,etext;
static volatile sig_atomic_t pcs[8192],unknown;
static void tick(int sig,siginfo_t *si,void *raw){
    (void)sig;(void)si;
    uintptr_t pc=((ucontext_t *)raw)->uc_mcontext.gregs[REG_RIP];
    uintptr_t start=(uintptr_t)&__executable_start;
    if(pc>=start && pc<(uintptr_t)&etext && (pc-start)/8<8192)pcs[(pc-start)/8]++;
    else unknown++;
}
int main(int argc,char **argv){
    if(argc!=2)abort();
    int dec=atoi(argv[1]);
    size_t n=1<<24;byte *msg=calloc(1,n),*wire=malloc(n+80),*plain=malloc(n);
    byte key[32],nn[32]={0};
    if(!msg||!wire||!plain||!RAND_bytes(key,32))abort();
    r5_key *k=r5_create(key,32); if(!k||!r5_seal(k,wire,n+80,msg,n,NULL,0,nn))abort();
    struct sigaction action={.sa_sigaction=tick,.sa_flags=SA_SIGINFO};sigemptyset(&action.sa_mask);
    if(sigaction(SIGPROF,&action,NULL))abort();
    struct itimerval timer={{0,1000},{0,1000}};
    if(setitimer(ITIMER_PROF,&timer,NULL))abort();
    for(unsigned i=0;i<512;i++){
        if(dec){if(!r5_open(k,plain,n,wire,n+80,NULL,0,nn))abort();}
        else{memcpy(nn,&i,4);if(!r5_seal(k,wire,n+80,msg,n,NULL,0,nn))abort();}
    }
    memset(&timer,0,sizeof timer);if(setitimer(ITIMER_PROF,&timer,NULL))abort();
    if(dec&&memcmp(msg,plain,n))abort();
    for(size_t j=0;j<8192;j++) if(pcs[j]) printf("%lx,%d\n",(unsigned long)((uintptr_t)&__executable_start+8*j),(int)pcs[j]);
    printf("0,%d\n",(int)unknown);
    r5_free(k);free(msg);free(wire);free(plain);
}
