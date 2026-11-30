#include <stdio.h>
#include "batch.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#define CHECK(x) do { if (!(x)) abort(); } while (0)
int main(void) {
    uint8_t key[32]={0}, nonce[32]={0}, wire[81], valid[81], msg[1]={123}, plain[1];
    r5_key *ctx=r5_create(key,32);
    CHECK(ctx && r5_seal(ctx,valid,sizeof valid,msg,1,NULL,0,nonce));
    struct sock_filter filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getrandom,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EIO),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog={4,filter};
    CHECK(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0);
    CHECK(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&prog)==0);
    int passed=0;
    for(unsigned i=0;i<4096;i++){
        memcpy(nonce,&i,sizeof i);
        if(!r5_seal(ctx,wire,sizeof wire,msg,sizeof msg,NULL,0,nonce)) break;
        passed++;
    }
    printf("warm seal successes with getrandom syscall denied: %d/4096\n",passed);
    r5_free(ctx);
    return 0;
}
