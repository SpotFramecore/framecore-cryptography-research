#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
int main(void){
    struct perf_event_attr a={.type=PERF_TYPE_HARDWARE,.size=sizeof a,
      .config=PERF_COUNT_HW_CPU_CYCLES,.exclude_kernel=1,.exclude_hv=1};
    int fd=syscall(SYS_perf_event_open,&a,0,-1,-1,0);
    if(fd<0) {printf("cycles event unavailable: %s\n",strerror(errno)); return 1;}
    unsigned long long cycles=0;
    for(volatile int i=0;i<100000;i++) {}
    ssize_t n=read(fd,&cycles,sizeof cycles);close(fd);
    printf("cycles sample: %llu\n",cycles);return n!=sizeof cycles || !cycles;
}
