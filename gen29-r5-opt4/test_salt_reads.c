#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>
static int attempt, fail;
static long mock_entropy(long nr, uint8_t *out, size_t n, unsigned flags)
{
    assert(nr == SYS_getrandom && flags == 0);
    attempt++;
    if (attempt == 1) { errno = EINTR; return -1; }
    if (attempt == 2) { assert(n == 32); out[0] = 7; return 1; }
    assert(attempt == 3 && n == 31);
    if (fail == 1) { errno = EIO; return -1; }
    if (fail == 2) return 0;
    for (size_t i=0;i<n;i++) out[i] = 8;
    return (long)n;
}
#define syscall mock_entropy
#include "../opt3/os_salt.h"
int main(void)
{
    for (fail=0;fail<3;fail++) {
        uint8_t salt[32]; memset(salt,0xa5,sizeof salt); attempt=0;
        assert(fcr_os_salt(salt) == !fail && attempt == 3);
        for (int i=0;i<32;i++) assert(salt[i] == (fail ? 0xa5 : i ? 8 : 7));
    }
    return 0;
}
