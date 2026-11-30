#ifndef FCR_OS_SALT_H
#define FCR_OS_SALT_H
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>
static int fcr_os_read(uint8_t *out,size_t length)
{
    size_t used = 0;
    while (used < length) {
        long n = getrandom( out + used, length - used, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (size_t)n > length - used) return 0;
        used += (size_t)n;
    }
    return 1;
}
static int fcr_os_salt(uint8_t out[32])
{
    uint8_t salt[32];
    if (!fcr_os_read(salt,sizeof salt)) return 0;
    memcpy(out,salt,sizeof salt);
    return 1;
}
#endif
