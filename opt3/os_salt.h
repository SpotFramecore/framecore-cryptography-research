#ifndef FCR_OS_SALT_H
#define FCR_OS_SALT_H
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
static int fcr_os_salt(uint8_t out[32])
{
    uint8_t salt[32];
    size_t used = 0;
    while (used < sizeof salt) {
        long n = syscall(SYS_getrandom, salt + used, sizeof salt - used, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (size_t)n > sizeof salt - used) return 0;
        used += (size_t)n;
    }
    memcpy(out, salt, sizeof salt);
    return 1;
}
#elif defined(__APPLE__)
static int fcr_os_salt(uint8_t out[32])
{
    uint8_t salt[32];
    int rc;
    do { rc = getentropy(salt, sizeof salt); } while (rc < 0 && errno == EINTR);
    if (rc != 0) return 0;
    memcpy(out, salt, sizeof salt);
    return 1;
}
#else
#error "Opt3 requires a supported operating system entropy source"
#endif
#endif
