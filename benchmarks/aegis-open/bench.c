#define _POSIX_C_SOURCE 200809L
#include "retained.h"
#include <openssl/crypto.h>
#include <aegis.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "Failed at line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)

typedef struct {
    int n;
    unsigned char nonce[32];
    unsigned char *wire[2], *aegis_private;
    r5_key *key;
    r5_reader *reader;
    r5_result *retained;
    unsigned char *aegis_retained;
    unsigned char aegis_key[32];
} Fixture;

static uint64_t clock_ns(void)
{
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int verified_view(Fixture *f, int aes, const unsigned char **view)
{
    if (!aes)
        return r5_reader_open(f->reader, f->key, f->wire[0], f->n + R5_OVERHEAD, NULL, 0, f->nonce, view);
    *view = NULL;
    if (aegis256x4_decrypt_detached(f->aegis_private, f->wire[1], f->n,
                                    f->wire[1]+f->n, 16, NULL, 0, f->nonce, f->aegis_key))
        return 0;
    *view = f->aegis_private;
    return 1;
}

static int consume(Fixture *f, int mode, unsigned char *destination, const unsigned char **result)
{
    *result = NULL;
    if (mode == 2) {
        if (!r5_open_retained(&f->reader, f->retained, f->key, f->wire[0],
                              f->n + R5_OVERHEAD, NULL, 0, f->nonce)) return 0;
        *result = r5_result_data(f->retained, NULL);
        return 1;
    }
    if (!verified_view(f, mode % 2, result)) return 0;
    if (mode == 3) {
        unsigned char *old = f->aegis_retained;
        f->aegis_retained = f->aegis_private;
        f->aegis_private = old;
    } else {
        memcpy(destination, *result, f->n);
        *result = destination;
    }
    return 1;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    int mib = atoi(argv[1]), process = atoi(argv[2]);
    CHECK((mib == 4 || mib == 16) && process > 0);
    Fixture f = {.n = mib * 1024 * 1024};
    int n = f.n;
    unsigned char key[32];
    unsigned char *plain = malloc(n), *owned = calloc(1,n);
    f.wire[0] = malloc(n + R5_OVERHEAD);
    f.wire[1] = malloc(n + 16);
    f.aegis_private = malloc(n);
    CHECK(plain && owned && f.wire[0] && f.wire[1] && f.aegis_private);
    CHECK(RAND_bytes(key,32) && RAND_bytes(f.aegis_key,32) && RAND_bytes(f.nonce,32) && RAND_bytes(plain,n));
    f.key = r5_create(key,32);
    f.reader = r5_reader_new();
    f.retained = r5_result_new();
    f.aegis_retained = malloc(n);
    CHECK(f.retained && f.aegis_retained);
    CHECK(aegis_init() == 0);
    CHECK(f.key && f.reader);
    CHECK(r5_seal(f.key,f.wire[0],n+R5_OVERHEAD,plain,n,NULL,0,f.nonce));
    CHECK(aegis256x4_encrypt_detached(f.wire[1], f.wire[1]+n, 16, plain, n,
                                      NULL, 0, f.nonce, f.aegis_key) == 0);
    const unsigned char *result = NULL;
    for (int mode=0; mode<4; mode++) {
        unsigned char *tag = f.wire[mode%2] + n + (mode%2 ? 0 : 32);
        CHECK(consume(&f,mode,owned,&result) && !memcmp(result,plain,n));
        *tag ^= 1;
        CHECK(!consume(&f,mode,owned,&result) && result == NULL);
        if (mode < 2) CHECK(!memcmp(owned,plain,n));
        if (mode == 2) CHECK(!memcmp(r5_result_data(f.retained,NULL),plain,n));
        if (mode == 3) CHECK(!memcmp(f.aegis_retained,plain,n));
        *tag ^= 1;
        CHECK(consume(&f,mode,owned,&result) && !memcmp(result,plain,n));
    }
    int reps = 128 / mib;
    for (int round=0; round<9; round++) {
        for (int slot=0; slot<4; slot++) {
            int mode = (process + round + slot) % 4;
            uint64_t start = clock_ns();
            for (int i=0; i<reps; i++) CHECK(consume(&f,mode,owned,&result));
            uint64_t elapsed = clock_ns()-start;
            CHECK(!memcmp(result,plain,n));
            if (round) printf("%d,%d,%d,%d,%s,%s,%d,%llu\n",process,mib,round,slot,
                mode>=2?"exchange":"copy",mode%2?"AEGIS-256X4":"FCR",reps,(unsigned long long)elapsed);
        }
    }
    r5_result_free(f.retained); free(f.aegis_retained);
    free(owned); free(plain); free(f.wire[0]); free(f.wire[1]); free(f.aegis_private);
    r5_reader_free(f.reader); r5_free(f.key);
    return 0;
}
