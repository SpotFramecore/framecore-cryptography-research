#define _POSIX_C_SOURCE 200809L
#include "retained.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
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
    unsigned char *wire[2], *aes_private;
    r5_key *key;
    r5_reader *reader;
    r5_result *retained;
    unsigned char *aes_retained;
    EVP_CIPHER_CTX *aes;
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
    int bytes, tail;
    *view = NULL;
    if (!EVP_DecryptInit_ex(f->aes, NULL, NULL, NULL, f->nonce) ||
        !EVP_DecryptUpdate(f->aes, f->aes_private, &bytes, f->wire[1], f->n) ||
        bytes != f->n ||
        !EVP_CIPHER_CTX_ctrl(f->aes, EVP_CTRL_AEAD_SET_TAG, 16, f->wire[1] + f->n) ||
        !EVP_DecryptFinal_ex(f->aes, f->aes_private + bytes, &tail) || tail != 0) {
        OPENSSL_cleanse(f->aes_private, f->n);
        return 0;
    }
    *view = f->aes_private;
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
        unsigned char *old = f->aes_retained;
        f->aes_retained = f->aes_private;
        f->aes_private = old;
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
    unsigned char key[32], aes_key[32];
    unsigned char *plain = malloc(n), *owned = calloc(1,n);
    f.wire[0] = malloc(n + R5_OVERHEAD);
    f.wire[1] = malloc(n + 16);
    f.aes_private = malloc(n + EVP_MAX_BLOCK_LENGTH);
    CHECK(plain && owned && f.wire[0] && f.wire[1] && f.aes_private);
    CHECK(RAND_bytes(key,32) && RAND_bytes(aes_key,32) && RAND_bytes(f.nonce,32) && RAND_bytes(plain,n));
    f.key = r5_create(key,32);
    f.reader = r5_reader_new();
    f.retained = r5_result_new();
    f.aes_retained = malloc(n + EVP_MAX_BLOCK_LENGTH);
    CHECK(f.retained && f.aes_retained);
    f.aes = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *enc = EVP_CIPHER_CTX_new();
    CHECK(f.key && f.reader && f.aes && enc);
    CHECK(r5_seal(f.key,f.wire[0],n+R5_OVERHEAD,plain,n,NULL,0,f.nonce));
    int bytes, tail;
    CHECK(EVP_EncryptInit_ex(enc,EVP_aes_256_gcm(),NULL,aes_key,f.nonce));
    CHECK(EVP_EncryptUpdate(enc,f.wire[1],&bytes,plain,n) && bytes == n);
    CHECK(EVP_EncryptFinal_ex(enc,f.wire[1]+bytes,&tail) && tail == 0);
    CHECK(EVP_CIPHER_CTX_ctrl(enc,EVP_CTRL_AEAD_GET_TAG,16,f.wire[1]+n));
    CHECK(EVP_DecryptInit_ex(f.aes,EVP_aes_256_gcm(),NULL,aes_key,NULL));
    const unsigned char *result = NULL;
    for (int mode=0; mode<4; mode++) {
        unsigned char *tag = f.wire[mode%2] + n + (mode%2 ? 0 : 32);
        CHECK(consume(&f,mode,owned,&result) && !memcmp(result,plain,n));
        *tag ^= 1;
        CHECK(!consume(&f,mode,owned,&result) && result == NULL);
        if (mode < 2) CHECK(!memcmp(owned,plain,n));
        if (mode == 2) CHECK(!memcmp(r5_result_data(f.retained,NULL),plain,n));
        if (mode == 3) CHECK(!memcmp(f.aes_retained,plain,n));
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
                mode>=2?"exchange":"copy",mode%2?"AES-GCM":"FCR",reps,(unsigned long long)elapsed);
        }
    }
    r5_result_free(f.retained); free(f.aes_retained);
    free(owned); free(plain); free(f.wire[0]); free(f.wire[1]); free(f.aes_private);
    EVP_CIPHER_CTX_free(enc); EVP_CIPHER_CTX_free(f.aes);
    r5_reader_free(f.reader); r5_free(f.key);
    return 0;
}
