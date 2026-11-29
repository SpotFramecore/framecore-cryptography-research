/* Benchmark of the committing records, in the method of opt4/bench.c: FCR-029 Rev4 Opt1 (opt4/r4.so), FCR-029 Rev5
 * (rev5/r5.so) and EVP AES-256-GCM, one record per call, six rounds in rotating order of which the first is
 * dropped. Run from the package root through rev5/run.sh. With an argument: the two-thread "budget" series. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <omp.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int (*raw_fn)(const void *, uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
#define require(x) do { if (!(x)) { fprintf(stderr, "bench: failed at line %d\n", __LINE__); exit(1); } } while (0)
static void *sym(const char *lib, const char *name)
{
    void *h = dlopen(lib, RTLD_NOW), *p = h ? dlsym(h, name) : NULL;
    if (!p) { fprintf(stderr, "bench: %s in %s: %s\n", name, lib, dlerror()); exit(1); }
    return p;
}
#include "reader.h"
static uint8_t aad[65536];
static size_t an;
static r5_reader *reader[2];
static const uint8_t *published[2];
enum { OLD, NEW, AES };
static const size_t over[2] = {80, 80};
static void process_lane(int j, int e, int read, size_t n, size_t reps, uint64_t seq, uint8_t iv[][32],
                         uint8_t **m, uint8_t **w, uint8_t **o, EVP_CIPHER_CTX **ge, EVP_CIPHER_CTX **gd,
                         void **ctx, raw_fn *seal, raw_fn *open)
{
    for (size_t u = 0; u < reps; u++) {
        int l, f;
        if (!read) {
            uint64_t id = seq + u; memcpy(iv[j], &id, 8);
            if (e < 2) require(seal[e](ctx[e], o[j], n + over[e], m[j], n, aad, an, iv[j]));
            else require(EVP_EncryptInit_ex(ge[j], NULL, NULL, NULL, iv[j]) && (!an || EVP_EncryptUpdate(ge[j],NULL,&l,aad,an)) && EVP_EncryptUpdate(ge[j], o[j], &l, m[j], n)
                && EVP_EncryptFinal_ex(ge[j], o[j] + l, &f) && EVP_CIPHER_CTX_ctrl(ge[j], EVP_CTRL_AEAD_GET_TAG, 16, o[j] + n));
        } else if (e==NEW) require(r5_reader_open(reader[j],ctx[e],w[j],n+80,aad,an,iv[j],&published[j]));
        else if (e < 2) require(open[e](ctx[e], o[j], n, w[j], n + over[e], aad, an, iv[j]));
        else require(EVP_DecryptInit_ex(gd[j], NULL, NULL, NULL, iv[j]) && (!an || EVP_DecryptUpdate(gd[j],NULL,&l,aad,an)) && EVP_DecryptUpdate(gd[j], o[j], &l, w[j], n)
                    && EVP_CIPHER_CTX_ctrl(gd[j], EVP_CTRL_AEAD_SET_TAG, 16, w[j] + n) && EVP_DecryptFinal_ex(gd[j], o[j] + l, &f));
    }
}
int main(int argc, char **argv)
{
    int budget = argc>1 && !strcmp(argv[1],"budget");
    int aad_mode=argc>1 && !strcmp(argv[1],"aad");
    const char *libs[] = {"rev5/r5.so", getenv("R5_LIB") ? getenv("R5_LIB") : "opt5/reader.so"}, *prefix[] = {"r5", "r5"};
    const char *names[] = {"Rev5","Reader","AES"};
    void *ctx[2]; raw_fn seal[2], open[2];
    uint8_t key[32]; require(RAND_bytes(key, 32));
    for (int j = 0; j < 2; j++) {
        char name[32];
        snprintf(name, sizeof name, "%s_create", prefix[j]);
        void *(*create)(const uint8_t *, size_t) = sym(libs[j], name);
        ctx[j] = create(key, 32); require(ctx[j] != NULL);
        snprintf(name, sizeof name, "%s_seal", prefix[j]); seal[j] = sym(libs[j], name);
        snprintf(name, sizeof name, "%s_open", prefix[j]); open[j] = sym(libs[j], name);
    }
    uint8_t *m[2], *w[2], *o[2], iv[2][32] = {{0}, {0}};
    EVP_CIPHER_CTX *ge[2], *gd[2];
    for (int j = 0; j < 2; j++) {
        reader[j]=r5_reader_new();require(reader[j]);
        m[j] = calloc(1, 1 << 24); w[j] = malloc((1 << 24) + 80); o[j] = malloc((1 << 24) + 80);
        ge[j] = EVP_CIPHER_CTX_new(); gd[j] = EVP_CIPHER_CTX_new();
        require(m[j] && w[j] && o[j] && ge[j] && gd[j]);
        require(EVP_EncryptInit_ex(ge[j], EVP_aes_256_gcm(), NULL, key, NULL));
        require(EVP_DecryptInit_ex(gd[j], EVP_aes_256_gcm(), NULL, key, NULL));
        iv[j][8] = j;
    }
    const size_t sizes[] = {32, 256, 1024, 4096, 65536, 1048576, 4194304, 16777216};
    uint64_t seq = 0;
    puts("bytes,mode,engine,round,ns_per_record");
    for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) for (int read = 0; read < 2; read++) {
        size_t n = sizes[s], reps = 1 + (32 << 20) / (n + 2048);
        if (aad_mode) {
            const size_t lengths[]={24,31,32,64,128,1024,16384,65536};
            an=lengths[s]; n=256; reps=1+(8<<20)/(an+1024);
            if (read) continue;
        } else if (!read || (budget && n<1048576)) continue;
        for (int r = 0; r < 6; r++) for (int slot = 0; slot < 3; slot++) {
            int e = (r + slot) % 3, lanes = budget ? 2 : 1;
            seq += reps + 1;
            for (int j = 0; read && j < lanes; j++) {
                memcpy(iv[j], &seq, 8);
                if (e != AES) require(seal[e](ctx[e], w[j], n + over[e], m[j], n, aad, an, iv[j]));
                else {
                    int l, f;
                    require(EVP_EncryptInit_ex(ge[j], NULL, NULL, NULL, iv[j]) && (!an || EVP_EncryptUpdate(ge[j],NULL,&l,aad,an)) && EVP_EncryptUpdate(ge[j], w[j], &l, m[j], n)
                        && EVP_EncryptFinal_ex(ge[j], w[j] + l, &f) && EVP_CIPHER_CTX_ctrl(ge[j], EVP_CTRL_AEAD_GET_TAG, 16, w[j] + n));
                }
            }
            double t = now();
            /* a parallel region only for the engines that open one record per thread; the FCR libraries use
             * both workers inside each single-record open of 4 MiB and more */
            #define WORK(j) process_lane(j, e, read, n, reps, seq, iv, m, w, o, ge, gd, ctx, seal, open)
            if (budget) {
                #pragma omp parallel for num_threads(2)
                for (int j = 0; j < 2; j++) WORK(j);
            } else for (int j = 0; j < lanes; j++) WORK(j);
            double ns = (now() - t) * 1e9 / (lanes * reps);
            for (int j = 0; read && j < lanes; j++) require(!memcmp(m[j], e==NEW?published[j]:o[j], n));
            if (r) printf("%zu,%s,%s,%d,%.2f\n", aad_mode?an:n, read ? "open" : "seal", names[e], r, ns);
        }
    }
    return 0;
}
