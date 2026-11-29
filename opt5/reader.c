#include "reader.h"
#include <stdlib.h>
#include <openssl/crypto.h>

struct r5_reader { uint8_t *area; size_t capacity; };

r5_reader *r5_reader_new(void) { return calloc(1,sizeof(r5_reader)); }

static void discard(r5_reader *r)
{
    if (r->area) {
        OPENSSL_cleanse(r->area,r->capacity);
        free(r->area);
    }
}

void r5_reader_free(r5_reader *r)
{
    if (r) { discard(r); free(r); }
}

int r5_reader_open(r5_reader *r,const r5_key *key,const uint8_t *wire,size_t bytes,
                   const uint8_t *aad,size_t an,const uint8_t nonce[32],const uint8_t **view)
{
    if (!view) return 0;
    *view=NULL;
    if (!r || !key || !wire || !nonce || (an && !aad) || an>R5_LIMIT ||
        bytes<R5_OVERHEAD || bytes-R5_OVERHEAD>R5_LIMIT) return 0;
    size_t n=bytes-R5_OVERHEAD, need=n?n:1;
    if (need>r->capacity) {
        uint8_t *next=malloc(need);
        if (!next) return 0;
        discard(r); r->area=next; r->capacity=need;
    }
    if (!r5_open_onepass(key,r->area,r->capacity,wire,bytes,aad,an,nonce)) return 0;
    *view=r->area;
    return 1;
}
