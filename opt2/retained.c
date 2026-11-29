#include "retained.h"
#include <stdlib.h>
struct r5_result {
    r5_reader *owner;
    const uint8_t *data;
    size_t length;
};
r5_result *r5_result_new(void)
{
    r5_result *r = calloc(1, sizeof *r);
    if (r && !(r->owner = r5_reader_new())) { free(r); return NULL; }
    return r;
}
void r5_result_free(r5_result *r)
{
    if (r) { r5_reader_free(r->owner); free(r); }
}
const uint8_t *r5_result_data(const r5_result *r, size_t *length)
{
    if (length) *length = r ? r->length : 0;
    return r ? r->data : NULL;
}
int r5_open_retained(r5_reader **scratch, r5_result *r, const r5_key *key,
                     const uint8_t *wire, size_t bytes, const uint8_t *aad,
                     size_t aad_len, const uint8_t nonce[32])
{
    const uint8_t *view;
    if (!scratch || !r || !r5_reader_open(*scratch, key, wire, bytes, aad, aad_len, nonce, &view))
        return 0;
    r5_reader *next = r->owner;
    r->owner = *scratch;
    *scratch = next;
    r->data = view;
    r->length = bytes - R5_OVERHEAD;
    return 1;
}
