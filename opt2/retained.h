#ifndef FCR_RETAINED_H
#define FCR_RETAINED_H
#include "reader.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct r5_result r5_result;
r5_result *r5_result_new(void);
void r5_result_free(r5_result *result);
/* On success replaces result. On failure the previous result stays valid.
   Both handles are exclusive to this thread for the duration of the call.
   Input must be disjoint from previous reader and result views. */
int r5_open_retained(r5_reader **scratch, r5_result *result, const r5_key *key,
                     const uint8_t *wire, size_t bytes, const uint8_t *aad,
                     size_t aad_len, const uint8_t nonce[32]);
const uint8_t *r5_result_data(const r5_result *result, size_t *length);
#ifdef __cplusplus
}
#endif
#endif
