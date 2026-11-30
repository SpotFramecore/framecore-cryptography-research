#ifndef FCR_BATCH_H
#define FCR_BATCH_H
#include "fcr029r5.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 1..8 equal-length messages, packed contiguously, shared AAD, count nonces
   of 32 bytes. Output is count consecutive ordinary committing Rev5 records.
   Inputs must remain immutable through the call and disjoint from output. */
int r5_seal_batch(const r5_key *key,uint8_t *out,size_t cap,const uint8_t *messages,
                  size_t message_bytes,const uint8_t *aad,size_t aad_bytes,
                  const uint8_t *nonces,size_t count);
#ifdef __cplusplus
}
#endif
#endif
