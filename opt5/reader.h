#ifndef FCR029_REV5_READER_H
#define FCR029_REV5_READER_H
#include "fcr029r5.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct r5_reader r5_reader;
r5_reader *r5_reader_new(void);
void r5_reader_free(r5_reader *reader);
/* Exclusive per consumer. The previous borrowed view expires at entry.
   On success the view lasts until the next call or destruction.
   On failure *view=NULL. Never pass a previous view as input. */
int r5_reader_open(r5_reader *reader,const r5_key *key,const uint8_t *record,size_t bytes,
                   const uint8_t *aad,size_t an,const uint8_t nonce[32],const uint8_t **view);
#ifdef __cplusplus
}
#endif
#endif
