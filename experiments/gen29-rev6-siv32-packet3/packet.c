#ifndef FCR_LAB_INCLUDED
#include "../gen29-rev6-siv32/lab.c"
#endif
#include <blake3_impl.h>
#include "wide.h"
void fcr_hash8_tail(const uint8_t *const *,size_t,const uint32_t *,uint64_t,bool,uint8_t,uint8_t,uint8_t,uint8_t,uint8_t *);

/* Internal fixture. Eight disjoint validated records with the same prepared key,
 * payload length and AAD length. Each result occupies n + 32 bytes. */
static void tags_eight(const lab_key *key, byte *wire[8], const byte *msg[8],
                       size_t n, const byte *aad[8], size_t an, byte nonce[8][12])
{
    if (an > 2028 || n > 2028 - an) {
        for (int i = 0; i < 8; ++i) {
            synthetic(key, wire[i], nonce[i], aad[i], an, msg[i], n);
        }
        return;
    }
    const size_t total = 20 + an + n;
    const size_t offset = total > 1024 ? 1024 : 0;
    const size_t blocks = (total - offset - 1) / 64;
    const size_t tail = total - offset - blocks * 64;
    byte transcript[8][2048], chaining[256], parent[8][64];
    const byte *inputs[8];
    uint32_t words[8];
    load_key_words(key->auth, words);
    for (int i = 0; i < 8; ++i) {
        byte *p = transcript[i];
        inputs[i] = p;
        memcpy(p, nonce[i], 12);
        store64(p + 12, an);
        if (an) memcpy(p + 20, aad[i], an);
        if (n) memcpy(p + 20 + an, msg[i], n);
        memset(p + total, 0, 64 - tail);
    }
    if (offset) {
#ifdef FCR_FULL_ROTATE
        fcr_hash8_tail(inputs,16,words,0,false,KEYED_HASH,CHUNK_START,CHUNK_END,64,chaining);
#else
        blake3_hash_many(inputs, 8, 16, words, 0, false, KEYED_HASH,
                         CHUNK_START, CHUNK_END, chaining);
#endif
        for (int i = 0; i < 8; ++i) {
            memcpy(parent[i], chaining + 32*i, 32);
            inputs[i] += offset;
        }
    }
    fcr_hash8_tail(inputs,blocks+1,words,offset ? 1 : 0,false,KEYED_HASH,
                   CHUNK_START,CHUNK_END | (offset ? 0 : ROOT),(uint8_t)tail,chaining);
    for(int i=0;i<8;i++){
        if(offset){
            memcpy(parent[i]+32,chaining+32*i,32);
            inputs[i]=parent[i];
        } else memcpy(wire[i],chaining+32*i,32);
        OPENSSL_cleanse(transcript[i], offset+blocks*64+64);
    }
    if (offset) {
#ifdef FCR_FULL_ROTATE
        fcr_hash8_tail(inputs,1,words,0,false,KEYED_HASH | PARENT | ROOT,0,0,64,chaining);
#else
        blake3_hash_many(inputs,8,1,words,0,false,KEYED_HASH | PARENT | ROOT,
                         0,0,chaining);
#endif
        for(int i=0;i<8;i++) memcpy(wire[i],chaining+32*i,32);
    }
    if (offset) OPENSSL_cleanse(parent,sizeof parent);
    OPENSSL_cleanse(words,sizeof words);
    OPENSSL_cleanse(chaining,sizeof chaining);
}

/* Fixed-size contiguous lanes. Nonces and AAD are concatenated per lane.
 * Callers supply buffers with the declared capacities and an exclusive key. */
static int packet_seal8(const lab_key *key, byte *wire, size_t cap,
                        const byte *msg, size_t msgcap, size_t n,
                        const byte *aad, size_t aadcap, size_t an,
                        byte nonce[8][12])
{
    if(n>2048 || an>48 || msgcap<8*n || aadcap<8*an ||
       !lab_args(key,wire,cap,8*(n+32),msg,8*n,aad,8*an,(const byte *)nonce)
       || overlap(wire,8*(n+32),nonce,96)) return 0;
    byte *w[8];
    const byte *m[8], *a[8];
    for(int i=0;i<8;i++){
        w[i]=wire+i*(n+32);
        m[i]=n ? msg+i*n : NULL;
        a[i]=an ? aad+i*an : NULL;
    }
    tags_eight(key,w,m,n,a,an,nonce);
    byte *dst[8]; const byte *tags[8];
    for(int i=0;i<8;i++){ dst[i]=w[i]+32; tags[i]=w[i]; }
    wide_body8(key->body_key,dst,m,tags,n,nonce,0);
    return 1;
}

enum { packet_capacity=8*2048 };
typedef struct { byte *data; size_t length; } packet_buffer;
static int buffer_init(packet_buffer *b)
{
    b->length=0;
    b->data=OPENSSL_zalloc(packet_capacity);
    return b->data!=NULL;
}
static void buffer_free(packet_buffer *b)
{
    OPENSSL_clear_free(b->data,packet_capacity);
    b->data=NULL; b->length=0;
}
static int packet_open8(const lab_key *key,packet_buffer *reader,packet_buffer *result,
                        const byte *wire,size_t wn,size_t n,const byte *aad,size_t aadcap,
                        size_t an,byte nonce[8][12])
{
    if(!reader || !result || !reader->data || !result->data || reader->data==result->data ||
       n>2048 || an>48 || wn!=8*(32+n) || !wire || !nonce || (an&&!aad) || aadcap<8*an ||
       !key || !key->body_key ||
       overlap(reader->data,packet_capacity,wire,wn) ||
       overlap(reader->data,packet_capacity,aad,8*an) ||
       overlap(reader->data,packet_capacity,nonce,96))return 0;
    byte *dst[8],*expected[8],check[8][32];
    const byte *tags[8],*cipher[8],*msg[8],*ad[8];
    for(int i=0;i<8;i++){
        tags[i]=wire+i*(32+n); cipher[i]=tags[i]+32;
        dst[i]=reader->data+i*n; msg[i]=dst[i]; expected[i]=check[i];
        ad[i]=an ? aad+i*an : NULL;
    }
    wide_body8(key->body_key,dst,cipher,tags,n,nonce,1);
    tags_eight(key,expected,msg,n,ad,an,nonce);
    int bad=0;
    for(int i=0;i<8;i++)bad|=CRYPTO_memcmp(check[i],tags[i],32);
    OPENSSL_cleanse(check,sizeof check);
    if(bad){OPENSSL_cleanse(reader->data,8*n);return 0;}
    byte *old=result->data;
    result->data=reader->data; result->length=8*n;
    reader->data=old;
    return 1;
}
