#ifndef FCR_LAB_INCLUDED
#include "../gen29-rev6-siv32/lab.c"
#endif
#include <blake3_impl.h>

/* Internal fixture. Eight disjoint validated records with the same prepared key,
 * payload length and AAD length. Each result occupies n + 32 bytes. */
static void seal_eight(const lab_key *key, byte *wire[8], const byte *msg[8],
                       size_t n, const byte *aad[8], size_t an, byte nonce[8][12])
{
    if (an > 2028 || n > 2028 - an) {
        for (int i = 0; i < 8; ++i) {
            synthetic(key, wire[i], nonce[i], aad[i], an, msg[i], n);
            crypt_body(key, wire[i]+32, msg[i], n, nonce[i], wire[i], 0);
        }
        return;
    }
    const size_t total = 20 + an + n;
    const size_t offset = total > 1024 ? 1024 : 0;
    const size_t blocks = (total - offset - 1) / 64;
    const size_t tail = total - offset - blocks * 64;
    byte transcript[8][2048], chaining[256], parent[8][64];
    const byte *inputs[8];
    uint32_t words[8], cv[8];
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
        blake3_hash_many(inputs, 8, 16, words, 0, false, KEYED_HASH,
                         CHUNK_START, CHUNK_END, chaining);
        for (int i = 0; i < 8; ++i) {
            memcpy(parent[i], chaining + 32*i, 32);
            inputs[i] += offset;
        }
    }
    if (blocks) blake3_hash_many(inputs, 8, blocks, words, offset ? 1 : 0, false,
                                 KEYED_HASH, CHUNK_START, 0, chaining);
    for (int i = 0; i < 8; ++i) {
        if (blocks) load_key_words(chaining + 32*i, cv);
        else memcpy(cv, words, sizeof cv);
        blake3_compress_in_place(cv, inputs[i] + blocks*64, (uint8_t)tail, offset ? 1 : 0,
            KEYED_HASH | (offset ? 0 : ROOT) | CHUNK_END | (blocks ? 0 : CHUNK_START));
        if (offset) {
            store_cv_words(parent[i]+32, cv);
            inputs[i] = parent[i];
        } else store_cv_words(wire[i], cv);
        OPENSSL_cleanse(transcript[i], offset+blocks*64+64);
    }
    if (offset) {
        blake3_hash_many(inputs,8,1,words,0,false,KEYED_HASH | PARENT | ROOT,
                         0,0,chaining);
        for(int i=0;i<8;i++) memcpy(wire[i],chaining+32*i,32);
    }
    for(int i=0;i<8;i++)
        crypt_body(key,wire[i]+32,msg[i],n,nonce[i],wire[i],0);
    if (offset) OPENSSL_cleanse(parent,sizeof parent);
    OPENSSL_cleanse(words,sizeof words);
    OPENSSL_cleanse(cv,sizeof cv);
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
    seal_eight(key,w,m,n,a,an,nonce);
    return 1;
}
