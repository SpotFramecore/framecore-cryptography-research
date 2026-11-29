/* Polynomial concatenation in the RFC 8452 dot-product representation. */
static V shift_hash(V y,V h,size_t blocks)
{
    while (blocks) {
        if (blocks & 1) y=pv_mul(y,h);
        blocks >>= 1;
        if (blocks) h=pv_mul(h,h);
    }
    return y;
}

static void position_masks(Masks *m,size_t group)
{
    m->group=group+1;
    while (group) {
        unsigned bit=__builtin_ctzll(group);
        m->base=X(m->base,m->step[bit]);
        if (bit) m->base=X(m->base,m->step[bit-1]);
        group &= group-1;
    }
}

/* Both workers authenticate before either can release plaintext. */
static int bulk_open(const r4_key *c,uint8_t *out,const uint8_t *body,size_t n,
                     const uint8_t *aad,size_t an,const uint8_t *nonce,const uint8_t *salt,
                     const uint8_t *trailer,int commit)
{
    size_t split=(n/1024)*512, right=n-split;
    Q d[3];
    derive(c,nonce,salt,d);
    V h=_mm512_castsi512_si128(d[2]), halves[2];
    int ok=0;
    #pragma omp parallel num_threads(2) shared(ok,halves)
    {
        Poly p;
        pv_init(&p,h,32);
        #pragma omp for schedule(static,1)
        for (int part=0;part<2;part++) {
            p.y=_mm_setzero_si128();
            if (!part && an) pv_absorb(&p,aad,an,NULL,NULL);
            pv_absorb(&p,body+(part?split:0),part?right:split,NULL,NULL);
            halves[part]=p.y;
        }
        #pragma omp single
        {
            V combined=_mm_xor_si128(shift_hash(halves[0],h,(right+15)/16),halves[1]);
            V result=pv_mul(_mm_xor_si128(combined,lengths(an,n)),h);
            uint8_t expected[32],tag[16];
            _mm_storeu_si128((V *)tag,_mm_xor_si128(result,_mm512_extracti32x4_epi32(d[2],1)));
            if (commit) commitment(c,expected,nonce,tag,aad,an);
            ok=CRYPTO_memcmp(commit?expected:tag,trailer,commit?32:16)==0;
            zero(expected,sizeof expected); zero(tag,sizeof tag);
        }
        if (ok) {
            #pragma omp for schedule(static,1)
            for (int part=0;part<2;part++) {
                size_t off=part?split:0, length=part?right:split;
                Masks m;
                masks_init(&m,d[0],n/64);
                position_masks(&m,off/512);
                open_blocks(c,&m,out+off,body+off,length/64,0);
                masks_clear(&m,n/64);
                if (length%64) {
                    size_t end=off+(length & ~(size_t)63);
                    __mmask64 bits=((__mmask64)1<<(length%64))-1;
                    _mm512_mask_storeu_epi8(out+end,bits,X(_mm512_maskz_loadu_epi8(bits,body+end),d[1]));
                }
            }
        }
        zero(&p,sizeof p);
    }
    zero(d,sizeof d); zero(halves,sizeof halves);
    return ok;
}
