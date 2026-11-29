#include "retained.h"
#include <assert.h>
#include <string.h>

int main(void)
{
    unsigned char key[32] = {0}, nonce[32] = {0}, a[65] = {1}, b[63] = {2};
    unsigned char wa[sizeof a + R5_OVERHEAD], wb[sizeof b + R5_OVERHEAD];
    r5_key *k = r5_create(key, sizeof key);
    r5_reader *scratch = r5_reader_new();
    r5_result *first = r5_result_new(), *second = r5_result_new();
    size_t n;
    assert(k && scratch && first && second);
    assert(!r5_result_data(first, &n) && !n);
    assert(r5_seal(k, wa, sizeof wa, a, sizeof a, NULL, 0, nonce));
    assert(r5_seal(k, wb, sizeof wb, b, sizeof b, NULL, 0, nonce));
    assert(r5_open_retained(&scratch, first, k, wa, sizeof wa, NULL, 0, nonce));
    const unsigned char *original = r5_result_data(first, &n);
    assert(n == sizeof a && !memcmp(original, a, n));
    assert(r5_open_retained(&scratch, second, k, wb, sizeof wb, NULL, 0, nonce));
    assert(!memcmp(original, a, sizeof a));
    wb[32] ^= 1;
    assert(!r5_open_retained(&scratch, first, k, wb, sizeof wb, NULL, 0, nonce));
    assert(r5_result_data(first, &n) == original && n == sizeof a && !memcmp(original,a,n));
    r5_reader_free(scratch);
    r5_result_free(first);
    assert(!memcmp(r5_result_data(second, &n), b, sizeof b) && n == sizeof b);
    r5_result_free(second);
    r5_free(k);
    return 0;
}
