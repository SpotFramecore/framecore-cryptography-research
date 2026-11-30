#include "../opt2/portable.c"
#include <assert.h>
/* Independent bitwise field arithmetic, little-endian polynomial basis. */
static field ordinary(field x, field y)
{
    field r={0,0};
    for (unsigned i=0;i<128;i++) {
        if (y.lo & 1) { r.lo ^= x.lo; r.hi ^= x.hi; }
        unsigned carry = x.hi >> 63;
        x.hi = (x.hi<<1) | (x.lo>>63);
        x.lo <<= 1;
        if (carry) { x.lo ^= 1; x.hi ^= UINT64_C(0xc200000000000000); }
        y.lo = (y.lo>>1) | (y.hi<<63);
        y.hi >>= 1;
    }
    return r;
}
static field basis(unsigned i)
{
    field f={0,0};
    if (i<64) f.lo=UINT64_C(1)<<i;
    else f.hi=UINT64_C(1)<<(i-64);
    return f;
}
int main(void)
{
    const field inverse={1,UINT64_C(0x9204000000000000)};
    for(unsigned j=0;j<128;j++) {
        field h=basis(j), adjusted=ordinary(h,inverse);
        for(unsigned i=0;i<128;i++) {
            field expected=ordinary(basis(i),adjusted), got=multiply(basis(i),h);
            assert(expected.lo==got.lo && expected.hi==got.hi);
        }
    }
    return 0;
}
