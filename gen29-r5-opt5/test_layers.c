#include "../opt2/portable.c"
#include <assert.h>
int main(void)
{
    for(unsigned i=0;i<512;i++){
        block x={{0}}; x.x[i/8]=(byte)(1u<<(i%8));
        block expected=x, actual=x;
        for(int j=0;j<64;j++) double512(&expected);
        shift_mask_64(&actual);
        assert(!memcmp(&actual,&expected,sizeof actual));
        actual=x; skew(&actual,0); skew(&actual,1);
        assert(!memcmp(&actual,&x,sizeof x));
    }
    return 0;
}
