#include <openssl/evp.h>
#include <string.h>
int main(void){
    const unsigned char expected[24]={0xc2,0xef,0x32,0x8e,0x5c,0x71,0xc8,0x3b,0x84,0x31,0x22,0x13,0x0f,0x73,0x64,0xb7,0x61,0xe0,0xb9,0x74,0x27,0xe3,0xdf,0x28};
    unsigned char key[32]={1},iv[12]={3},m[8]={1},out[32];int n,tail;
    EVP_CIPHER *c=EVP_CIPHER_fetch(NULL,"AES-256-GCM-SIV",NULL);EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    int ok=c && ctx && EVP_EncryptInit_ex2(ctx,c,key,iv,NULL) && EVP_EncryptUpdate(ctx,out,&n,m,8) && EVP_EncryptFinal_ex(ctx,out+n,&tail) && n+tail==8 && EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,16,out+8) && !memcmp(out,expected,24);
    EVP_CIPHER_CTX_free(ctx);EVP_CIPHER_free(c);return !ok;
}
