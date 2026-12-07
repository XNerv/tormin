/* edprobe.c — depura caminho correto de assinatura Ed25519 one-shot */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/err.h>
int
main (void)
{
    uint8_t seed[32], pub[32];
    size_t  l;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("passo0\n");
    EVP_PKEY *     k      = NULL;
    EVP_PKEY_CTX * kc     = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    int            r_init = EVP_PKEY_keygen_init(kc);
    int            r_kg   = EVP_PKEY_keygen(kc, &k);
    printf("keygen init=%d keygen=%d\n", r_init, r_kg);
    if (!k)
        ERR_print_errors_fp(stdout);
    if (!k)
        return 1;
    EVP_PKEY_CTX_free(kc);
    l = sizeof seed;
    printf("rawpriv=%d\n", EVP_PKEY_get_raw_private_key(k, seed, &l));
    printf("len=%zu\n", l);
    l = sizeof pub;
    printf("rawpub=%d\n", EVP_PKEY_get_raw_public_key(k, pub, &l));

    /* variante A: pkey de 64 bytes (seed||pub) via MD_CTX */
    uint8_t kp[64];
    memcpy(kp, seed, 32);
    memcpy(kp + 32, pub, 32);
    EVP_PKEY * ka =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, kp, 64);
    printf("from64=%p\n", (void *) ka);
    EVP_MD_CTX * mc = EVP_MD_CTX_new();
    int          r  = EVP_DigestSignInit(mc, NULL, NULL, NULL, ka);
    printf("init=%d\n", r);
    if (!r)
        ERR_print_errors_fp(stdout);
    uint8_t sig[64];
    size_t  sl = 64;
    r          = EVP_DigestSign(mc, sig, &sl, (const unsigned char *) "oi", 2);
    printf("sign=%d sl=%zu\n", r, sl);
    if (r <= 0)
        ERR_print_errors_fp(stdout);
    EVP_MD_CTX_free(mc);

    /* variante B: seed puro 32B */
    EVP_PKEY * kb =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    printf("from32=%p\n", (void *) kb);
    mc = EVP_MD_CTX_new();
    r  = EVP_DigestSignInit(mc, NULL, NULL, NULL, kb);
    printf("init=%d\n", r);
    sl = 64;
    r  = EVP_DigestSign(mc, sig, &sl, (const unsigned char *) "oi", 2);
    printf("sign=%d sl=%zu\n", r, sl);
    if (r <= 0)
        ERR_print_errors_fp(stdout);
    EVP_MD_CTX_free(mc);
    EVP_PKEY_free(ka);
    EVP_PKEY_free(kb);
    EVP_PKEY_free(k);
    return 0;
}
