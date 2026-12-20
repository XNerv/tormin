/**
 * @file
 * @brief Debug the one-shot Ed25519 signing path that this OpenSSL build
 * accepts.
 * Prints the rc of every step instead of asserting: keygen (line 16-18),
 * the raw key export (line 25-28), then variant A importing the 64-byte
 * seed and public halves (line 31-47) and variant B importing the bare
 * 32-byte seed (line 51-62). Whichever import prints sign=1 is the shape
 * the library wants. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/err.h>

/** @brief Keygen an Ed25519 key, then sign twice and print every rc. */
int
main (void)
{
    uint8_t seed[32], pub[32];
    size_t  len;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("passo0\n");
    EVP_PKEY *     key    = NULL;
    EVP_PKEY_CTX * kc     = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    int            r_init = EVP_PKEY_keygen_init(kc);
    int            r_kg   = EVP_PKEY_keygen(kc, &key);
    printf("keygen init=%d keygen=%d\n", r_init, r_kg);
    if (!key)
        ERR_print_errors_fp(stdout);
    if (!key)
        return 1;
    EVP_PKEY_CTX_free(kc);
    len = sizeof seed;
    printf("rawpriv=%d\n", EVP_PKEY_get_raw_private_key(key, seed, &len));
    printf("len=%zu\n", len);
    len = sizeof pub;
    printf("rawpub=%d\n", EVP_PKEY_get_raw_public_key(key, pub, &len));

    /* variante A: pkey de 64 bytes (seed||pub) via MD_CTX */
    uint8_t keypair[64];
    memcpy(keypair, seed, 32);
    memcpy(keypair + 32, pub, 32);
    EVP_PKEY * ka =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, keypair, 64);
    printf("from64=%p\n", (void *) ka);
    EVP_MD_CTX * mdctx = EVP_MD_CTX_new();
    int          rc    = EVP_DigestSignInit(mdctx, NULL, NULL, NULL, ka);
    printf("init=%d\n", rc);
    if (!rc)
        ERR_print_errors_fp(stdout);
    uint8_t sig[64];
    size_t  sl = 64;
    rc = EVP_DigestSign(mdctx, sig, &sl, (const unsigned char *) "oi", 2);
    printf("sign=%d sl=%zu\n", rc, sl);
    if (rc <= 0)
        ERR_print_errors_fp(stdout);
    EVP_MD_CTX_free(mdctx);

    /* variante B: seed puro 32B */
    EVP_PKEY * kb =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    printf("from32=%p\n", (void *) kb);
    mdctx = EVP_MD_CTX_new();
    rc    = EVP_DigestSignInit(mdctx, NULL, NULL, NULL, kb);
    printf("init=%d\n", rc);
    sl = 64;
    rc = EVP_DigestSign(mdctx, sig, &sl, (const unsigned char *) "oi", 2);
    printf("sign=%d sl=%zu\n", rc, sl);
    if (rc <= 0)
        ERR_print_errors_fp(stdout);
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(ka);
    EVP_PKEY_free(kb);
    EVP_PKEY_free(key);
    return 0;
}
