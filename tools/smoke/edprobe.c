/**
 * @file
 * @brief Probe the one-shot Ed25519 signing path in this OpenSSL build.
 * Prints step results instead of asserting them: key generation and raw key
 * export, then variant A attempting a 64-byte seed||public-key raw-private-key
 * import and variant B attempting the bare 32-byte seed import. The reference
 * backend uses the 32-byte seed form.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/err.h>

/**
 * @brief Generate an Ed25519 key and try both raw-private-key import forms.
 * @return 1 when key generation does not produce a key; otherwise 0 when the
 * probe completes, including when either import or signing check fails.
 * @note The failed 64-byte import is not checked before the signing context is
 *       used; on OpenSSL 3.2.3 the probe crashes before reporting variant B.
 */
int
main (void)
{
    uint8_t seed[32], pub[32];
    size_t  len;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("step0\n");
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

    /* variant A: attempt a 64-byte raw-private-key import (seed||pub). */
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

    /* variant B: import the raw 32-byte Ed25519 seed. */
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
