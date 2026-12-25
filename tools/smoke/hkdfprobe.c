/**
 * @file
 * @brief Exercise HKDF-SHA256 Extract and Expand with RFC 5869 test case 1.
 * Feeds OpenSSL EVP_KDF HKDF 22 bytes of 0x0b as IKM, the 13-byte salt
 * 00..0c, and ten info bytes f0..f9. It prints the 42-byte OKM and then an
 * extract-only PRK. The circuit backend uses HKDF Expand only with an
 * already-extracted PRK, not this probe's combined mode
 * (docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869).
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

/**
 * @brief Derive and print the RFC 5869 OKM and extract-only PRK.
 * @return 0 after both derivations and printouts; 1 when either OpenSSL
 * derivation fails.
 */
int
main (void)
{
    uint8_t ikm[22], salt[13], info[10];
    for (int i = 0; i < 22; i++)
        ikm[i] = 0x0b;
    for (int i = 0; i < 13; i++)
        salt[i] = (uint8_t) i;
    for (int i = 0; i < 10; i++)
        info[i] = (uint8_t) (0xf0 + i);

    EVP_KDF *     kdf      = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX * kc       = EVP_KDF_CTX_new(kdf);
    int           mode     = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    char          digest[] = "SHA256";
    OSSL_PARAM    params[6];
    params[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[1] =
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, 22);
    params[3] =
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, 13);
    params[4] =
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, 10);
    params[5] = OSSL_PARAM_construct_end();
    uint8_t okm[42];
    if (EVP_KDF_derive(kc, okm, 42, params) <= 0)
    {
        ERR_print_errors_fp(stdout);
        return 1;
    }
    printf("OKM: ");
    for (int i = 0; i < 42; i++)
        printf("%02x", okm[i]);
    printf("\n");
    /* Extract-only PRK for comparison with the combined-mode result. */
    mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    uint8_t prk[32];
    params[4] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(kc, prk, 32, params) <= 0)
    {
        ERR_print_errors_fp(stdout);
        return 1;
    }
    printf("PRK: ");
    for (int i = 0; i < 32; i++)
        printf("%02x", prk[i]);
    printf("\n");
    return 0;
}
