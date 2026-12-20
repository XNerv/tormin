/**
 * @file
 * @brief Full HKDF, extract plus expand, against the RFC 5869 vectors.
 * Feeds OpenSSL EVP_KDF HKDF the RFC 5869 test-case 1 inputs - 22 bytes of
 * 0x0b as IKM, a 13-byte incrementing salt, ten bytes of 0xf0 upward as
 * info (line 14-20) - and prints the 42-byte OKM (line 42-45) then the
 * extract-only PRK (line 47-58). That KDF is the one the circuit keys use
 * (docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869). */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

/** @brief Derive 42 bytes of HKDF-SHA256 OKM and print them, then the PRK. */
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
    /* PRK for reference */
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
