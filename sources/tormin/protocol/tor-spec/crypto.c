/**
 * @file
 * @brief Crypto dispatcher layer over the host-installed backend table.
 *
 * Each entry point reads tm_if->crypto and forwards to it. The wrapper supplies
 * the rend-spec MAC length prefix and the all-zero counter used by one-shot
 * CTR; tm_sha1_der_rsa forwards to tm_sha1 without parsing the DER.
 *
 * With no backend installed, handle creators return NULL, int entry points
 * return -1 without calling a callback, tm_rand aborts, and the release
 * functions do nothing.
 *
 * @par Spec
 * - docs/torspec/spec/rend-spec/overview.md#cryptography: the MAC length
 *   prefix.
 * - docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3: the zero
 *   initial counter for one-shot AES-CTR.
 */
#include <stdlib.h>
#include "crypto.h"
#include "../common/ifaces.h"

/**
 * @brief Return the registered crypto table, or NULL when tm_if or
 * tm_if->crypto is NULL.
 */
#define CRYPTO_DISPATCH() (tm_if && tm_if->crypto ? tm_if->crypto : NULL)

void
tm_rand (void * dst, size_t n)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    if (!crypto)
        abort();
    crypto->rand(dst, n);
}

int
tm_sha1 (const void * msg, size_t n, uint8_t out[TM_SHA1_LEN])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->sha1(msg, n, out) : -1;
}

int
tm_sha256 (const void * msg, size_t n, uint8_t out[TM_SHA256_LEN])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->sha256(msg, n, out) : -1;
}

int
tm_sha3_256 (const void * msg, size_t n, uint8_t out[TM_SHA256_LEN])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->sha3_256(msg, n, out) : -1;
}

int
tm_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->shake256(msg, n, out, outlen) : -1;
}

tm_md *
tm_md_new_sha1 (void)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? (tm_md *) crypto->md_new(0) : NULL;
}

tm_md *
tm_md_new_sha3_256 (void)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? (tm_md *) crypto->md_new(1) : NULL;
}

int
tm_md_update (tm_md * md, const void * msg, size_t n)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->md_update(md, msg, n) : -1;
}

int
tm_md_final (tm_md * md, uint8_t * out, size_t cap)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->md_final(md, out, cap) : -1;
}

int
tm_md_digest_now (tm_md * md, uint8_t * out, size_t cap)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->md_now(md, out, cap) : -1;
}

tm_md *
tm_md_clone (const tm_md * md)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? (tm_md *) crypto->md_clone(md) : NULL;
}

void
tm_md_free (tm_md * md)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    if (crypto)
        crypto->md_free(md);
}

int
tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                uint8_t out[32])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->hmac_sha256(key, klen, msg, n, out) : -1;
}

int
tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                size_t ilen, uint8_t * out, size_t outlen)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->hkdf_sha256_expand(key_seed, klen, info, ilen, out,
                                               outlen)
                  : -1;
}

int
tm_mac_sha3 (const uint8_t * key, size_t klen, const void * msg, size_t n,
             uint8_t out[32])
{
    tm_md * md = tm_md_new_sha3_256();
    if (!md)
        return -1;
    uint8_t len_be[8];
    /*
     * Rend-spec MAC(k,m): ENCAP(k) then m. ENCAP writes the 8-byte big-endian
     * length by shifting the native size_t.
     */
    for (int i = 0; i < 8; i++)
        len_be[i] = (uint8_t) (klen >> (8 * (7 - i)));
    int rc = tm_md_update(md, len_be, 8) || tm_md_update(md, key, klen) ||
             tm_md_update(md, msg, n) || tm_md_final(md, out, TM_SHA256_LEN);
    tm_md_free(md);
    return rc;
}

int
tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out, const uint8_t * in,
                    size_t n)
{
    static const uint8_t  zero_iv[16] = {0};
    const tormin_crypto * crypto      = CRYPTO_DISPATCH();
    return crypto ? crypto->aes256_ctr_iv(key, zero_iv, out, in, n) : -1;
}

tm_aes *
tm_aes_ctr_new (const uint8_t key[16])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    /* Zero initial counter; the stream keeps advancing across calls. */
    return crypto ? (tm_aes *) crypto->aes_new(key, 16) : NULL;
}

tm_aes *
tm_aes256_ctr_new (const uint8_t key[32])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? (tm_aes *) crypto->aes_new(key, 32) : NULL;
}

int
tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16], uint8_t * out,
                  const uint8_t * in, size_t n)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->aes256_ctr_iv(key, iv, out, in, n) : -1;
}

int
tm_aes_ctr_crypt (tm_aes * aes, const uint8_t * in, size_t n, uint8_t * out)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->aes_crypt(aes, in, n, out) : -1;
}

void
tm_aes_ctr_free (tm_aes * aes)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    if (crypto)
        crypto->aes_free(aes);
}

int
tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->x25519_keygen(priv, pub) : -1;
}

int
tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                      const uint8_t pub[32])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->x25519(out, priv, pub) : -1;
}

int
tm_ed25519_keygen (uint8_t seed[32], uint8_t pub[32])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->ed25519_keygen(seed, pub) : -1;
}

int
tm_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32],
                 const void * msg, size_t n, uint8_t sig[64])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->ed25519_sign(seed, pub, msg, n, sig) : -1;
}

int
tm_ed25519_verify (const uint8_t pub[32], const void * msg, size_t n,
                   const uint8_t sig[64])
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->ed25519_verify(pub, msg, n, sig) : -1;
}

int
tm_rsa_p1_sha1_verify (const uint8_t * pub_der, size_t dlen, const void * msg,
                       size_t n, const uint8_t * sig, size_t slen)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->rsa_verify(0, pub_der, dlen, msg, n, sig, slen)
                  : -1;
}

int
tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen, const void * msg,
                         size_t n, const uint8_t * sig, size_t slen)
{
    const tormin_crypto * crypto = CRYPTO_DISPATCH();
    return crypto ? crypto->rsa_verify(1, pub_der, dlen, msg, n, sig, slen)
                  : -1;
}

int
tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n, uint8_t out[20])
{
    return tm_sha1(rsapub_der_pkcs1, n, out);
}
