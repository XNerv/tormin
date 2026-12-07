/* tormin — cryptographic primitives seam.
 * Pure dispatch to the crypto interface (include/tormin/tormin.h section 2,
 * ADR-013); only protocol-independent framing (MAC ENCAP prefixes, DER
 * digests, one-shot compositions) lives here. The library implementations
 * (hashes, ciphers, curve ops) belong to a backend: see
 * sources/tormin-cli/backends/crypto/ for the OpenSSL reference. */
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "../common/util.h"
#include "../common/ifaces.h"

#define CR() (tm_if && tm_if->crypto ? tm_if->crypto : NULL)

void
tm_rand (void * p, size_t n)
{
    /* tor-spec/preliminaries.md#random-values: fail-stop contract — the
     * backend aborts on CSPRNG failure; a missing backend aborts likewise. */
    const tormin_crypto * c = CR();
    if (!c)
        abort();
    c->rand(p, n);
}

int
tm_sha1 (const void * m, size_t n, uint8_t out[TM_SHA1_LEN])
{
    const tormin_crypto * c = CR();
    return c ? c->sha1(m, n, out) : -1;
}
int
tm_sha256 (const void * m, size_t n, uint8_t out[TM_SHA256_LEN])
{
    const tormin_crypto * c = CR();
    return c ? c->sha256(m, n, out) : -1;
}
int
tm_sha3_256 (const void * m, size_t n, uint8_t out[TM_SHA256_LEN])
{
    const tormin_crypto * c = CR();
    return c ? c->sha3_256(m, n, out) : -1;
}

int
tm_shake256 (const void * m, size_t n, uint8_t * out, size_t outlen)
{
    const tormin_crypto * c = CR();
    return c ? c->shake256(m, n, out, outlen) : -1;
}

tm_md *
tm_md_new_sha1 (void)
{
    const tormin_crypto * c = CR();
    return c ? (tm_md *) c->md_new(0) : NULL;
}
tm_md *
tm_md_new_sha3_256 (void)
{
    const tormin_crypto * c = CR();
    return c ? (tm_md *) c->md_new(1) : NULL;
}
int
tm_md_update (tm_md * h, const void * m, size_t n)
{
    const tormin_crypto * c = CR();
    return c ? c->md_update(h, m, n) : -1;
}
int
tm_md_final (tm_md * h, uint8_t * out, size_t cap)
{
    const tormin_crypto * c = CR();
    return c ? c->md_final(h, out, cap) : -1;
}

int
tm_md_digest_now (tm_md * h, uint8_t * out, size_t cap)
{
    const tormin_crypto * c = CR();
    return c ? c->md_now(h, out, cap) : -1;
}
tm_md *
tm_md_clone (const tm_md * h)
{
    const tormin_crypto * c = CR();
    return c ? (tm_md *) c->md_clone(h) : NULL;
}
void
tm_md_free (tm_md * h)
{
    const tormin_crypto * c = CR();
    if (c)
        c->md_free(h);
}

int
tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * m, size_t n,
                uint8_t out[32])
{
    const tormin_crypto * c = CR();
    return c ? c->hmac_sha256(key, klen, m, n, out) : -1;
}

int
tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                size_t ilen, uint8_t * out, size_t outlen)
{
    /* HKDF-Expand-SHA256: tor-spec KDF (setting-circuit-keys.md#kdf-rfc5869) */
    const tormin_crypto * c = CR();
    return c ? c->hkdf_sha256_expand(key_seed, klen, info, ilen, out, outlen)
             : -1;
}

int
tm_mac_sha3 (const uint8_t * key, size_t klen, const void * m, size_t n,
             uint8_t out[32])
{
    /* MAC(k,m) framing stays here; only the digest is the backend's. */
    tm_md * h = tm_md_new_sha3_256();
    if (!h)
        return -1;
    uint8_t lb[8];
    for (int i = 0; i < 8; i++)
        /* ENCAP len prefix:
         * docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3 */
        lb[i] = (uint8_t) (klen >> (8 * (7 - i))); /* klen as u64 big-endian */
    int rc = tm_md_update(h, lb, 8) || tm_md_update(h, key, klen) ||
             tm_md_update(h, m, n) || tm_md_final(h, out, TM_SHA256_LEN);
    tm_md_free(h);
    return rc;
}

int
tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out, const uint8_t * in,
                    size_t n)
{
    static const uint8_t  zero_iv[16] = {0};
    const tormin_crypto * c           = CR();
    return c ? c->aes256_ctr_iv(key, zero_iv, out, in, n) : -1;
}
tm_aes *
tm_aes_ctr_new (const uint8_t key[16])
{
    /* zero IV; the state keeps counting across calls (rolling keystream) */
    const tormin_crypto * c = CR();
    return c ? (tm_aes *) c->aes_new(key, 16) : NULL;
}
tm_aes *
tm_aes256_ctr_new (const uint8_t key[32])
{
    const tormin_crypto * c = CR();
    return c ? (tm_aes *) c->aes_new(key, 32) : NULL;
}
int
tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16], uint8_t * out,
                  const uint8_t * in, size_t n)
{
    /* STREAM(iv, k) XOR of [HS-DESC-ENCRYPTION-KEYS], hsdesc-encrypt.md:560 */
    const tormin_crypto * c = CR();
    return c ? c->aes256_ctr_iv(key, iv, out, in, n) : -1;
}
int
tm_aes128_ctr_cell (const uint8_t key16[16], const uint8_t * in, uint8_t * out,
                    size_t n)
{
    /* docs/torspec/spec/tor-spec/preliminaries.md#ciphers: AES-128-CTR, IV=0 */
    const tormin_crypto * c = CR();
    if (!c)
        return -1;
    void * a = c->aes_new(key16, 16);
    if (!a)
        return -1;
    int rc = c->aes_crypt(a, in, n, out);
    c->aes_free(a);
    return rc;
}
int
tm_aes_ctr_crypt (tm_aes * a, const uint8_t * in, size_t n, uint8_t * out)
{
    const tormin_crypto * c = CR();
    return c ? c->aes_crypt(a, in, n, out) : -1;
}
void
tm_aes_ctr_free (tm_aes * a)
{
    const tormin_crypto * c = CR();
    if (c)
        c->aes_free(a);
}

int
tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32])
{
    const tormin_crypto * c = CR();
    return c ? c->x25519_keygen(priv, pub) : -1;
}

int
tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                      const uint8_t pub[32])
{
    const tormin_crypto * c = CR();
    return c ? c->x25519(out, priv, pub) : -1;
}

int
tm_ed25519_keygen (uint8_t seed[32], uint8_t pub[32])
{
    const tormin_crypto * c = CR();
    return c ? c->ed25519_keygen(seed, pub) : -1;
}

int
tm_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32], const void * m,
                 size_t n, uint8_t sig[64])
{
    const tormin_crypto * c = CR();
    return c ? c->ed25519_sign(seed, pub, m, n, sig) : -1;
}

int
tm_ed25519_verify (const uint8_t pub[32], const void * m, size_t n,
                   const uint8_t sig[64])
{
    const tormin_crypto * c = CR();
    return c ? c->ed25519_verify(pub, m, n, sig) : -1;
}

int
tm_rsa_p1_sha1_verify (const uint8_t * pub_der, size_t dlen, const void * m,
                       size_t n, const uint8_t * sig, size_t slen)
{
    const tormin_crypto * c = CR();
    return c ? c->rsa_verify(0, pub_der, dlen, m, n, sig, slen) : -1;
}

int
tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen, const void * m,
                         size_t n, const uint8_t * sig, size_t slen)
{
    const tormin_crypto * c = CR();
    return c ? c->rsa_verify(1, pub_der, dlen, m, n, sig, slen) : -1;
}

int
tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n, uint8_t out[20])
{
    return tm_sha1(rsapub_der_pkcs1, n, out);
}
