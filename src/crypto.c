#include <stdlib.h>
#include <string.h>
#include "tormin/crypto.h"
#include "tormin/util.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/err.h>

void tm_rand(void *p, size_t n) {
    /* docs/torspec/spec/tor-spec/preliminaries.md#random-values: all
     * protocol randomness MUST come from a CSPRNG; NO fallback path. */
    if (RAND_bytes(p, (int)n) == 1) return;
    if (RAND_bytes(p, (int)n) == 1) return; /* one retry: transient reseed */
    abort();                                /* fail-stop: never weak keys */
}

static int digest_one(const EVP_MD *md, const void *m, size_t n, uint8_t *out, unsigned cap) {
    unsigned ol = 0;
    if (EVP_Digest(m, n, out, &ol, md, NULL) != 1 || ol != cap) return -1;
    return 0;
}
int tm_sha1(const void *m, size_t n, uint8_t out[TM_SHA1_LEN]) {
    return digest_one(EVP_sha1(), m, n, out, TM_SHA1_LEN);
}
int tm_sha256(const void *m, size_t n, uint8_t out[TM_SHA256_LEN]) {
    return digest_one(EVP_sha256(), m, n, out, TM_SHA256_LEN);
}
int tm_sha3_256(const void *m, size_t n, uint8_t out[TM_SHA256_LEN]) {
    return digest_one(EVP_sha3_256(), m, n, out, TM_SHA256_LEN);
}

int tm_shake256(const void *m, size_t n, uint8_t *out, size_t outlen) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int rc = -1;
    if (c && EVP_DigestInit_ex(c, EVP_shake256(), NULL) == 1 &&
        EVP_DigestUpdate(c, m, n) == 1 && EVP_DigestFinalXOF(c, out, outlen) == 1)
        rc = 0;
    EVP_MD_CTX_free(c);
    return rc;
}

struct tm_md {
    EVP_MD_CTX *c;
    int len;
};
static tm_md *md_new(const EVP_MD *t, int outlen) {
    tm_md *h = tm_calloc(sizeof *h);
    if (!h) return NULL;
    h->c = EVP_MD_CTX_new();
    h->len = outlen;
    if (!h->c || EVP_DigestInit_ex(h->c, t, NULL) != 1) {
        tm_md_free(h);
        return NULL;
    }
    return h;
}
tm_md *tm_md_new_sha1(void) {
    return md_new(EVP_sha1(), TM_SHA1_LEN);
}
tm_md *tm_md_new_sha3_256(void) {
    return md_new(EVP_sha3_256(), TM_SHA256_LEN);
}
int tm_md_update(tm_md *h, const void *m, size_t n) {
    if (!n) return 0;
    return EVP_DigestUpdate(h->c, m, n) == 1 ? 0 : -1;
}
int tm_md_final(tm_md *h, uint8_t *out, size_t cap) {
    unsigned l = 0;
    if (cap < (size_t)h->len) return -1;
    if (EVP_DigestFinal_ex(h->c, out, &l) != 1 || (int)l != h->len) return -1;
    return 0;
}

int tm_md_digest_now(tm_md *h, uint8_t *out, size_t cap) {
    tm_md *g = tm_md_clone(h);
    if (!g) return -1;
    int rc = tm_md_final(g, out, cap);
    tm_md_free(g);
    return rc;
}
tm_md *tm_md_clone(const tm_md *h) {
    tm_md *g = tm_calloc(sizeof *g);
    if (!g) return NULL;
    g->c = EVP_MD_CTX_new();
    g->len = h->len;
    if (!g->c || EVP_MD_CTX_copy_ex(g->c, h->c) != 1) {
        tm_md_free(g);
        return NULL;
    }
    return g;
}
void tm_md_free(tm_md *h) {
    if (!h) return;
    if (h->c) EVP_MD_CTX_free(h->c);
    free(h);
}

int tm_hmac_sha256(const uint8_t *key, size_t klen, const void *m, size_t n, uint8_t out[32]) {
    unsigned l = 0;
    if (!HMAC(EVP_sha256(), key, (int)klen, m, n, out, &l) || l != TM_SHA256_LEN) return -1;
    return 0;
}

/* HKDF-Expand-SHA256: the tor-spec KDF (K_1 = HMAC(seed, m_expand|01);
 * K_{i+1} = HMAC(seed, K_i|m_expand|INT8(i+1))). Implemented with the
 * HKDF Expand (the same construction as RFC 5869).
 * docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869 */
int tm_kdf_rfc5869(const uint8_t *key_seed, size_t klen, const uint8_t *info, size_t ilen,
                   uint8_t *out, size_t outlen) {
    int rc = -1;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kc = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kc) return -1;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM p[5];
    char dg[] = "SHA256";
    p[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, dg, 0);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key_seed, klen);
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, ilen);
    p[4] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(kc, out, outlen, p) > 0) rc = 0;
    EVP_KDF_CTX_free(kc);
    return rc;
}

int tm_mac_sha3(const uint8_t *key, size_t klen, const void *m, size_t n, uint8_t out[32]) {
    tm_md *h = tm_md_new_sha3_256();
    if (!h) return -1;
    uint8_t lb[8];
    for (int i = 0; i < 8; i++)
        /* ENCAP len prefix: docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3 */
        lb[i] = (uint8_t)(klen >> (8 * (7 - i))); /* klen as u64 big-endian */
    int rc = tm_md_update(h, lb, 8) || tm_md_update(h, key, klen) || tm_md_update(h, m, n) ||
             tm_md_final(h, out, TM_SHA256_LEN);
    tm_md_free(h);
    return rc;
}

struct tm_aes {
    EVP_CIPHER_CTX *c;
};
int tm_aes_ctr_oneshot(const uint8_t key[32], uint8_t *out, const uint8_t *in, size_t n) {
    EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
    int l = 0, rc = -1;
    /* NULL IV: all-zero initial block; one-shot, no rolling state */
    if (cx && EVP_EncryptInit_ex(cx, EVP_aes_256_ctr(), NULL, key, NULL) == 1 &&
        EVP_EncryptUpdate(cx, out, &l, in, (int)n) == 1) {
        l += 0;
        rc = 0;
    }
    if (rc == 0 && n != (size_t)l) rc = -1;
    EVP_CIPHER_CTX_free(cx);
    return rc;
}
tm_aes *tm_aes_ctr_new(const uint8_t key[16]) {
    tm_aes *a = tm_calloc(sizeof *a);
    if (!a) return NULL;
    a->c = EVP_CIPHER_CTX_new();
    static const uint8_t iv[16] = {0}; /* AES-CTR block width */
    /* zero IV; the ctx keeps counting across calls (rolling keystream) */
    if (!a->c || EVP_EncryptInit_ex(a->c, EVP_aes_128_ctr(), NULL, key, iv) != 1) {
        tm_aes_ctr_free(a);
        return NULL;
    }
    return a;
}
int tm_aes128_ctr_cell(const uint8_t key16[16], const uint8_t *in, uint8_t *out, size_t n) {
    /* docs/torspec/spec/tor-spec/preliminaries.md#ciphers: AES-128-CTR, IV=0 */
    static const uint8_t iv[16] = {0};
    int len1 = 0, len2 = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int rc = -1;
    if (c && EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), NULL, key16, iv) == 1 &&
        EVP_EncryptUpdate(c, out, &len1, in, (int)n) == 1 &&
        EVP_EncryptFinal_ex(c, out + len1, &len2) == 1)
        rc = 0;
    EVP_CIPHER_CTX_free(c);
    return rc;
}
tm_aes *tm_aes256_ctr_new(const uint8_t key[32]) {
    /* zero IV; the ctx keeps counting across calls, like tm_aes_ctr_new
     * (rend-spec/overview.md:117, rendezvous-protocol.md:110-117) */
    tm_aes *a = tm_calloc(sizeof *a);
    if (!a) return NULL;
    a->c = EVP_CIPHER_CTX_new();
    static const uint8_t iv[16] = {0};
    if (!a->c || EVP_EncryptInit_ex(a->c, EVP_aes_256_ctr(), NULL, key, iv) != 1) {
        tm_aes_ctr_free(a);
        return NULL;
    }
    return a;
}

int tm_aes256_ctr_iv(const uint8_t key[32], const uint8_t iv[16], uint8_t *out,
                     const uint8_t *in, size_t n) {
    /* STREAM(iv, k) XOR of [HS-DESC-ENCRYPTION-KEYS], hsdesc-encrypt.md:560 */
    EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
    int l = 0, l2 = 0, rc = -1;
    if (cx && EVP_EncryptInit_ex(cx, EVP_aes_256_ctr(), NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(cx, out, &l, in, (int)n) == 1 &&
        EVP_EncryptFinal_ex(cx, out + l, &l2) == 1 && l2 == 0 && (size_t)l == n)
        rc = 0;
    EVP_CIPHER_CTX_free(cx);
    return rc;
}

int tm_aes_ctr_crypt(tm_aes *a, const uint8_t *in, size_t n, uint8_t *out) {
    int ol = 0;
    if (EVP_EncryptUpdate(a->c, out, &ol, in, (int)n) != 1 || (size_t)ol != n) return -1;
    return 0;
}
void tm_aes_ctr_free(tm_aes *a) {
    if (!a) return;
    if (a->c) EVP_CIPHER_CTX_free(a->c);
    free(a);
}

int tm_x25519_keygen(uint8_t priv[32], uint8_t pub[32]) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0) {
        if (c) EVP_PKEY_CTX_free(c);
        return -1;
    }
    EVP_PKEY_CTX_free(c);
    size_t l1 = 32, l2 = 32;
    int r1 = EVP_PKEY_get_raw_private_key(k, priv, &l1);
    int r2 = EVP_PKEY_get_raw_public_key(k, pub, &l2);
    EVP_PKEY_free(k);
    /* both extractions must succeed with full 32-byte output; a partial
     * success would leave uninitialized key material in use */
    if (r1 == 1 && r2 == 1 && l1 == 32 && l2 == 32) return 0;
    if (priv) memset(priv, 0, 32);
    if (pub) memset(pub, 0, 32);
    return -1;
}

int tm_x25519_scalarmult(uint8_t out[32], const uint8_t priv[32], const uint8_t pub[32]) {
    EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
    EVP_PKEY *sk = pk ? EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32) : NULL;
    EVP_PKEY_CTX *c = sk ? EVP_PKEY_CTX_new(sk, NULL) : NULL;
    int rc = -1;
    if (c) {
        size_t l = 32;
        if (EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, pk) > 0 &&
            EVP_PKEY_derive(c, out, &l) > 0 && l == 32)
            rc = 0;
    }
    EVP_PKEY_CTX_free(c); /* free(NULL) is a no-op in OpenSSL */
    EVP_PKEY_free(sk);
    EVP_PKEY_free(pk);
    return rc;
}

int tm_ed25519_keygen(uint8_t seed[32], uint8_t pub[32]) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0) {
        if (c) EVP_PKEY_CTX_free(c);
        return -1;
    }
    EVP_PKEY_CTX_free(c);
    size_t l = 32;
    int r1 = EVP_PKEY_get_raw_private_key(k, seed, &l);
    l = 32;
    int r2 = EVP_PKEY_get_raw_public_key(k, pub, &l);
    EVP_PKEY_free(k);
    return (r1 == 1 && r2 == 1) ? 0 : -1;
}

static EVP_PKEY *ed_from(const uint8_t *raw, size_t rawlen, int is_pub) {
    return is_pub ? EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, raw, rawlen)
                  : EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, raw, rawlen);
}

int tm_ed25519_sign(const uint8_t seed[32], const uint8_t pub[32], const void *m, size_t n,
                    uint8_t sig[64]) {
    (void)pub; /* this OpenSSL build accepts the raw 32-byte seed */
    EVP_PKEY *k = ed_from(seed, 32, 0);
    if (!k) return -1;
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    size_t sl = TM_ED_SIG_LEN;
    int rc = -1;
    if (mc && EVP_DigestSignInit(mc, NULL, NULL, NULL, k) > 0 &&
        EVP_DigestSign(mc, sig, &sl, m, n) > 0 && sl == TM_ED_SIG_LEN)
        rc = 0;
    if (mc) EVP_MD_CTX_free(mc);
    EVP_PKEY_free(k);
    return rc;
}

int tm_ed25519_verify(const uint8_t pub[32], const void *m, size_t n, const uint8_t sig[64]) {
    EVP_PKEY *k = ed_from(pub, 32, 1);
    if (!k) return -1;
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    int rc = -1;
    if (mc && EVP_DigestVerifyInit(mc, NULL, NULL, NULL, k) > 0 &&
        EVP_DigestVerify(mc, sig, TM_ED_SIG_LEN, m, n) == 1)
        rc = 0;
    if (mc) EVP_MD_CTX_free(mc);
    EVP_PKEY_free(k);
    return rc;
}

static int rsa_p1_verify(const uint8_t *pub_der, size_t dlen, const void *m, size_t n,
                         const uint8_t *sig, size_t slen, const EVP_MD *md) {
    const uint8_t *pp = pub_der;
    RSA *rsa = d2i_RSAPublicKey(NULL, &pp, (long)dlen);
    if (!rsa) return -1;
    EVP_PKEY *k = EVP_PKEY_new();
    if (!k || EVP_PKEY_assign_RSA(k, rsa) != 1) {
        if (k) EVP_PKEY_free(k);
        RSA_free(rsa);
        return -1;
    }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int rc = -1;
    if (c && EVP_DigestVerifyInit(c, NULL, md, NULL, k) == 1) {
        if (EVP_DigestVerify(c, sig, slen, m, n) == 1) rc = 0; /* PKCS1-v1_5 + DigestInfo */
    }
    if (c) EVP_MD_CTX_free(c);
    EVP_PKEY_free(k); /* takes ownership: also frees rsa */
    if (rc == 0) return 0;
    /* Tor legacy scheme: PKCS1 type-1 over the RAW digest (no ASN.1
       DigestInfo). Authorities sign that way (tor-gencert uses
       RSA_private_encrypt over the bare digest).
       docs/torspec/spec/dir-spec/netdoc.md#signing */
    pp = pub_der;
    rsa = d2i_RSAPublicKey(NULL, &pp, (long)dlen);
    if (!rsa) return -1;
    uint8_t dig[64], rec[1024]; /* rsa: room for moduli up to 8192 bits */
    unsigned dl = 0;
    if (EVP_Digest(m, n, dig, &dl, md, NULL) == 1 && dl <= sizeof dig) {
        int r = RSA_public_decrypt((int)slen, sig, rec, rsa, RSA_PKCS1_PADDING);
        if (r == (int)dl && !memcmp(rec, dig, dl)) rc = 0;
    }
    RSA_free(rsa);
    return rc;
}

int tm_rsa_p1_sha1_verify(const uint8_t *pub_der, size_t dlen, const void *m, size_t n,
                          const uint8_t *sig, size_t slen) {
    return rsa_p1_verify(pub_der, dlen, m, n, sig, slen, EVP_sha1());
}

int tm_rsa_p1_sha256_verify(const uint8_t *pub_der, size_t dlen, const void *m, size_t n,
                            const uint8_t *sig, size_t slen) {
    return rsa_p1_verify(pub_der, dlen, m, n, sig, slen, EVP_sha256());
}

int tm_sha1_der_rsa(const uint8_t *rsapub_der_pkcs1, size_t n, uint8_t out[20]) {
    return tm_sha1(rsapub_der_pkcs1, n, out);
}
