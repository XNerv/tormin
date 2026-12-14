/* tormin reference crypto backend: OpenSSL 3.x EVP.
 * Implements tormin_crypto (include/tormin/tormin.h section 2).
 * Primitives mirror sources/tormin/protocol/tor-spec/crypto.h semantics;
 * the ed25519 group arithmetic (torsion check, keyblinding scalarmult)
 * moved here verbatim from rend-spec/rend.c, where it ran on raw BIGNUMs.
 * Only this file and backends/tls/openssl.c link against OpenSSL (ADR-013). */
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/err.h>

static void *
x_calloc (size_t n)
{
    return calloc(1, n);
}

static void
cr_rand (void * dst, size_t n)
{
    /* tor-spec/preliminaries.md#random-values: protocol randomness MUST come
     * from a CSPRNG; the interface contract is fail-stop, no fallback path. */
    if (RAND_bytes(dst, (int) n) == 1)
        return;
    if (RAND_bytes(dst, (int) n) == 1)
        return; /* one retry: transient reseed */
    abort();    /* never weak keys */
}

static int
digest_one (const EVP_MD * md, const void * m, size_t n, uint8_t * out,
            unsigned cap)
{
    unsigned ol = 0;
    if (EVP_Digest(m, n, out, &ol, md, NULL) != 1 || ol != cap)
        return -1;
    return 0;
}
static int
cr_sha1 (const void * m, size_t n, uint8_t out[20])
{
    return digest_one(EVP_sha1(), m, n, out, 20);
}
static int
cr_sha256 (const void * m, size_t n, uint8_t out[32])
{
    return digest_one(EVP_sha256(), m, n, out, 32);
}
static int
cr_sha3_256 (const void * m, size_t n, uint8_t out[32])
{
    return digest_one(EVP_sha3_256(), m, n, out, 32);
}

static int
cr_shake256 (const void * m, size_t n, uint8_t * out, size_t outlen)
{
    EVP_MD_CTX * ctx = EVP_MD_CTX_new();
    int          rc  = -1;
    if (ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, m, n) == 1 &&
        EVP_DigestFinalXOF(ctx, out, outlen) == 1)
        rc = 0;
    EVP_MD_CTX_free(ctx);
    return rc;
}

struct md_h
{
    EVP_MD_CTX * ctx;
    int          len;
};
static void *
cr_md_new (int algo)
{
    struct md_h * h = x_calloc(sizeof *h);
    if (!h)
        return NULL;
    h->ctx = EVP_MD_CTX_new();
    h->len = algo == 0 ? 20 : 32;
    if (!h->ctx ||
        EVP_DigestInit_ex(h->ctx, algo == 0 ? EVP_sha1() : EVP_sha3_256(),
                          NULL) != 1)
    {
        if (h->ctx)
            EVP_MD_CTX_free(h->ctx);
        free(h);
        return NULL;
    }
    return h;
}
static int
cr_md_update (void * h, const void * m, size_t n)
{
    struct md_h * ctx = h;
    if (!n)
        return 0;
    return EVP_DigestUpdate(ctx->ctx, m, n) == 1 ? 0 : -1;
}
static int
cr_md_final (void * h, uint8_t * out, size_t cap)
{
    struct md_h * ctx  = h;
    unsigned      olen = 0;
    if (cap < (size_t) ctx->len)
        return -1;
    if (EVP_DigestFinal_ex(ctx->ctx, out, &olen) != 1 || (int) olen != ctx->len)
        return -1;
    return 0;
}
static void * cr_md_clone (const void * h);
static void   cr_md_free (void * h);

static int
cr_md_now (void * h, uint8_t * out, size_t cap)
{
    void * cl = cr_md_clone(h);
    if (!cl)
        return -1;
    int rc = cr_md_final(cl, out, cap);
    cr_md_free(cl);
    return rc;
}
static void *
cr_md_clone (const void * h)
{
    const struct md_h * ctx = h;
    struct md_h *       dup = x_calloc(sizeof *dup);
    if (!dup)
        return NULL;
    dup->ctx = EVP_MD_CTX_new();
    dup->len = ctx->len;
    if (!dup->ctx || EVP_MD_CTX_copy_ex(dup->ctx, ctx->ctx) != 1)
    {
        if (dup->ctx)
            EVP_MD_CTX_free(dup->ctx);
        free(dup);
        return NULL;
    }
    return dup;
}
static void
cr_md_free (void * h)
{
    struct md_h * ctx = h;
    if (!ctx)
        return;
    if (ctx->ctx)
        EVP_MD_CTX_free(ctx->ctx);
    free(ctx);
}

static int
cr_hmac_sha256 (const uint8_t * key, size_t klen, const void * m, size_t n,
                uint8_t out[32])
{
    unsigned olen = 0;
    if (!HMAC(EVP_sha256(), key, (int) klen, m, n, out, &olen) || olen != 32)
        return -1;
    return 0;
}

static int
cr_hkdf (const uint8_t * prk, size_t plen, const uint8_t * info, size_t ilen,
         uint8_t * out, size_t outlen)
{
    int       rc  = -1;
    EVP_KDF * kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf)
        return -1;
    EVP_KDF_CTX * kc = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kc)
        return -1;
    int        mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM params[5];
    char       dg[] = "SHA256";
    params[0]       = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, dg, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                                  (void *) prk, plen);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                                  (void *) info, ilen);
    params[4] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(kc, out, outlen, params) > 0)
        rc = 0;
    EVP_KDF_CTX_free(kc);
    return rc;
}

struct aes_h
{
    EVP_CIPHER_CTX * ctx;
};
static void *
cr_aes_new (const uint8_t * key, int keylen)
{
    struct aes_h *       aes    = x_calloc(sizeof *aes);
    static const uint8_t iv[16] = {
        0}; /* zero IV; ctx keeps counting (rolling) */
    if (!aes)
        return NULL;
    aes->ctx = EVP_CIPHER_CTX_new();
    if (!aes->ctx ||
        EVP_EncryptInit_ex(aes->ctx,
                           keylen == 32 ? EVP_aes_256_ctr() : EVP_aes_128_ctr(),
                           NULL, key, iv) != 1)
    {
        if (aes->ctx)
            EVP_CIPHER_CTX_free(aes->ctx);
        free(aes);
        return NULL;
    }
    return aes;
}
static int
cr_aes_crypt (void * aes, const uint8_t * in, size_t n, uint8_t * out)
{
    struct aes_h * ctx = aes;
    int            ol  = 0;
    if (EVP_EncryptUpdate(ctx->ctx, out, &ol, in, (int) n) != 1 ||
        (size_t) ol != n)
        return -1;
    return 0;
}
static void
cr_aes_free (void * aes)
{
    struct aes_h * ctx = aes;
    if (!ctx)
        return;
    if (ctx->ctx)
        EVP_CIPHER_CTX_free(ctx->ctx);
    free(ctx);
}
static int
cr_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16], uint8_t * out,
                  const uint8_t * in, size_t n)
{
    /* STREAM(iv, k) XOR of [HS-DESC-ENCRYPTION-KEYS], hsdesc-encrypt.md:560 */
    EVP_CIPHER_CTX * cx   = EVP_CIPHER_CTX_new();
    int              olen = 0, l2 = 0, rc = -1;
    if (cx && EVP_EncryptInit_ex(cx, EVP_aes_256_ctr(), NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(cx, out, &olen, in, (int) n) == 1 &&
        EVP_EncryptFinal_ex(cx, out + olen, &l2) == 1 && l2 == 0 &&
        (size_t) olen == n)
        rc = 0;
    EVP_CIPHER_CTX_free(cx);
    return rc;
}

static int
cr_x25519_keygen (uint8_t priv[32], uint8_t pub[32])
{
    EVP_PKEY *     k   = NULL;
    EVP_PKEY_CTX * ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &k) <= 0)
    {
        if (ctx)
            EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    size_t l1 = 32, l2 = 32;
    int    r1 = EVP_PKEY_get_raw_private_key(k, priv, &l1);
    int    r2 = EVP_PKEY_get_raw_public_key(k, pub, &l2);
    EVP_PKEY_free(k);
    if (r1 == 1 && r2 == 1 && l1 == 32 && l2 == 32)
        return 0;
    if (priv)
        memset(priv, 0, 32);
    if (pub)
        memset(pub, 0, 32);
    return -1;
}

static int
cr_x25519 (uint8_t out[32], const uint8_t priv[32], const uint8_t pub[32])
{
    EVP_PKEY * pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
    EVP_PKEY * sk =
        pk ? EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32)
           : NULL;
    EVP_PKEY_CTX * ctx = sk ? EVP_PKEY_CTX_new(sk, NULL) : NULL;
    int            rc  = -1;
    if (ctx)
    {
        size_t len = 32;
        if (EVP_PKEY_derive_init(ctx) > 0 &&
            EVP_PKEY_derive_set_peer(ctx, pk) > 0 &&
            EVP_PKEY_derive(ctx, out, &len) > 0 && len == 32)
            rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(pk);
    return rc;
}

static int
cr_ed25519_keygen (uint8_t seed[32], uint8_t pub[32])
{
    EVP_PKEY *     k   = NULL;
    EVP_PKEY_CTX * ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &k) <= 0)
    {
        if (ctx)
            EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    size_t len = 32;
    int    r1  = EVP_PKEY_get_raw_private_key(k, seed, &len);
    len        = 32;
    int r2     = EVP_PKEY_get_raw_public_key(k, pub, &len);
    EVP_PKEY_free(k);
    return (r1 == 1 && r2 == 1) ? 0 : -1;
}

static EVP_PKEY *
ed_from (const uint8_t * raw, size_t rawlen, int is_pub)
{
    return is_pub ? EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, raw,
                                                rawlen)
                  : EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, raw,
                                                 rawlen);
}

static int
cr_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32], const void * m,
                 size_t n, uint8_t sig[64])
{
    (void) pub; /* this OpenSSL build accepts the raw 32-byte seed */
    EVP_PKEY * k = ed_from(seed, 32, 0);
    if (!k)
        return -1;
    EVP_MD_CTX * mc = EVP_MD_CTX_new();
    size_t       sl = 64;
    int          rc = -1;
    if (mc && EVP_DigestSignInit(mc, NULL, NULL, NULL, k) > 0 &&
        EVP_DigestSign(mc, sig, &sl, m, n) > 0 && sl == 64)
        rc = 0;
    if (mc)
        EVP_MD_CTX_free(mc);
    EVP_PKEY_free(k);
    return rc;
}

static int
cr_ed25519_verify (const uint8_t pub[32], const void * m, size_t n,
                   const uint8_t sig[64])
{
    EVP_PKEY * k = ed_from(pub, 32, 1);
    if (!k)
        return -1;
    EVP_MD_CTX * mc = EVP_MD_CTX_new();
    int          rc = -1;
    if (mc && EVP_DigestVerifyInit(mc, NULL, NULL, NULL, k) > 0 &&
        EVP_DigestVerify(mc, sig, 64, m, n) == 1)
        rc = 0;
    if (mc)
        EVP_MD_CTX_free(mc);
    EVP_PKEY_free(k);
    return rc;
}

static int
rsa_p1_verify (const uint8_t * pub_der, size_t dlen, const void * m, size_t n,
               const uint8_t * sig, size_t slen, const EVP_MD * md)
{
    const uint8_t * pp  = pub_der;
    RSA *           rsa = d2i_RSAPublicKey(NULL, &pp, (long) dlen);
    if (!rsa)
        return -1;
    EVP_PKEY * k = EVP_PKEY_new();
    if (!k || EVP_PKEY_assign_RSA(k, rsa) != 1)
    {
        if (k)
            EVP_PKEY_free(k);
        RSA_free(rsa);
        return -1;
    }
    EVP_MD_CTX * ctx = EVP_MD_CTX_new();
    int          rc  = -1;
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, md, NULL, k) == 1)
    {
        if (EVP_DigestVerify(ctx, sig, slen, m, n) == 1)
            rc = 0; /* PKCS1-v1_5 + DigestInfo */
    }
    if (ctx)
        EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(k); /* takes ownership: also frees rsa */
    if (rc == 0)
        return 0;
    /* Tor legacy scheme: PKCS1 type-1 over the RAW digest (no ASN.1
       DigestInfo). Authorities sign that way (tor-gencert uses
       RSA_private_encrypt over the bare digest).
       docs/torspec/spec/dir-spec/netdoc.md#signing */
    pp  = pub_der;
    rsa = d2i_RSAPublicKey(NULL, &pp, (long) dlen);
    if (!rsa)
        return -1;
    uint8_t  dig[64], rec[1024]; /* rsa: room for moduli up to 8192 bits */
    unsigned dl = 0;
    if (EVP_Digest(m, n, dig, &dl, md, NULL) == 1 && dl <= sizeof dig)
    {
        int written =
            RSA_public_decrypt((int) slen, sig, rec, rsa, RSA_PKCS1_PADDING);
        if (written == (int) dl && !memcmp(rec, dig, dl))
            rc = 0;
    }
    RSA_free(rsa);
    return rc;
}

static int
cr_rsa_verify (int hash_alg, const uint8_t * der, size_t dlen, const void * m,
               size_t n, const uint8_t * sig, size_t slen)
{
    return rsa_p1_verify(der, dlen, m, n, sig, slen,
                         hash_alg == 0 ? EVP_sha1() : EVP_sha256());
}

/* --- ed25519 group arithmetic (moved verbatim from rend-spec/rend.c) ------
 * Field arithmetic runs on OpenSSL bignums; group elements are extended
 * twisted-Edwards quadruples with a = -1 and the complete hwcd-3 law, so one
 * routine serves both addition and doubling. Constant-time is not required:
 * the scalar is the public period hash and the point is a public key
 * (docs/torspec/spec/rend-spec/keyblinding-scheme.md:44-47,84). */

#define FP_HEX                                                                 \
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
#define FL_HEX                                                                 \
    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"

struct cv_t
{
    BN_CTX * ctx;
    BIGNUM * p, *d, *d2, *one, *zero, *two, *sqm1, *l;
};
struct ge_t
{
    BIGNUM *x, *y, *z, *t;
};

static void cv_free (struct cv_t * cv);
static int  ge_alloc (struct ge_t * g);
static void ge_free (struct ge_t * g);
static void ge_copy (const struct ge_t * srcg, struct ge_t * dst);
static void ge_identity (struct cv_t * cv, struct ge_t * g);
static int  ge_add (struct cv_t * cv, const struct ge_t * p,
                    const struct ge_t * q, struct ge_t * r);
static int  ge_scalarmult (struct cv_t * cv, const struct ge_t * p,
                           const BIGNUM * k, struct ge_t * r);
static int  ge_decode (struct cv_t * cv, const uint8_t in32[32],
                       struct ge_t * g);
static int  ge_encode (struct cv_t * cv, const struct ge_t * g,
                       uint8_t out32[32]);
static int  ge_is_identity (struct cv_t * cv, const struct ge_t * g, int * out);

static int
cv_init (struct cv_t * cv)
{
    int ok = 1;
    memset(cv, 0, sizeof *cv);
    cv->ctx  = BN_CTX_new();
    cv->p    = BN_new();
    cv->d    = BN_new();
    cv->d2   = BN_new();
    cv->one  = BN_new();
    cv->zero = BN_new();
    cv->two  = BN_new();
    cv->sqm1 = BN_new();
    cv->l    = BN_new();
    if (!cv->ctx || !cv->p || !cv->d || !cv->d2 || !cv->one || !cv->zero ||
        !cv->two || !cv->sqm1 || !cv->l)
    {
        cv_free(cv);
        return -1;
    }
    ok = ok && BN_hex2bn(&cv->p, FP_HEX) && BN_hex2bn(&cv->l, FL_HEX);
    ok = ok && BN_one(cv->one) && BN_set_word(cv->zero, 0) &&
         BN_set_word(cv->two, 2);
    if (ok)
    {
        /* d = -121665 / 121666 mod p */
        BIGNUM *a = BN_new(), *b = BN_new(), *inv = BN_new(), *neg = BN_new();
        ok = a && b && inv && neg;
        if (ok)
            ok = BN_set_word(a, 121665) && BN_set_word(b, 121666);
        if (ok)
            ok = BN_mod_inverse(inv, b, cv->p, cv->ctx) != NULL;
        if (ok)
            ok = BN_mod_mul(cv->d, a, inv, cv->p, cv->ctx);
        if (ok)
            ok = BN_sub(neg, cv->zero, cv->d) &&
                 BN_nnmod(cv->d, neg, cv->p, cv->ctx);
        BN_free(a);
        BN_free(b);
        BN_free(inv);
        BN_free(neg);
    }
    if (ok)
        ok = BN_mod_add(cv->d2, cv->d, cv->d, cv->p, cv->ctx);
    if (ok)
    {
        /* sqrt(-1) = 2^((p-1)/4) mod p */
        BIGNUM * e = BN_new();
        ok         = e != NULL;
        if (ok)
            ok = BN_copy(e, cv->p) && BN_sub_word(e, 1);
        if (ok)
            BN_rshift(e, e, 2);
        if (ok)
            ok = BN_mod_exp(cv->sqm1, cv->two, e, cv->p, cv->ctx);
        BN_free(e);
    }
    if (!ok)
    {
        cv_free(cv);
        return -1;
    }
    return 0;
}

static void
cv_free (struct cv_t * cv)
{
    if (cv->ctx)
        BN_CTX_free(cv->ctx);
    BN_free(cv->p);
    BN_free(cv->d);
    BN_free(cv->d2);
    BN_free(cv->one);
    BN_free(cv->zero);
    BN_free(cv->two);
    BN_free(cv->sqm1);
    BN_free(cv->l);
    memset(cv, 0, sizeof *cv);
}

static int
ge_alloc (struct ge_t * g)
{
    memset(g, 0, sizeof *g);
    g->x = BN_new();
    g->y = BN_new();
    g->z = BN_new();
    g->t = BN_new();
    return g->x && g->y && g->z && g->t;
}

static void
ge_free (struct ge_t * g)
{
    BN_free(g->x);
    BN_free(g->y);
    BN_free(g->z);
    BN_free(g->t);
    memset(g, 0, sizeof *g);
}

static void
ge_copy (const struct ge_t * srcg, struct ge_t * dst)
{
    BN_copy(dst->x, srcg->x);
    BN_copy(dst->y, srcg->y);
    BN_copy(dst->z, srcg->z);
    BN_copy(dst->t, srcg->t);
}

static void
ge_identity (struct cv_t * cv, struct ge_t * g)
{
    BN_copy(g->x, cv->zero);
    BN_copy(g->y, cv->one);
    BN_copy(g->z, cv->one);
    BN_copy(g->t, cv->zero);
}

static int
ge_add (struct cv_t * cv, const struct ge_t * p, const struct ge_t * q,
        struct ge_t * r)
{
    int     ok = -1;
    BIGNUM *A = NULL, *B = NULL, *C = NULL, *D = NULL, *E = NULL, *F = NULL,
           *G = NULL, *H = NULL;
    BN_CTX_start(cv->ctx);
    A = BN_CTX_get(cv->ctx);
    B = BN_CTX_get(cv->ctx);
    C = BN_CTX_get(cv->ctx);
    D = BN_CTX_get(cv->ctx);
    E = BN_CTX_get(cv->ctx);
    F = BN_CTX_get(cv->ctx);
    G = BN_CTX_get(cv->ctx);
    H = BN_CTX_get(cv->ctx);
    do
    {
        if (!H)
            break;
        if (!BN_mod_sub(A, p->y, p->x, cv->p, cv->ctx))
            break;
        if (!BN_mod_sub(B, q->y, q->x, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(A, A, B, cv->p, cv->ctx))
            break; /* A = (Y1-X1)(Y2-X2) */
        if (!BN_mod_add(B, p->y, p->x, cv->p, cv->ctx))
            break;
        if (!BN_mod_add(C, q->y, q->x, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(B, B, C, cv->p, cv->ctx))
            break; /* B = (Y1+X1)(Y2+X2) */
        if (!BN_mod_mul(C, p->t, cv->d2, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(C, C, q->t, cv->p, cv->ctx))
            break; /* C = T1*2d*T2 */
        if (!BN_mod_add(D, q->z, q->z, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(D, p->z, D, cv->p, cv->ctx))
            break; /* D = Z1*2*Z2 */
        if (!BN_mod_sub(E, B, A, cv->p, cv->ctx))
            break;
        if (!BN_mod_sub(F, D, C, cv->p, cv->ctx))
            break;
        if (!BN_mod_add(G, D, C, cv->p, cv->ctx))
            break;
        if (!BN_mod_add(H, B, A, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(r->x, E, F, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(r->y, G, H, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(r->t, E, H, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(r->z, F, G, cv->p, cv->ctx))
            break;
        ok = 0;
    } while (0);
    BN_CTX_end(cv->ctx);
    return ok;
}

static int
ge_scalarmult (struct cv_t * cv, const struct ge_t * p, const BIGNUM * k,
               struct ge_t * r)
{
    int         ok   = -1;
    int         bail = 0;
    struct ge_t acc, addend, tmp;
    memset(&acc, 0, sizeof acc);
    memset(&addend, 0, sizeof addend);
    memset(&tmp, 0, sizeof tmp);
    /* The old jump targets sit inside a counted loop, so break would only
     * leave the loop: use an explicit bail flag and guard the loop. */
    if (!ge_alloc(&acc) || !ge_alloc(&addend) || !ge_alloc(&tmp))
        bail = 1;
    if (!bail)
    {
        ge_identity(cv, &acc);
        ge_copy(p, &addend);
        for (int i = 0; i < 256 && !bail; i++)
        {
            if (BN_is_bit_set(k, i))
            {
                if (ge_add(cv, &acc, &addend, &tmp))
                {
                    bail = 1;
                }
                else
                {
                    ge_copy(&tmp, &acc);
                }
            }
            if (!bail && ge_add(cv, &addend, &addend, &tmp))
                bail = 1;
            if (!bail)
                ge_copy(&tmp, &addend);
        }
        if (!bail)
        {
            ge_copy(&acc, r);
            ok = 0;
        }
    }
    ge_free(&acc);
    ge_free(&addend);
    ge_free(&tmp);
    return ok;
}

/* decode a 32-byte point: y little-endian, bit 255 = sign of x */
static int
ge_decode (struct cv_t * cv, const uint8_t in32[32], struct ge_t * g)
{
    int      ok = -1, bad = 0;
    uint8_t  le[32];
    unsigned sign = 0;
    BIGNUM * y = BN_new(), *y2 = BN_new(), *u = BN_new(), *v = BN_new(),
           *x   = BN_new();
    BIGNUM *chk = BN_new(), *iv = BN_new(), *e = BN_new(), *negu = BN_new();
    do
    {
        if (!y || !y2 || !u || !v || !x || !chk || !iv || !e || !negu)
            break;
        memcpy(le, in32, 32);
        sign   = (unsigned) (le[31] >> 7);
        le[31] = (uint8_t) (le[31] & 0x7f);
        if (!BN_lebin2bn(le, 32, y) || !BN_nnmod(y, y, cv->p, cv->ctx))
            break;
        if (!BN_mod_sqr(y2, y, cv->p, cv->ctx))
            break;
        if (!BN_sub(u, y2, cv->one))
            break; /* u = y^2 - 1 */
        if (!BN_nnmod(u, u, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(v, cv->d, y2, cv->p, cv->ctx))
            break;
        if (!BN_mod_add(v, v, cv->one, cv->p, cv->ctx))
            break; /* v = d*y^2 + 1 */
        if (BN_is_zero(v))
            break; /* y = +-1/d^0.5: no point above it */
        if (!BN_mod_inverse(iv, v, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(x, u, iv, cv->p, cv->ctx))
            break; /* x^2 = u/v */
        /* p = 5 mod 8, so a square root is x^((p+3)/8), off by sqrt(-1) at
         * worst */
        if (!BN_copy(e, cv->p))
            break;
        if (!BN_add_word(e, 3))
            break;
        if (!BN_rshift(e, e, 3))
            break;
        if (!BN_mod_exp(x, x, e, cv->p, cv->ctx))
            break;
        if (!BN_mod_sqr(chk, x, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(chk, chk, v, cv->p, cv->ctx))
            break;
        if (BN_cmp(chk, u) != 0)
        {
            if (!BN_sub(negu, cv->p, u))
                break;
            if (BN_cmp(chk, negu) != 0)
                break; /* not a square: not on the curve */
            if (!BN_mod_mul(x, x, cv->sqm1, cv->p, cv->ctx))
                break;
            if (!BN_mod_sqr(chk, x, cv->p, cv->ctx))
                break;
            if (!BN_mod_mul(chk, chk, v, cv->p, cv->ctx))
                break;
            if (BN_cmp(chk, u) != 0)
                break;
        }
        if (BN_is_zero(x) && sign)
            break; /* non-canonical encoding */
        bad = (int) ((unsigned) (BN_is_odd(x) ? 1 : 0) != sign);
        if (bad && !BN_sub(x, cv->p, x))
            break;
        if (!BN_copy(g->x, x))
            break;
        if (!BN_copy(g->y, y))
            break;
        if (!BN_copy(g->z, cv->one))
            break;
        if (!BN_mod_mul(g->t, x, y, cv->p, cv->ctx))
            break;
        ok = 0;
    } while (0);
    BN_free(y);
    BN_free(y2);
    BN_free(u);
    BN_free(v);
    BN_free(x);
    BN_free(chk);
    BN_free(iv);
    BN_free(e);
    BN_free(negu);
    return ok;
}

static int
ge_encode (struct cv_t * cv, const struct ge_t * g, uint8_t out32[32])
{
    int     ok = -1;
    BIGNUM *zi = BN_new(), *x = BN_new(), *y = BN_new();
    uint8_t le[32];
    do
    {
        if (!zi || !x || !y)
            break;
        if (BN_is_zero(g->z))
            break;
        if (!BN_mod_inverse(zi, g->z, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(x, g->x, zi, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(y, g->y, zi, cv->p, cv->ctx))
            break;
        memset(le, 0, sizeof le);
        if (!BN_bn2lebinpad(y, le, 32))
            break;
        if (BN_is_odd(x))
            le[31] = (uint8_t) (le[31] | 0x80);
        memcpy(out32, le, 32);
        ok = 0;
    } while (0);
    BN_free(zi);
    BN_free(x);
    BN_free(y);
    return ok;
}

static int
ge_is_identity (struct cv_t * cv, const struct ge_t * g, int * out)
{
    int     ok = -1;
    BIGNUM *zi = BN_new(), *x = BN_new(), *y = BN_new();
    *out = 0;
    do
    {
        if (!zi || !x || !y)
            break;
        if (!BN_is_zero(g->z))
        {
            if (!BN_mod_inverse(zi, g->z, cv->p, cv->ctx))
                break;
            if (!BN_mod_mul(x, g->x, zi, cv->p, cv->ctx))
                break;
            if (!BN_mod_mul(y, g->y, zi, cv->p, cv->ctx))
                break;
        }
        else
        {
            if (!BN_copy(x, g->x) || !BN_copy(y, g->y))
                break;
        }
        *out = BN_is_zero(x) && BN_is_one(y);
        ok   = 0;
    } while (0);
    BN_free(zi);
    BN_free(x);
    BN_free(y);
    return ok;
}

static int
cr_ed_no_torsion (const uint8_t pubkey[32])
{
    int         torsion_free = -1, idn = 0;
    struct cv_t cv;
    struct ge_t p, q;
    memset(&p, 0, sizeof p);
    memset(&q, 0, sizeof q);
    if (cv_init(&cv))
        return -1;
    do
    {
        if (!ge_alloc(&p) || !ge_alloc(&q))
            break;
        if (ge_decode(&cv, pubkey, &p))
            break;
        /* "multiply it by the ed25519 group order and ensure that the result is
         * the ed25519 identity element"
         * (docs/torspec/spec/rend-spec/deriving-keys.md:466-468) */
        if (ge_scalarmult(&cv, &p, cv.l, &q))
            break;
        if (ge_is_identity(&cv, &q, &idn))
            break;
        torsion_free = idn ? 1 : 0;
    } while (0);
    ge_free(&p);
    ge_free(&q);
    cv_free(&cv);
    return torsion_free;
}

static int
cr_ed_blind (const uint8_t pub[32], const uint8_t * s, size_t slen,
             uint8_t out[32])
{
    int         rc = -1;
    struct cv_t cv;
    struct ge_t p, q;
    BIGNUM *    k = NULL;
    uint8_t     le[32];
    (void) slen; /* scalar is 32 bytes, little-endian, already clamped */
    memset(&p, 0, sizeof p);
    memset(&q, 0, sizeof q);
    if (cv_init(&cv))
        return -1;
    do
    {
        if (!ge_alloc(&p) || !ge_alloc(&q) || !(k = BN_new()))
            break;
        memcpy(le, s, 32);
        if (!BN_lebin2bn(le, 32, k))
            break;
        if (ge_decode(&cv, pub, &p))
            break; /* not a curve point */
        if (ge_scalarmult(&cv, &p, k, &q))
            break; /* A' = hA (keyblinding-scheme.md:84) */
        if (ge_encode(&cv, &q, out))
            break;
        rc = 0;
    } while (0);
    if (k)
        BN_free(k);
    ge_free(&p);
    ge_free(&q);
    cv_free(&cv);
    return rc;
}

const tormin_crypto tormin_crypto_openssl = {
    cr_rand,           /* rand */
    cr_sha1,           /* sha1 */
    cr_sha256,         /* sha256 */
    cr_sha3_256,       /* sha3_256 */
    cr_shake256,       /* shake256 */
    cr_hmac_sha256,    /* hmac_sha256 */
    cr_hkdf,           /* hkdf_sha256_expand */
    cr_md_new,         /* md_new */
    cr_md_update,      /* md_update */
    cr_md_final,       /* md_final */
    cr_md_now,         /* md_now */
    cr_md_clone,       /* md_clone */
    cr_md_free,        /* md_free */
    cr_aes_new,        /* aes_new */
    cr_aes_crypt,      /* aes_crypt */
    cr_aes_free,       /* aes_free */
    cr_aes256_ctr_iv,  /* aes256_ctr_iv */
    cr_x25519_keygen,  /* x25519_keygen */
    cr_x25519,         /* x25519 */
    cr_ed25519_keygen, /* ed25519_keygen */
    cr_ed25519_sign,   /* ed25519_sign */
    cr_ed25519_verify, /* ed25519_verify */
    cr_rsa_verify,     /* rsa_verify */
    cr_ed_no_torsion,  /* ed25519_no_torsion */
    cr_ed_blind,       /* ed25519_blind */
};
