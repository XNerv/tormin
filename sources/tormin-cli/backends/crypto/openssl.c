/**
 * @file
 * @brief Reference crypto backend: @ref tormin_crypto over OpenSSL 3.x EVP.
 * Also implements the Ed25519 torsion check and key-blinding scalar
 * multiplication with OpenSSL BIGNUMs.
 * Only the crypto and TLS reference backends link against OpenSSL (ADR-013);
 * other library modules reach crypto through the registered table. The
 * standalone tools may use OpenSSL directly.
 * Success is 0 or a non-NULL handle as documented for each member; failure is
 * -1 or NULL. The CSPRNG is fail-stop and aborts instead of returning weak
 * bytes. The group routines are not constant-time; callers use public keys and
 * a public period-derived scalar, and must not reuse them for secret-dependent
 * multiplication without a constant-time implementation.
 * @par Invariants
 * - No file-scope mutable state: the only file-scope object is the const
 *   dispatch table in this file, initialized once and read-only afterwards.
 * - Digest and cipher state lives in heap handles created by cr_md_new(),
 *   cr_md_clone() and cr_aes_new(). Release functions free those handles; they
 *   must not be read afterwards.
 * - Ed25519 constants are rebuilt per group operation by cv_init() and dropped
 *   by cv_free(), so separate operations do not share a BN_CTX.
 */
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include "tormin/tormin.h"

/**
 * @brief Allocate a zeroed block for a crypto wrapper handle.
 * @param n Number of bytes to allocate (in).
 * @return Non-NULL pointer to a zeroed block of n bytes; NULL when calloc()
 * cannot supply the block.
 */
static void *
x_calloc (size_t n)
{
    return calloc(1, n);
}

/**
 * @brief Fill dst from RAND_bytes(), retrying once; a second failure aborts.
 */
static void
cr_rand (void * dst, size_t n)
{
    if (RAND_bytes(dst, (int) n) == 1)
        return;
    if (RAND_bytes(dst, (int) n) == 1)
        return; /* one retry: transient reseed */
    abort();    /* never weak keys */
}

/**
 * @brief Run a one-shot EVP digest and check its produced length.
 * @param md OpenSSL message digest to run (in).
 * @param msg Message (in; n bytes).
 * @param n Message size in bytes (in).
 * @param out Digest destination (out; must have room for cap bytes).
 * @param cap Expected digest length in bytes (in); any other produced length
 * is a failure.
 * @return 0 when the digest is written with length cap; -1 when EVP_Digest()
 * fails or produces another length.
 */
static int
digest_one (const EVP_MD * md, const void * msg, size_t n, uint8_t * out,
            unsigned cap)
{
    unsigned olen = 0;
    if (EVP_Digest(msg, n, out, &olen, md, NULL) != 1 || olen != cap)
        return -1;
    return 0;
}

/**
 * @brief EVP_sha1() through digest_one() with a 20-byte length check.
 */
static int
cr_sha1 (const void * msg, size_t n, uint8_t out[20])
{
    return digest_one(EVP_sha1(), msg, n, out, 20);
}

/**
 * @brief EVP_sha256() through digest_one() with a 32-byte length check.
 */
static int
cr_sha256 (const void * msg, size_t n, uint8_t out[32])
{
    return digest_one(EVP_sha256(), msg, n, out, 32);
}

/**
 * @brief EVP_sha3_256() through digest_one() with a 32-byte length check.
 */
static int
cr_sha3_256 (const void * msg, size_t n, uint8_t out[32])
{
    return digest_one(EVP_sha3_256(), msg, n, out, 32);
}

/**
 * @brief Drive EVP_shake256() through EVP_DigestFinalXOF(); outlen is the XOF
 * length, not a capacity guess.
 */
static int
cr_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen)
{
    EVP_MD_CTX * ctx = EVP_MD_CTX_new();
    int          rc  = -1;
    if (ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, msg, n) == 1 &&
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

/**
 * @brief Allocate the digest handle; algo 0 selects SHA-1 with a 20-byte
 * digest and every other value selects SHA3-256 with 32 bytes.
 */
static void *
cr_md_new (int algo)
{
    struct md_h * mdh = x_calloc(sizeof *mdh);
    if (!mdh)
        return NULL;
    mdh->ctx = EVP_MD_CTX_new();
    mdh->len = algo == 0 ? 20 : 32;
    if (!mdh->ctx ||
        EVP_DigestInit_ex(mdh->ctx, algo == 0 ? EVP_sha1() : EVP_sha3_256(),
                          NULL) != 1)
    {
        if (mdh->ctx)
            EVP_MD_CTX_free(mdh->ctx);
        free(mdh);
        return NULL;
    }
    return mdh;
}

/**
 * @brief Skip n == 0 without touching the context; otherwise call
 * EVP_DigestUpdate().
 */
static int
cr_md_update (void * mdh, const void * msg, size_t n)
{
    struct md_h * ctx = mdh;
    if (!n)
        return 0;
    return EVP_DigestUpdate(ctx->ctx, msg, n) == 1 ? 0 : -1;
}

/**
 * @brief Check cap against the stored digest length, then finalize with
 * EVP_DigestFinal_ex(); the handle stays allocated until cr_md_free().
 */
static int
cr_md_final (void * mdh, uint8_t * out, size_t cap)
{
    struct md_h * ctx  = mdh;
    unsigned      olen = 0;
    if (cap < (size_t) ctx->len)
        return -1;
    if (EVP_DigestFinal_ex(ctx->ctx, out, &olen) != 1 || (int) olen != ctx->len)
        return -1;
    return 0;
}

/**
 * @brief Copy the handle and its EVP context with EVP_MD_CTX_copy_ex(); an
 * allocation or copy failure returns NULL.
 */
static void *
cr_md_clone (const void * mdh)
{
    const struct md_h * ctx = mdh;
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

/**
 * @brief Free the EVP context and the handle; a NULL argument is ignored.
 */
static void
cr_md_free (void * mdh)
{
    struct md_h * ctx = mdh;
    if (!ctx)
        return;
    if (ctx->ctx)
        EVP_MD_CTX_free(ctx->ctx);
    free(ctx);
}

/**
 * @brief Finalize a private clone so the original context keeps its run; the
 * clone is freed here.
 */
static int
cr_md_now (void * mdh, uint8_t * out, size_t cap)
{
    void * dup = cr_md_clone(mdh);
    if (!dup)
        return -1;
    int rc = cr_md_final(dup, out, cap);
    cr_md_free(dup);
    return rc;
}

/**
 * @brief One-shot HMAC() with EVP_sha256() and a 32-byte length check.
 */
static int
cr_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                uint8_t out[32])
{
    unsigned olen = 0;
    if (!HMAC(EVP_sha256(), key, (int) klen, msg, n, out, &olen) || olen != 32)
        return -1;
    return 0;
}

/**
 * @brief Run EVP_KDF "HKDF" with EVP_KDF_HKDF_MODE_EXPAND_ONLY and the SHA256
 * digest; prk is passed as the HKDF key.
 */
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
    char       digest_name[] = "SHA256";
    params[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[1] =
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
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

/**
 * @brief Map keylen 32 to AES-256-CTR and every other value to AES-128-CTR,
 * with an all-zero 16-byte initial counter that keeps counting across calls.
 */
static void *
cr_aes_new (const uint8_t * key, int keylen)
{
    struct aes_h *       aes    = x_calloc(sizeof *aes);
    static const uint8_t iv[16] = {0};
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

/**
 * @brief Call EVP_EncryptUpdate() once and fail unless it produces exactly n
 * bytes.
 */
static int
cr_aes_crypt (void * aes, const uint8_t * in, size_t n, uint8_t * out)
{
    struct aes_h * ctx  = aes;
    int            olen = 0;
    if (EVP_EncryptUpdate(ctx->ctx, out, &olen, in, (int) n) != 1 ||
        (size_t) olen != n)
        return -1;
    return 0;
}

/**
 * @brief Free the EVP cipher context and the handle; a NULL argument is
 * ignored.
 */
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

/**
 * @brief One-shot EVP_aes_256_ctr() with the explicit counter block (the
 * STREAM(iv, k) XOR of descriptor encryption); the update count must be n and
 * the final block empty.
 */
static int
cr_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16], uint8_t * out,
                  const uint8_t * in, size_t n)
{
    EVP_CIPHER_CTX * cx   = EVP_CIPHER_CTX_new();
    int              olen = 0, final_len = 0, rc = -1;
    if (cx && EVP_EncryptInit_ex(cx, EVP_aes_256_ctr(), NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(cx, out, &olen, in, (int) n) == 1 &&
        EVP_EncryptFinal_ex(cx, out + olen, &final_len) == 1 &&
        final_len == 0 && (size_t) olen == n)
        rc = 0;
    EVP_CIPHER_CTX_free(cx);
    return rc;
}

/**
 * @brief Generate an X25519 key with EVP and export both raw halves.
 * A context or key-generation failure leaves both buffers untouched; an export
 * or length failure zeroes each buffer before returning -1.
 */
static int
cr_x25519_keygen (uint8_t priv[32], uint8_t pub[32])
{
    EVP_PKEY *     pkey = NULL;
    EVP_PKEY_CTX * ctx  = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_keygen(ctx, &pkey) <= 0)
    {
        if (ctx)
            EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    size_t priv_len = 32, pub_len = 32;
    int    rc1 = EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len);
    int    rc2 = EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len);
    EVP_PKEY_free(pkey);
    if (rc1 == 1 && rc2 == 1 && priv_len == 32 && pub_len == 32)
        return 0;
    if (priv)
        memset(priv, 0, 32);
    if (pub)
        memset(pub, 0, 32);
    return -1;
}

/**
 * @brief Run EVP_PKEY_derive() on an X25519 key pair and require a 32-byte
 * result.
 * OpenSSL fails the derive for an all-zero shared secret; out is then
 * undefined.
 */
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

/**
 * @brief Generate an Ed25519 key with EVP and export both raw halves.
 * The exported lengths are not checked, and failure does not scrub the
 * buffers, unlike cr_x25519_keygen().
 */
static int
cr_ed25519_keygen (uint8_t seed[32], uint8_t pub[32])
{
    EVP_PKEY *     pkey = NULL;
    EVP_PKEY_CTX * ctx  = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_keygen(ctx, &pkey) <= 0)
    {
        if (ctx)
            EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);
    size_t len = 32;
    int    rc1 = EVP_PKEY_get_raw_private_key(pkey, seed, &len);
    len        = 32;
    int rc2    = EVP_PKEY_get_raw_public_key(pkey, pub, &len);
    EVP_PKEY_free(pkey);
    return (rc1 == 1 && rc2 == 1) ? 0 : -1;
}

/**
 * @brief Wrap raw Ed25519 key bytes as an OpenSSL EVP_PKEY.
 * @param raw Key bytes (in; rawlen bytes; private input is the 32-byte seed).
 * @param rawlen Key-byte count (in).
 * @param is_pub Nonzero imports a public key; zero imports a private seed (in).
 * @return New EVP_PKEY, or NULL when OpenSSL rejects the bytes. The caller
 * releases it with EVP_PKEY_free().
 */
static EVP_PKEY *
ed_from (const uint8_t * raw, size_t rawlen, int is_pub)
{
    return is_pub ? EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, raw,
                                                rawlen)
                  : EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, raw,
                                                 rawlen);
}

/**
 * @brief Sign through EVP_DigestSign() with the raw seed; pub is ignored.
 * The signature length is checked against 64.
 */
static int
cr_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32],
                 const void * msg, size_t n, uint8_t sig[64])
{
    (void) pub; /* this OpenSSL build accepts the raw 32-byte seed */
    EVP_PKEY * pkey = ed_from(seed, 32, 0);
    if (!pkey)
        return -1;
    EVP_MD_CTX * mc = EVP_MD_CTX_new();
    size_t       sl = 64;
    int          rc = -1;
    if (mc && EVP_DigestSignInit(mc, NULL, NULL, NULL, pkey) > 0 &&
        EVP_DigestSign(mc, sig, &sl, msg, n) > 0 && sl == 64)
        rc = 0;
    if (mc)
        EVP_MD_CTX_free(mc);
    EVP_PKEY_free(pkey);
    return rc;
}

/**
 * @brief Verify through EVP_DigestVerify() with a 64-byte signature.
 */
static int
cr_ed25519_verify (const uint8_t pub[32], const void * msg, size_t n,
                   const uint8_t sig[64])
{
    EVP_PKEY * pkey = ed_from(pub, 32, 1);
    if (!pkey)
        return -1;
    EVP_MD_CTX * mc = EVP_MD_CTX_new();
    int          rc = -1;
    if (mc && EVP_DigestVerifyInit(mc, NULL, NULL, NULL, pkey) > 0 &&
        EVP_DigestVerify(mc, sig, 64, msg, n) == 1)
        rc = 0;
    if (mc)
        EVP_MD_CTX_free(mc);
    EVP_PKEY_free(pkey);
    return rc;
}

static int
der_read_len (const uint8_t ** cursor, size_t * remaining, size_t * out)
{
    const uint8_t * p = *cursor;
    size_t          left = *remaining;
    uint8_t         first;
    if (!left)
        return -1;
    first = *p++;
    left--;
    if (first < 128)
        *out = first;
    else
    {
        size_t count = (size_t) (first & 0x7f), value = 0;
        if (!count || count > sizeof(size_t) || left < count)
            return -1;
        for (size_t i = 0; i < count; i++)
        {
            value = (value << 8) | *p++;
            left--;
        }
        *out = value;
    }
    *cursor = p;
    *remaining = left;
    return 0;
}

static int
der_read_tlv (const uint8_t ** cursor, size_t * remaining, uint8_t tag,
              const uint8_t ** value, size_t * value_len)
{
    size_t len;
    if (!*remaining || **cursor != tag)
        return -1;
    (*cursor)++;
    (*remaining)--;
    if (der_read_len(cursor, remaining, &len) || len > *remaining)
        return -1;
    *value = *cursor;
    *value_len = len;
    *cursor += len;
    *remaining -= len;
    return 0;
}

static EVP_PKEY *
rsa_public_key_from_der (const uint8_t * der, size_t dlen)
{
    const uint8_t *cursor = der, *seq, *n, *e;
    size_t         remaining = dlen, seq_len = 0, n_len = 0, e_len = 0;
    const uint8_t *scursor;
    size_t         sremaining;
    BIGNUM *       bn_n = NULL, *bn_e = NULL;
    unsigned char *n_buf = NULL, *e_buf = NULL;
    EVP_PKEY_CTX * ctx = NULL;
    EVP_PKEY *     pkey = NULL;
    OSSL_PARAM     params[3];
    int            ok = 0;
    if (der_read_tlv(&cursor, &remaining, 0x30, &seq, &seq_len))
        return NULL;
    scursor   = seq;
    sremaining = seq_len;
    if (der_read_tlv(&scursor, &sremaining, 0x02, &n, &n_len) ||
        der_read_tlv(&scursor, &sremaining, 0x02, &e, &e_len) ||
        !n_len || n_len > 1024 || !e_len || e_len > 16)
        return NULL;
    bn_n = BN_bin2bn(n, (int) n_len, NULL);
    bn_e = BN_bin2bn(e, (int) e_len, NULL);
    n_buf = malloc(n_len);
    e_buf = malloc(e_len);
    if (bn_n && bn_e && n_buf && e_buf)
    {
        BN_bn2nativepad(bn_n, n_buf, (int) n_len);
        BN_bn2nativepad(bn_e, e_buf, (int) e_len);
        params[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, n_buf,
                                            n_len);
        params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, e_buf,
                                            e_len);
        params[2] = OSSL_PARAM_construct_end();
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        if (ctx && EVP_PKEY_fromdata_init(ctx) == 1 &&
            EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1)
            ok = 1;
    }
    free(n_buf);
    free(e_buf);
    BN_free(bn_n);
    BN_free(bn_e);
    EVP_PKEY_CTX_free(ctx);
    if (!ok)
    {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    return pkey;
}

/**
 * @brief Verify a directory RSA signature in DigestInfo or raw-digest form.
 * The first pass uses EVP PKCS#1 v1.5 verification with DigestInfo. If that
 * fails, a second pass decrypts the signature with RSA_PKCS1_PADDING and
 * compares the recovered bytes with the raw digest, matching the legacy
 * authority layout.
 * @param pub_der DER-encoded PKCS#1 RSAPublicKey (in; dlen bytes).
 * @param dlen DER size in bytes (in).
 * @param msg Signed message (in; n bytes).
 * @param n Message size in bytes (in).
 * @param sig Signature (in; slen bytes).
 * @param slen Signature size in bytes (in).
 * @param md Digest algorithm used for msg (in).
 * @return 0 when either pass accepts; -1 for an unparsable key, setup failure,
 * digest failure, or when neither pass matches.
 */
static int
rsa_p1_verify (const uint8_t * pub_der, size_t dlen, const void * msg, size_t n,
               const uint8_t * sig, size_t slen, const EVP_MD * md)
{
    EVP_PKEY *  pkey = rsa_public_key_from_der(pub_der, dlen);
    EVP_MD_CTX * ctx;
    int          rc = -1;
    if (!pkey)
        return -1;
    ctx = EVP_MD_CTX_new();
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey) == 1 &&
        EVP_DigestVerify(ctx, sig, slen, msg, n) == 1)
        rc = 0; /* PKCS1-v1_5 + DigestInfo */
    if (ctx)
        EVP_MD_CTX_free(ctx);
    if (rc == 0)
    {
        EVP_PKEY_free(pkey);
        return 0;
    }
    /* Tor legacy scheme: PKCS1 type-1 over the RAW digest (no ASN.1
       DigestInfo). Authorities sign that way (tor-gencert uses raw RSA
       private encryption over the bare digest).
       docs/torspec/spec/dir-spec/netdoc.md#signing */
    {
        uint8_t  dig[64], rec[1024]; /* rec holds moduli up to 8192 bits */
        unsigned dig_len = 0;
        EVP_PKEY_CTX * pctx = NULL;
        if (EVP_Digest(msg, n, dig, &dig_len, md, NULL) == 1 &&
            dig_len <= sizeof dig)
        {
            size_t rec_len = sizeof rec;
            pctx = EVP_PKEY_CTX_new(pkey, NULL);
            if (pctx && EVP_PKEY_verify_recover_init(pctx) == 1 &&
                EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) > 0 &&
                EVP_PKEY_verify_recover(pctx, rec, &rec_len, sig, slen) == 1 &&
                rec_len == dig_len && !memcmp(rec, dig, dig_len))
                rc = 0;
            EVP_PKEY_CTX_free(pctx);
        }
    }
    EVP_PKEY_free(pkey);
    return rc;
}

/**
 * @brief Select EVP_sha1() for hash_alg 0 and EVP_sha256() for every other
 * value, then run rsa_p1_verify().
 */
static int
cr_rsa_verify (int hash_alg, const uint8_t * der, size_t dlen, const void * msg,
               size_t n, const uint8_t * sig, size_t slen)
{
    return rsa_p1_verify(der, dlen, msg, n, sig, slen,
                         hash_alg == 0 ? EVP_sha1() : EVP_sha256());
}

/* --- Ed25519 group arithmetic ----------------------------------------------
 * Field arithmetic uses OpenSSL BIGNUMs; group elements are extended
 * twisted-Edwards quadruples with a = -1 and the complete hwcd-3 law, so one
 * routine serves addition and doubling. These routines are not constant-time.
 * Callers use public keys and a public period-derived scalar
 * (docs/torspec/spec/rend-spec/keyblinding-scheme.md#scheme). */

/**
 * @brief The ed25519 field prime p = 2^255 - 19, as the hex string cv_init
 * feeds to BN_hex2bn.
 */
#define FP_HEX                                                                 \
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"

/**
 * @brief The ed25519 group order L, as the hex string used for the torsion
 * multiply and the scalar reduce.
 */
#define FL_HEX                                                                 \
    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"

/**
 * @brief Per-operation Ed25519 constants and BIGNUM arena.
 */
struct cv_t
{
    /**
     * @brief OpenSSL bignum arena used for group-operation temporaries.
     */
    BN_CTX * ctx;

    /**
     * @brief Curve constants and ready-made field elements.
     * @par Members
     * - p: field prime 2^255 - 19; field steps reduce modulo it.
     * - d: curve constant -121665/121666 mod p.
     * - d2: 2*d mod p, used by the T1*2d*T2 addition term.
     * - one: field element 1.
     * - zero: field element 0; also the identity x and t coordinates.
     * - two: field element 2, used for the sqrt(-1) exponentiation.
     * - sqm1: sqrt(-1) mod p = 2^((p-1)/4).
     * - l: group order L; multiplication by it performs the torsion test.
     */
    BIGNUM *p, *d, *d2, *one, *zero, *two, *sqm1, *l;
};
/**
 * @brief Extended twisted-Edwards group element.
 * @par Members
 * x, y, z and t are the projective and auxiliary coordinates used by the
 * group law.
 */
struct ge_t
{
    BIGNUM *x, *y, *z, *t;
};

static void cv_free (struct cv_t * cv);
static int  ge_alloc (struct ge_t * point);
static void ge_free (struct ge_t * point);
static void ge_copy (const struct ge_t * srcg, struct ge_t * dst);
static void ge_identity (struct cv_t * cv, struct ge_t * point);
static int  ge_add (struct cv_t * cv, const struct ge_t * p,
                    const struct ge_t * q, struct ge_t * r);
static int  ge_scalarmult (struct cv_t * cv, const struct ge_t * p,
                           const BIGNUM * k, struct ge_t * r);
static int  ge_decode (struct cv_t * cv, const uint8_t in32[32],
                       struct ge_t * point);
static int  ge_encode (struct cv_t * cv, const struct ge_t * point,
                       uint8_t out32[32]);
static int  ge_is_identity (struct cv_t * cv, const struct ge_t * point,
                            int * is_id);

/**
 * @brief Build the Ed25519 constant context.
 * Initializes p, L, 0, 1, 2, d = -121665/121666 mod p, 2d and sqrt(-1).
 * @param cv Constant context (out; memset on entry, then filled; release with
 * cv_free()).
 * @return 0 when initialization completes; -1 when an allocation or checked
 * bignum operation fails. Its allocations are freed and cv is zeroed on
 * failure; the cv struct itself remains caller-owned.
 * @warning The BN_rshift() result in cv_init() is not checked.
 */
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
        BIGNUM *num = BN_new(), *den = BN_new(), *inv = BN_new(),
               *neg = BN_new();
        ok          = num && den && inv && neg;
        if (ok)
            ok = BN_set_word(num, 121665) && BN_set_word(den, 121666);
        if (ok)
            ok = BN_mod_inverse(inv, den, cv->p, cv->ctx) != NULL;
        if (ok)
            ok = BN_mod_mul(cv->d, num, inv, cv->p, cv->ctx);
        if (ok)
            ok = BN_sub(neg, cv->zero, cv->d) &&
                 BN_nnmod(cv->d, neg, cv->p, cv->ctx);
        BN_free(num);
        BN_free(den);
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

/**
 * @brief Release a constant context: every BIGNUM and the arena, then the
 * struct is zeroed.
 * @param cv The context (in/out: freed and memset; the struct itself stays
 *           the caller's).
 */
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

/**
 * @brief Allocate the four coordinates of a group element.
 * @param point Group element (out; zeroed, then filled with fresh BIGNUMs).
 * @return 1 when all four coordinates exist; 0 when at least one allocation
 * fails.
 * @note The result uses 1/0 rather than the 0/-1 convention of most functions
 * in this file. After a 0 result, call ge_free() to release any partial
 * allocations.
 */
static int
ge_alloc (struct ge_t * point)
{
    memset(point, 0, sizeof *point);
    point->x = BN_new();
    point->y = BN_new();
    point->z = BN_new();
    point->t = BN_new();
    return point->x && point->y && point->z && point->t;
}

/**
 * @brief Free a group element's coordinates and zero the struct.
 * @param point The element (in/out: freed and memset; the struct itself
 *              stays the caller's).
 */
static void
ge_free (struct ge_t * point)
{
    BN_free(point->x);
    BN_free(point->y);
    BN_free(point->z);
    BN_free(point->t);
    memset(point, 0, sizeof *point);
}

/**
 * @brief Copy one group element over another.
 * @param srcg Source element (in).
 * @param dst Destination element (out; its allocated coordinates are
 * overwritten).
 * @note BN_copy() failures are not reported; both elements must have valid
 * allocated coordinates.
 */
static void
ge_copy (const struct ge_t * srcg, struct ge_t * dst)
{
    BN_copy(dst->x, srcg->x);
    BN_copy(dst->y, srcg->y);
    BN_copy(dst->z, srcg->z);
    BN_copy(dst->t, srcg->t);
}

/**
 * @brief Set a group element to the identity (x, y, z, t) = (0, 1, 1, 0).
 * @param cv Constant context (in; supplies 0 and 1).
 * @param point Group element (out; coordinates overwritten).
 */
static void
ge_identity (struct cv_t * cv, struct ge_t * point)
{
    BN_copy(point->x, cv->zero);
    BN_copy(point->y, cv->one);
    BN_copy(point->z, cv->one);
    BN_copy(point->t, cv->zero);
}

/**
 * @brief Extended twisted-Edwards addition (a = -1, complete hwcd-3 law).
 * One routine serves addition and doubling.
 * @param cv Constant context (in).
 * @param p Left addend (in).
 * @param q Right addend (in; passing p again performs doubling).
 * @param r Result (out; coordinates are written progressively and can be
 * partially updated on failure).
 * @return 0 when r holds p+q; -1 when a temporary cannot be allocated or a
 * bignum step fails.
 */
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

/**
 * @brief Double-and-add scalar multiplication over the low 256 bits of k.
 * @param cv Constant context (in).
 * @param p Point to multiply (in).
 * @param k Scalar (in; read least-significant bit first).
 * @param r Result (out; copied only after the loop succeeds).
 * @return 0 when r = k*p; -1 when a doubling or addition fails, leaving r
 * untouched. Coordinate-copy failures in ge_copy() are not separately
 * reported.
 */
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
    /* The bail flag stops the counted loop after a failed group operation. */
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

/**
 * @brief Decode a 32-byte Ed25519 point.
 * The y coordinate is little-endian and bit 255 carries the sign of x.
 * @param cv Constant context (in).
 * @param in32 Encoded point (in; 32 bytes).
 * @param point Decoded element (out; extended coordinates can be partially
 * written on failure).
 * @return 0 when the point is decoded and on the curve; -1 for allocation or
 * bignum failure, no square root above y (not on the curve), a zero
 * d*y^2 + 1 denominator, or x == 0 with the sign bit set (non-canonical).
 */
static int
ge_decode (struct cv_t * cv, const uint8_t in32[32], struct ge_t * point)
{
    int      ok = -1, bad = 0;
    uint8_t  le[32];
    unsigned sign = 0;
    BIGNUM * y = BN_new(), *y2 = BN_new(), *u = BN_new(), *v = BN_new(),
           *x   = BN_new();
    BIGNUM *chk = BN_new(), *vinv = BN_new(), *e = BN_new(), *negu = BN_new();
    do
    {
        if (!y || !y2 || !u || !v || !x || !chk || !vinv || !e || !negu)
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
        if (!BN_mod_inverse(vinv, v, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(x, u, vinv, cv->p, cv->ctx))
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
        if (!BN_copy(point->x, x))
            break;
        if (!BN_copy(point->y, y))
            break;
        if (!BN_copy(point->z, cv->one))
            break;
        if (!BN_mod_mul(point->t, x, y, cv->p, cv->ctx))
            break;
        ok = 0;
    } while (0);
    BN_free(y);
    BN_free(y2);
    BN_free(u);
    BN_free(v);
    BN_free(x);
    BN_free(chk);
    BN_free(vinv);
    BN_free(e);
    BN_free(negu);
    return ok;
}

/**
 * @brief Encode a group element in its 32-byte wire form.
 * The affine y coordinate is little-endian and bit 255 carries x parity.
 * @param cv Constant context (in).
 * @param point Group element (in).
 * @param out32 Wire destination (out; 32 bytes on success).
 * @return 0 when encoded; -1 for allocation/bignum failure or z == 0 (no
 * affine form). out32 is written only on success.
 */
static int
ge_encode (struct cv_t * cv, const struct ge_t * point, uint8_t out32[32])
{
    int     ok = -1;
    BIGNUM *zi = BN_new(), *x = BN_new(), *y = BN_new();
    uint8_t le[32];
    do
    {
        if (!zi || !x || !y)
            break;
        if (BN_is_zero(point->z))
            break;
        if (!BN_mod_inverse(zi, point->z, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(x, point->x, zi, cv->p, cv->ctx))
            break;
        if (!BN_mod_mul(y, point->y, zi, cv->p, cv->ctx))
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

/**
 * @brief Decide whether a group element is the identity, comparing its affine
 * coordinates.
 * @param cv The constant context (in).
 * @param point The element (in).
 * @param is_id Verdict (out: 1 identity, 0 not; pre-set to 0 before the test
 *              runs).
 * @return 0 verdict written; -1 the temporaries could not be made or a
 * bignum step failed.
 */
static int
ge_is_identity (struct cv_t * cv, const struct ge_t * point, int * is_id)
{
    int     ok = -1;
    BIGNUM *zi = BN_new(), *x = BN_new(), *y = BN_new();
    *is_id = 0;
    do
    {
        if (!zi || !x || !y)
            break;
        if (!BN_is_zero(point->z))
        {
            if (!BN_mod_inverse(zi, point->z, cv->p, cv->ctx))
                break;
            if (!BN_mod_mul(x, point->x, zi, cv->p, cv->ctx))
                break;
            if (!BN_mod_mul(y, point->y, zi, cv->p, cv->ctx))
                break;
        }
        else
        {
            if (!BN_copy(x, point->x) || !BN_copy(y, point->y))
                break;
        }
        *is_id = BN_is_zero(x) && BN_is_one(y);
        ok     = 0;
    } while (0);
    BN_free(zi);
    BN_free(x);
    BN_free(y);
    return ok;
}

/**
 * @brief Multiply the decoded key by the group order L and test whether the
 * result is the identity (the torsion check).
 * @note The caller accepts only 1 as torsion-free; both 0 and -1 are rejected.
 */
static int
cr_ed_no_torsion (const uint8_t pubkey[32])
{
    int         torsion_free = -1, is_id = 0;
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
         * (docs/torspec/spec/rend-spec/deriving-keys.md) */
        if (ge_scalarmult(&cv, &p, cv.l, &q))
            break;
        if (ge_is_identity(&cv, &q, &is_id))
            break;
        torsion_free = is_id ? 1 : 0;
    } while (0);
    ge_free(&p);
    ge_free(&q);
    cv_free(&cv);
    return torsion_free;
}

/**
 * @brief Decode pub, multiply by the caller-clamped little-endian scalar with
 * ge_scalarmult(), and re-encode the result as A' = k*A.
 */
static int
cr_ed_blind (const uint8_t pub[32], const uint8_t * scalar, size_t slen,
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
        memcpy(le, scalar, 32);
        if (!BN_lebin2bn(le, 32, k))
            break;
        if (ge_decode(&cv, pub, &p))
            break; /* not a curve point */
        if (ge_scalarmult(&cv, &p, k, &q))
            break; /* A' = hA (keyblinding-scheme.md) */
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

/**
 * @brief The crypto bundle this backend publishes: every tormin_crypto
 * member wired to the cr_ statics above, in declaration order.
 */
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
