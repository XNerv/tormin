/**
 * @file
 * @brief Reference crypto backend: the tormin_crypto table over OpenSSL 3.x
 * EVP.
 * Implements the interface declared in include/tormin/tormin.h; the primitives
 * mirror sources/tormin/protocol/tor-spec/crypto.h. The Ed25519 group
 * arithmetic (torsion check and key-blinding scalar multiplication) moved here
 * from rend-spec/rend.c, where it ran on raw BIGNUMs.
 * Within the library, only this file and backends/tls/openssl.c link against
 * OpenSSL (ADR-013); other library modules reach crypto through the table at
 * the bottom of this file. The standalone tools may use OpenSSL directly.
 * Success is 0 or a non-NULL handle as documented for each member; failure is
 * -1 or NULL. The CSPRNG is fail-stop and aborts instead of returning weak
 * bytes. The group routines are not constant-time; current callers use public
 * keys and a public period-derived scalar, but they must not be reused for
 * secret-dependent multiplication without a constant-time implementation.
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
 * @brief Fill dst with n bytes from the OpenSSL CSPRNG, retrying once.
 * @param dst Destination (out: n bytes).
 * @param n Byte count (in).
 * @warning Fail-stop contract: a second RAND_bytes failure calls abort();
 * there is no fallback path and no weak material is returned to the caller.
 * @note Protocol randomness must come from a CSPRNG
 * (docs/torspec/spec/tor-spec/preliminaries.md); this is the table
 * member rand.
 */
static void
cr_rand (void * dst, size_t n)
{
    /* docs/torspec/spec/tor-spec/preliminaries.md#ciphers: protocol
     * randomness MUST come from a CSPRNG; the interface contract is fail-stop,
     * with no fallback path. */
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
 * @brief Hash msg with SHA-1 into a 20-byte digest.
 * @warning SHA-1 is collision-broken: call it only where the Tor spec mandates
 * it (the table member sha1 carries the same warning).
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param out Destination (out: 20 bytes).
 * @return 0 digest written; -1 the digest failed or wrote another length.
 */
static int
cr_sha1 (const void * msg, size_t n, uint8_t out[20])
{
    return digest_one(EVP_sha1(), msg, n, out, 20);
}

/**
 * @brief Hash msg with SHA-256 into a 32-byte digest.
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param out Destination (out: 32 bytes).
 * @return 0 digest written; -1 the digest failed or wrote another length.
 */
static int
cr_sha256 (const void * msg, size_t n, uint8_t out[32])
{
    return digest_one(EVP_sha256(), msg, n, out, 32);
}

/**
 * @brief Hash msg with SHA3-256 into a 32-byte digest.
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param out Destination (out: 32 bytes).
 * @return 0 digest written; -1 the digest failed or wrote another length.
 */
static int
cr_sha3_256 (const void * msg, size_t n, uint8_t out[32])
{
    return digest_one(EVP_sha3_256(), msg, n, out, 32);
}

/**
 * @brief SHAKE256 extendable output: squeeze outlen bytes of msg into out.
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param out Destination (out: outlen bytes).
 * @param outlen Destination size (in) - the XOF length, not a capacity guess.
 * @return 0 output written; -1 the context, the update or the XOF squeeze
 * failed.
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
 * @brief Start an incremental digest and allocate its md_h handle.
 * @param algo Digest selector (in): TORMIN_HASH_SHA1 (0) selects SHA-1 with a
 * 20-byte output; other values select SHA3-256 with a 32-byte output.
 * @return Non-NULL digest handle on success; NULL when the handle, EVP context
 * or initialization fails. A successful handle is released by cr_md_free().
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
 * @brief Append msg to the running digest.
 * @param mdh The digest context (in/out: advanced by this call; NULL is not
 *            checked when n is nonzero).
 * @param msg Message (in: n bytes; not read when n is 0).
 * @param n Its size (in).
 * @return 0 the bytes were appended, or n was 0 and the context was left
 * alone; -1 EVP_DigestUpdate failed.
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
 * @brief Finalize the digest into out; the run ends here, but the handle
 * survives until cr_md_free().
 * @param mdh Valid digest context (in/out: finalized, not released; do not
 * start another run with it).
 * @param out Destination (out: 20 or 32 bytes, per the algo given to
 *            cr_md_new).
 * @param cap Its size (in): must be at least the digest length.
 * @return 0 digest written; -1 cap is shorter than the digest, or the
 * finalize failed or wrote another length.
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
static void * cr_md_clone (const void * mdh);
static void   cr_md_free (void * mdh);

/**
 * @brief Read the running digest without ending it: finalize a private clone,
 * then drop it.
 * @param mdh The digest context (in: left exactly as it was, so further
 *            cr_md_update calls keep extending the same run).
 * @param out Destination (out: 20 or 32 bytes, per the algo given to
 *            cr_md_new).
 * @param cap Its size (in): must be at least the digest length.
 * @return 0 digest written; -1 the clone could not be made, or the finalize
 * failed (cap too short included).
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
 * @brief Copy a live digest context so a caller can finalize the copy.
 * @param mdh Context to copy (in; left unchanged).
 * @return Non-NULL independent clone on success; NULL when the handle, its EVP
 * context or EVP_MD_CTX_copy_ex() fails. Release a clone with cr_md_free().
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
 * @brief Release a digest context made by cr_md_new.
 * @param mdh The context (in; may be NULL, and is unusable afterwards).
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
 * @brief HMAC-SHA256 over msg with key, straight into out.
 * @param key Key (in: klen bytes).
 * @param klen Key size (in).
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param out Destination (out: 32 bytes).
 * @return 0 tag written; -1 HMAC failed or wrote a length other than 32.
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
 * @brief HKDF-SHA256 Expand step (RFC 5869) through the OpenSSL HKDF KDF.
 * @param prk Pseudorandom key (in: plen bytes) - the Extract output, which the
 *            CALLER must have computed, typically with cr_hmac_sha256.
 * @param plen Its size (in).
 * @param info Context string (in: ilen bytes).
 * @param ilen Its size (in).
 * @param out Expanded key material (out: outlen bytes).
 * @param outlen Its size (in).
 * @return 0 key material written; -1 the HKDF KDF could not be fetched, its
 * context made, or EVP_KDF_derive failed.
 * @note Only Expand runs: the mode is fixed to EVP_KDF_HKDF_MODE_EXPAND_ONLY
 * and the digest to SHA256, so this member never extracts.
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
 * @brief Open a rolling AES-CTR keystream from a zero counter block.
 * @param key Key bytes (in; 16 bytes for AES-128 or 32 bytes for AES-256).
 * @param keylen Key size in bytes (in): 16 selects AES-128-CTR and 32 selects
 * AES-256-CTR. The implementation selects AES-128 for other values, but
 * callers must use the interface's 16- or 32-byte forms.
 * The counter continues across cr_aes_crypt() calls; do not reuse one handle
 * for independent streams.
 * @return Non-NULL AES-CTR stream handle on success; NULL when the wrapper,
 * EVP context or initialization fails.
 */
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

/**
 * @brief XOR n bytes of in through the keystream into out, advancing the
 * counter.
 * @param aes The stream (in/out: its counter advances by these n bytes).
 * @param in Input (in: n bytes).
 * @param n Count (in).
 * @param out Destination (out: n bytes).
 * @return 0 n bytes written; -1 EVP_EncryptUpdate failed or produced another
 * count.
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
 * @brief Release a cipher stream made by cr_aes_new.
 * @param aes The stream (in; may be NULL, and is unusable afterwards).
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
 * @brief One-shot AES-256-CTR with an explicit counter block: the STREAM(iv,
 * k) XOR of the descriptor encryption.
 * @param key Key (in: 32 bytes).
 * @param iv Counter block (in: 16 bytes).
 * @param out Destination (out: n bytes).
 * @param in Input (in: n bytes).
 * @param n Count (in).
 * @return 0 n bytes written; -1 the context, the init, the update or the
 * final failed, or the lengths came out different from n.
 */
static int
cr_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16], uint8_t * out,
                  const uint8_t * in, size_t n)
{
    /* STREAM(iv, k) XOR of [HS-DESC-ENCRYPTION-KEYS], hsdesc-encrypt.md */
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
 * @brief Generate an X25519 key pair through OpenSSL.
 * @param priv Private key destination (out; 32 bytes on success).
 * @param pub Public key destination (out; 32 bytes on success).
 * @return 0 when both raw-key exports report 32-byte keys; -1 on context or
 * key-generation failure, or when either export fails or returns another
 * length. Context/key-generation failure leaves both buffers untouched; an
 * export or length failure zeroes each non-NULL buffer.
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
 * @brief Compute the X25519 shared secret out = priv * pub.
 * @param out Shared-secret destination (out; 32 bytes on success).
 * @param priv Private key (in; 32 bytes).
 * @param pub Peer public key (in; 32 bytes).
 * @return 0 when the secret is written; -1 when key/context setup or the derive
 * fails. The output is undefined after failure.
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
 * @brief Generate an Ed25519 key pair and return both raw halves.
 * @param seed Seed destination (out; expected 32-byte raw private key).
 * @param pub Public-key destination (out; expected 32-byte public key).
 * @return 0 when both raw-key export calls report success; -1 on context,
 * key-generation or export failure. Unlike cr_x25519_keygen(), failure does
 * not scrub the buffers, and a partial export can leave partial output. The
 * implementation does not explicitly check the two returned lengths.
 * @note cr_ed25519_sign() reads the seed, not pub; retain both for the
 * interface.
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
 * @brief Ed25519-sign msg with the seed; pub is accepted for interface
 * symmetry only.
 * @param seed Seed (in: 32 bytes - the only key material this build reads).
 * @param pub Public key (in: unused, matching the table member).
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param sig Signature (out: 64 bytes).
 * @return 0 signature written; -1 the key, the context or the sign failed,
 * or the signature came out a different length.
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
 * @brief Ed25519-verify sig over msg under pub.
 * @param pub Public key (in: 32 bytes).
 * @param msg Message (in: n bytes).
 * @param n Its size (in).
 * @param sig Signature (in: 64 bytes).
 * @return 0 valid; -1 rejected, malformed, or the key or context could not
 * be made.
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
    const uint8_t * cursor = pub_der;
    RSA *           rsa    = d2i_RSAPublicKey(NULL, &cursor, (long) dlen);
    if (!rsa)
        return -1;
    EVP_PKEY * pkey = EVP_PKEY_new();
    if (!pkey || EVP_PKEY_assign_RSA(pkey, rsa) != 1)
    {
        if (pkey)
            EVP_PKEY_free(pkey);
        RSA_free(rsa);
        return -1;
    }
    EVP_MD_CTX * ctx = EVP_MD_CTX_new();
    int          rc  = -1;
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey) == 1)
    {
        if (EVP_DigestVerify(ctx, sig, slen, msg, n) == 1)
            rc = 0; /* PKCS1-v1_5 + DigestInfo */
    }
    if (ctx)
        EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey); /* pkey owns rsa after EVP_PKEY_assign_RSA() */
    if (rc == 0)
        return 0;
    /* Tor legacy scheme: PKCS1 type-1 over the RAW digest (no ASN.1
       DigestInfo). Authorities sign that way (tor-gencert uses
       RSA_private_encrypt over the bare digest).
       docs/torspec/spec/dir-spec/netdoc.md#signing */
    cursor = pub_der;
    rsa    = d2i_RSAPublicKey(NULL, &cursor, (long) dlen);
    if (!rsa)
        return -1;
    uint8_t  dig[64], rec[1024]; /* rec holds moduli up to 8192 bits */
    unsigned dig_len = 0;
    if (EVP_Digest(msg, n, dig, &dig_len, md, NULL) == 1 &&
        dig_len <= sizeof dig)
    {
        int written =
            RSA_public_decrypt((int) slen, sig, rec, rsa, RSA_PKCS1_PADDING);
        if (written == (int) dig_len && !memcmp(rec, dig, dig_len))
            rc = 0;
    }
    RSA_free(rsa);
    return rc;
}

/**
 * @brief Select the RSA verification digest and call rsa_p1_verify().
 * @param hash_alg Digest selector (in): TORMIN_HASH_SHA1 (0) selects SHA-1;
 * other values select SHA-256 (the public interface uses TORMIN_HASH_SHA256).
 * @param der DER RSAPublicKey (in: dlen bytes).
 * @param dlen Its size (in).
 * @param msg Signed message (in: n bytes).
 * @param n Its size (in).
 * @param sig Signature (in: slen bytes).
 * @param slen Its size (in).
 * @return 0 valid; -1 rejected or malformed.
 */
static int
cr_rsa_verify (int hash_alg, const uint8_t * der, size_t dlen, const void * msg,
               size_t n, const uint8_t * sig, size_t slen)
{
    return rsa_p1_verify(der, dlen, msg, n, sig, slen,
                         hash_alg == 0 ? EVP_sha1() : EVP_sha256());
}

/* --- Ed25519 group arithmetic moved from rend-spec/rend.c ------------------
 * Field arithmetic uses OpenSSL BIGNUMs; group elements are extended
 * twisted-Edwards quadruples with a = -1 and the complete hwcd-3 law, so one
 * routine serves addition and doubling. These routines are not constant-time.
 * Current callers use public keys and a public period-derived scalar
 * (docs/torspec/spec/rend-spec/keyblinding-scheme.md,84). */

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
 * @brief Torsion-free check for an onion-service key: multiply by the group
 * order L and test for the identity.
 * @param pubkey Ed25519 public key (in: 32 bytes).
 * @return 1 torsion-free; 0 the point carries torsion; -1 the encoding did not
 * decode or a group step failed.
 * @note The caller accepts only 1 as torsion-free;
 * sources/tormin/protocol/rend-spec/rend.c rejects both 0 and -1.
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
 * @brief Blind an Ed25519 key: A' = k*A, re-encoded for the wire.
 * @param pub Base point (in; 32 bytes).
 * @param scalar Blinding scalar (in; 32 little-endian bytes, clamped by the
 * caller).
 * @param slen Scalar size (in; ignored because exactly 32 bytes are always
 * read from scalar).
 * @param out Blinded-key destination (out; 32 bytes on success).
 * @return 0 when the blinded key is written; -1 for context/allocation
 * failure, an undecodable point, or a failed group/encode step.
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
