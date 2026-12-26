/**
 * @file
 * @brief Cryptographic primitive and consistency tests.
 *
 * Published vectors are used for hashes, HMAC, HKDF and the X25519 public-key
 * vector. Other cases check fresh-key round trips, tamper rejection, chunked
 * AES-CTR consistency and RSA verification. References:
 * docs/torspec/spec/tor-spec/preliminaries.md#hash and
 * docs/torspec/spec/tor-spec/preliminaries.md#ciphers. Not every case compares
 * against an independent vector.
 */
#include "../test.h"
#include "../support/rsa_der.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/util.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
#include <openssl/core_names.h>

/**
 * @brief Decode hexadecimal digit pairs into out, up to cap bytes.
 *
 * The input is expected to contain valid, even-length hexadecimal text. The
 * helper truncates to cap bytes and does not report malformed input.
 */
static void
unhex (const char * hex, uint8_t * out, size_t cap)
{
    size_t n = strlen(hex) / 2;
    if (n > cap)
        n = cap;
    for (size_t i = 0; i < n; i++)
    {
        int hi = 0, lo = 0;
        const char *p = hex + 2 * i;
        if (*p >= '0' && *p <= '9')
            hi = *p - '0';
        else if (*p >= 'a' && *p <= 'f')
            hi = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F')
            hi = *p - 'A' + 10;
        p++;
        if (*p >= '0' && *p <= '9')
            lo = *p - '0';
        else if (*p >= 'a' && *p <= 'f')
            lo = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F')
            lo = *p - 'A' + 10;
        out[i] = (uint8_t) ((hi << 4) | lo);
    }
}

/**
 * @brief Check SHA-1, SHA-256 and SHA3-256 of "abc" against published vectors.
 *
 * The expected digests are the standard values for the 3-byte message.
 * Normative: docs/torspec/spec/tor-spec/preliminaries.md#hash.
 */
static void
t_hashes (void)
{
    /* The hash wrappers must reproduce the published FIPS vectors. SHA-1 is
     * used for legacy identity and digest operations, SHA-256 for TLS
     * certificate binding, and SHA3-256 for the modern ntor-v3 construction.
     * Normative: https://spec.torproject.org/tor-spec/preliminaries.md#hash.
     * A wrong digest invalidates the dependent certificate or handshake check.
     */
    SCENARIO("the SHA-1, SHA-256 and SHA3-256 wrappers reproduce the published "
             "NIST vectors");
    uint8_t got[64], want[20];
    char *  hex;
    GIVEN("the 3-byte message \"abc\" and the expected SHA-1 digest")
    {
        unhex("a9993e364706816aba3e25717850c26c9cd0d89d", want, 20);
    }

    WHEN("SHA-1 is computed over the message") { tm_sha1("abc", 3, got); }

    THEN("the SHA-1 digest equals the NIST vector") { T_EQBIN(got, want, 20); }

    WHEN("SHA-256 is computed over the message") { tm_sha256("abc", 3, got); }

    THEN("the SHA-256 digest equals the NIST vector")
    {
        hex = tm_hex_enc(got, 32);
        T_EQSTR(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        free(hex);
    }

    WHEN("SHA3-256 is computed over the message")
    {
        tm_sha3_256("abc", 3, got);
    }

    THEN("the SHA3-256 digest equals the NIST vector")
    {
        hex = tm_hex_enc(got, 32);
        T_EQSTR(
            hex,
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        free(hex);
    }
}

/**
 * @brief Check HMAC-SHA256 against RFC 4231 case 2.
 *
 * The key "Jefe" and 28-byte message produce the published tag. This checks the
 * primitive used by ntor's HMAC-based construction, not the complete ntor KDF.
 */
static void
t_hmac (void)
{
    /* ntor uses HMAC-SHA256 for KEY_SEED, verify and MAC operations. This
     * vector checks RFC 4231 case 2 (key "Jefe", 28-byte message). Normative:
     * RFC 4231. A one-bit-off tag makes both sides derive disjoint keys. */
    SCENARIO("the HMAC-SHA256 primitive reproduces RFC 4231 test case 2");
    uint8_t got[32];
    char *  hex;

    GIVEN("the RFC 4231 case-2 key \"Jefe\" and its 28-byte message")
    {
        /* both literals are passed directly to the computation below */
    }

    WHEN("HMAC-SHA256 is computed over them")
    {
        tm_hmac_sha256((const uint8_t *) "Jefe", 4,
                       "what do ya want for nothing?", 28, got);
    }

    THEN("the tag equals the RFC 4231 value")
    {
        hex = tm_hex_enc(got, 32);
        T_EQSTR(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        free(hex);
    }
}

/**
 * @brief Check HKDF-SHA256 Expand against RFC 5869 A.1 case 1.
 *
 * OpenSSL extracts the PRK from the RFC inputs, and tm_kdf_rfc5869() expands it
 * with the RFC info value to 42 bytes. The expected OKM is compared; the ntor
 * 92-byte partition is not exercised. Normative:
 * docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869.
 */
static void
t_kdf (void)
{
    /* The helper performs HKDF-Expand-SHA256. This scenario checks 42 output
     * bytes from an OpenSSL-extracted PRK, not ntor's full 92-byte expansion.
     * Normative:
     * https://spec.torproject.org/tor-spec/setting-circuit-keys.md#kdf-rfc5869:
     * a divergent Expand means keys that never match the relay's. */
    SCENARIO("our HKDF-SHA256 Expand reproduces the RFC 5869 vector from an "
             "OpenSSL-extracted PRK");
    uint8_t ikm[22],
        salt[13] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
        info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    uint8_t       prk[32];
    size_t        prkl = 32;
    uint8_t       okm[42];
    EVP_KDF *     kdf = NULL;
    EVP_KDF_CTX * kc  = NULL;
    OSSL_PARAM    params[6];
    char *        hex;

    GIVEN("the RFC 5869 A.1 case-1 inputs, with OpenSSL having extracted the "
          "PRK in EXTRACT_ONLY mode")
    {
        for (int i = 0; i < 22; i++)
            ikm[i] = 0x0b;
        /* extract the PRK via OpenSSL */
        kdf                    = EVP_KDF_fetch(NULL, "HKDF", NULL);
        kc                     = EVP_KDF_CTX_new(kdf);
        EVP_PKEY * unused_pkey = NULL;
        (void) unused_pkey;
        int    mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
        size_t zero = 0;
        params[0]   = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
        params[1]   = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                                       (char *) "SHA256", 0);
        params[2] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, 22);
        params[3] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, 13);
        params[4] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, NULL, zero);
        params[5] = OSSL_PARAM_construct_end();
        T_CHECK(EVP_KDF_derive(kc, prk, prkl, params) > 0);
    }

    WHEN("our Expand derives 42 output bytes from that PRK and the fixed INFO")
    {
        T_CHECK(tm_kdf_rfc5869(prk, 32, info, 10, okm, 42) == 0);
    }

    THEN("the derived bytes equal the RFC 5869 output keying material vector")
    {
        hex = tm_hex_enc(okm, 42);
        T_EQSTR(hex,
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc"
                "4c5bf34007208d5b887185865");
        free(hex);
        EVP_KDF_CTX_free(kc);
        EVP_KDF_free(kdf);
    }
}

/**
 * @brief Check X25519 public-key derivation and Diffie-Hellman agreement.
 *
 * The RFC 7748 section 6.1 Alice private/basepoint vector must produce her
 * published public key. Fresh key pairs must also produce the same shared
 * secret in both orders.
 */
static void
t_x25519 (void)
{
    /* The X25519 wrapper must reproduce the RFC 7748 6.1 Alice public-key
     * vector; fresh key pairs check shared-secret agreement used by ntor.
     * Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor (RFC
     * 7748 5.1/6.1): a broken scalarmult completes handshakes with divergent
     * keys. */
    SCENARIO("X25519 scalarmult hits the RFC 7748 vector and both directions "
             "of a fresh pair agree");
    uint8_t apriv[32], apub[32], base[32] = {9}, out[32];
    uint8_t p1[32], pub1[32], p2[32], pub2[32], s1[32], s2[32];
    GIVEN("Alice's RFC 7748 private key and expected public key")
    {
        unhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            apriv, 32);
        unhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            apub, 32);
    }

    WHEN("Alice's public key is computed as scalarmult(priv, basepoint)")
    {
        T_CHECK(tm_x25519_scalarmult(out, apriv, base) == 0);
    }

    THEN("the result equals the RFC 7748 vector") { T_EQBIN(out, apub, 32); }

    WHEN("two fresh keypairs are combined in both orders")
    {
        T_CHECK(tm_x25519_keygen(p1, pub1) == 0 &&
                tm_x25519_keygen(p2, pub2) == 0);
        T_CHECK(tm_x25519_scalarmult(s1, p1, pub2) == 0);
        T_CHECK(tm_x25519_scalarmult(s2, p2, pub1) == 0);
    }

    THEN("both shared secrets agree") { T_EQBIN(s1, s2, 32); }
}

/**
 * @brief Check AES-128-CTR counter continuity and round-trip decryption.
 *
 * Two 16-byte chunks on one context must equal one 32-byte call, and a fresh
 * context must decrypt the result. The plaintext is generated for this test;
 * no NIST ciphertext vector is compared.
 */
static void
t_aesctr (void)
{
    /* Circuit streams use AES-128-CTR with a free-running counter: chunked
     * and one-shot encryption in one context must agree, and a fresh context
     * must undo them. Normative:
     * https://spec.torproject.org/tor-spec/setting-circuit-keys.md (stream
     * ciphers; preliminaries.md#ciphers): resetting the counter between cells
     * would garble later cells (ADR-007). */
    SCENARIO("one AES-128-CTR context advances its counter across calls so "
             "chunked and one-shot output agree");
    uint8_t  key[16], blk[32];
    uint8_t  c1[16], c2[16], whole[32], joined[32], back[32];
    tm_aes * aes;
    GIVEN("the NIST SP 800-38A key and a 32-byte plaintext")
    {
        unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
        for (int i = 0; i < 32; i++)
            blk[i] = (uint8_t) (i * 7 + 1);
    }

    WHEN("two 16-byte chunks are encrypted on one counter")
    {
        aes = tm_aes_ctr_new(key);
        T_CHECK(aes && tm_aes_ctr_crypt(aes, blk, 16, c1) == 0 &&
                tm_aes_ctr_crypt(aes, blk + 16, 16, c2) == 0);
        tm_aes_ctr_free(aes);
    }

    WHEN("the whole block is encrypted in a single call")
    {
        /* one shot */
        aes = tm_aes_ctr_new(key);
        T_CHECK(tm_aes_ctr_crypt(aes, blk, 32, whole) == 0);
        tm_aes_ctr_free(aes);
    }

    THEN("both ciphertexts agree, so the counter continued seamlessly")
    {
        memcpy(joined, c1, 16);
        memcpy(joined + 16, c2, 16);
        T_EQBIN(whole, joined, 32);
    }

    WHEN("the ciphertext is decrypted from a fresh context")
    {
        /* round trip */
        aes = tm_aes_ctr_new(key);
        tm_aes_ctr_crypt(aes, whole, 32, back);
        tm_aes_ctr_free(aes);
    }

    THEN("the round trip returns the original plaintext")
    {
        T_EQBIN(back, blk, 32);
    }
}

/**
 * @brief Check Ed25519 signing and signature tamper rejection.
 *
 * A signature over the 2-byte message "oi" verifies with the fresh public key;
 * flipping one signature bit makes verification fail.
 */
static void
t_ed25519 (void)
{
    /* Ed25519 signs Tor Ed25519 certificates and CERTS chains. This scenario
     * checks signing and tamper rejection with a fresh key pair; ntor-v3 itself
     * uses the SHA3-based handshake construction. The certificate and handshake
     * references provide context; this case directly tests only Ed25519.
     * Normative: https://spec.torproject.org/cert-spec.html#signed-with-ed25519
     * and docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3. A
     * verifier that accepts tampering authenticates impostors. */
    SCENARIO("an Ed25519 signature verifies for its message and a "
             "one-bit-tampered signature is rejected");
    uint8_t seed[32], pub[32], sig[64];
    GIVEN("a freshly generated Ed25519 key pair")
    {
        T_CHECK(tm_ed25519_keygen(seed, pub) == 0);
    }

    WHEN("a 2-byte message is signed")
    {
        T_CHECK(tm_ed25519_sign(seed, pub, "oi", 2, sig) == 0);
    }

    THEN("verification accepts the signature")
    {
        T_CHECK(tm_ed25519_verify(pub, "oi", 2, sig) == 0);
    }

    WHEN("the signature is tampered with") { sig[0] ^= 1; }

    THEN("verification rejects it")
    {
        T_CHECK(tm_ed25519_verify(pub, "oi", 2, sig) != 0);
    }
}

/**
 * @brief Check RSA PKCS#1-SHA1 verification and DER digest success.
 *
 * An EVP SHA-1 PKCS#1 signature over the message "test document" is verified
 * using a PKCS#1 RSAPublicKey DER key. A tampered signature is rejected, and
 * tm_sha1_der_rsa() returns 0; the fingerprint bytes are not compared. That
 * fingerprint is the SHA-1 identity digest used in consensus r-lines.
 * Normative: docs/torspec/spec/tor-spec/preliminaries.md#rsa-digest and
 * ADR-004.
 */
static void
t_rsa (void)
{
    /* Directory signatures use RSA PKCS#1 with the algorithm named by the
     * signature row; this scenario exercises SHA-1. The public key is PKCS#1
     * DER, and SHA-1(DER) is the legacy identity digest (ADR-004). Normative:
     * https://spec.torproject.org/dir-spec/consensus-formats.md#section:signature
     * and tor-spec/preliminaries.md#rsa-digest. */
    SCENARIO("the RSA PKCS#1 SHA-1 verifier accepts consensus-style signatures "
             "over the RSAPublicKey DER and rejects tampered ones");
    EVP_PKEY_CTX *  kc   = NULL;
    EVP_PKEY *      pkey = NULL;
    EVP_MD_CTX *    mdctx;
    unsigned char   der[1024];
    int             dl  = 0;
    unsigned char   sig[512];
    size_t          sl  = sizeof sig;
    const char *    msg = "test document";
    uint8_t         fingerprint[20];
    GIVEN("a freshly generated 2048-bit RSA identity key")
    {
        kc = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
        T_CHECK(kc && EVP_PKEY_keygen_init(kc) > 0 &&
                EVP_PKEY_CTX_set_rsa_keygen_bits(kc, 2048) > 0 &&
                EVP_PKEY_keygen(kc, &pkey) > 0);
        EVP_PKEY_CTX_free(kc);
    }

    WHEN("the message is signed with SHA-1 via EVP")
    {
        mdctx = EVP_MD_CTX_new();
        EVP_DigestSignInit(mdctx, NULL, EVP_sha1(), NULL, pkey);
        T_CHECK(EVP_DigestSign(mdctx, sig, &sl, (const unsigned char *) msg,
                               strlen(msg)) == 1);
        EVP_MD_CTX_free(mdctx);
    }

    THEN("our verifier accepts it over the PKCS#1 RSAPublicKey DER used by "
         "dir-key-certificates")
    {
        /* export DER PKCS#1 RSAPublicKey (the dir-key-certificates format) */
        dl = tormin_rsa_public_key_der(pkey, der, sizeof der);
        T_CHECK(dl > 0);
        T_CHECK(tm_rsa_p1_sha1_verify(der, (size_t) dl, msg, strlen(msg), sig,
                                      sl) == 0);
    }

    WHEN("the signature is tampered with") { sig[5] ^= 1; }

    THEN("our verifier rejects it")
    {
        T_CHECK(tm_rsa_p1_sha1_verify(der, (size_t) dl, msg, strlen(msg), sig,
                                      sl) != 0);
    }

    AND("SHA1(DER) still computes the digest used for fingerprints")
    {
        T_CHECK(tm_sha1_der_rsa(der, (size_t) dl, fingerprint) == 0);
    }
    EVP_PKEY_free(pkey);
}

/**
 * @brief Run the primitive scenarios in order.
 *
 * The scenarios cover hashes, HMAC, HKDF, X25519, AES-CTR, Ed25519 and RSA.
 */
static void
tm_tests_run (void)
{
    t_hashes();
    t_hmac();
    t_kdf();
    t_x25519();
    t_aesctr();
    t_ed25519();
    t_rsa();
}
T_MAIN()
