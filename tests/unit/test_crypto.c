#include "test.h"
#include "tormin/crypto.h"
#include "tormin/util.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
#include <openssl/core_names.h>

static void unhex(const char *h, uint8_t *out, size_t cap) {
    size_t n = strlen(h) / 2; if (n > cap) n = cap;
    for (size_t i = 0; i < n; i++) {
        int a, b; sscanf(h + 2*i, "%1x%1x", &a, &b); out[i] = (uint8_t)((a << 4) | b);
    }
}

static void t_hashes(void) {
    T_CASE("SHA vetores NIST");
    uint8_t o[64], e[20];
    unhex("a9993e364706816aba3e25717850c26c9cd0d89d", e, 20);
    tm_sha1("abc", 3, o);
    T_EQBIN(o, e, 20);
    tm_sha256("abc", 3, o);
    char *h = tm_hex_enc(o, 32);
    T_EQSTR(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    free(h);
    tm_sha3_256("abc", 3, o);
    h = tm_hex_enc(o, 32);
    T_EQSTR(h, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    free(h);
}

static void t_hmac(void) {
    T_CASE("HMAC-SHA256 RFC 4231 KAT #2");
    uint8_t o[32];
    tm_hmac_sha256((const uint8_t *)"Jefe", 4,
                   "what do ya want for nothing?", 28, o);
    char *h = tm_hex_enc(o, 32);
    T_EQSTR(h, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    free(h);
}

static void t_kdf(void) {
    T_CASE("KDF-RFC5869 (HKDF-SHA256 Expand) vs OpenSSL") /* RFC 5869 A.1 caso 1 */;
    uint8_t ikm[22], salt[13] = {0,1,2,3,4,5,6,7,8,9,10,11,12}, info[10] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
    for (int i = 0; i < 22; i++) ikm[i] = 0x0b;
    /* extrair PRK via OpenSSL */
    uint8_t prk[32]; size_t prkl = 32;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kc = EVP_KDF_CTX_new(kdf);
    EVP_PKEY *dummy = NULL; (void)dummy;
    OSSL_PARAM p[6]; int m = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    size_t zero = 0;
    p[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &m);
    p[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, 22);
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, 13);
    p[4] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, NULL, zero);
    p[5] = OSSL_PARAM_construct_end();
    T_CHECK(EVP_KDF_derive(kc, prk, prkl, p) > 0);
    /* nosso Expand deve reproduzir OKM do RFC */
    uint8_t okm[42];
    T_CHECK(tm_kdf_rfc5869(prk, 32, info, 10, okm, 42) == 0);
    char *h = tm_hex_enc(okm, 42);
    T_EQSTR(h, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    free(h);
    EVP_KDF_CTX_free(kc); EVP_KDF_free(kdf);
}

static void t_x25519(void) {
    T_CASE("X25519 RFC 7748 §6.1 (KAT)");
    uint8_t apriv[32], apub[32], base[32] = {9}, out[32];
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", apriv, 32);
    unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", apub, 32);
    T_CHECK(tm_x25519_scalarmult(out, apriv, base) == 0);
    T_EQBIN(out, apub, 32);
    uint8_t p1[32], q1[32], p2[32], q2[32], s1[32], s2[32];
    T_CHECK(tm_x25519_keygen(p1, q1) == 0 && tm_x25519_keygen(p2, q2) == 0);
    T_CHECK(tm_x25519_scalarmult(s1, p1, q2) == 0);
    T_CHECK(tm_x25519_scalarmult(s2, p2, q1) == 0);
    T_EQBIN(s1, s2, 32);
}

static void t_aesctr(void) {
    T_CASE("AES-128-CTR continuidade de contador");
    uint8_t key[16], blk[32];
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    for (int i = 0; i < 32; i++) blk[i] = (uint8_t)(i * 7 + 1);
    tm_aes *a = tm_aes_ctr_new(key);
    uint8_t c1[16], c2[16], all[32];
    T_CHECK(a && tm_aes_ctr_crypt(a, blk, 16, c1) == 0 && tm_aes_ctr_crypt(a, blk + 16, 16, c2) == 0);
    tm_aes_ctr_free(a);
    /* um tiro só */
    a = tm_aes_ctr_new(key);
    T_CHECK(tm_aes_ctr_crypt(a, blk, 32, all) == 0);
    tm_aes_ctr_free(a);
    uint8_t j[32]; memcpy(j, c1, 16); memcpy(j + 16, c2, 16);
    T_EQBIN(all, j, 32);
    /* roundtrip */
    a = tm_aes_ctr_new(key);
    uint8_t back[32];
    tm_aes_ctr_crypt(a, all, 32, back);
    tm_aes_ctr_free(a);
    T_EQBIN(back, blk, 32);
}

static void t_ed25519(void) {
    T_CASE("Ed25519 roundtrip + recusa de adulteração");
    uint8_t seed[32], pub[32], sig[64];
    T_CHECK(tm_ed25519_keygen(seed, pub) == 0);
    T_CHECK(tm_ed25519_sign(seed, pub, "oi", 2, sig) == 0);
    T_CHECK(tm_ed25519_verify(pub, "oi", 2, sig) == 0);
    sig[0] ^= 1;
    T_CHECK(tm_ed25519_verify(pub, "oi", 2, sig) != 0);
}

static void t_rsa(void) {
    T_CASE("RSA PKCS1 SHA1 (consensus signatures)");
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *k = NULL;
    T_CHECK(kc && EVP_PKEY_keygen_init(kc) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(kc, 2048) > 0 &&
            EVP_PKEY_keygen(kc, &k) > 0);
    EVP_PKEY_CTX_free(kc);
    /* assinar via EVP */
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    EVP_DigestSignInit(mc, NULL, EVP_sha1(), NULL, k);
    unsigned char sig[512]; size_t sl = sizeof sig;
    const char *msg = "documento de teste";
    T_CHECK(EVP_DigestSign(mc, sig, &sl, (const unsigned char *)msg, strlen(msg)) == 1);
    EVP_MD_CTX_free(mc);
    /* exportar DER PKCS#1 RSAPublicKey (formato dos dir-key-certificates) */
    RSA *rsa = EVP_PKEY_get1_RSA(k);
    unsigned char *der = NULL;
    int dl = i2d_RSAPublicKey(rsa, &der);
    T_CHECK(dl > 0);
    T_CHECK(tm_rsa_p1_sha1_verify(der, (size_t)dl, msg, strlen(msg), sig, sl) == 0);
    sig[5] ^= 1;
    T_CHECK(tm_rsa_p1_sha1_verify(der, (size_t)dl, msg, strlen(msg), sig, sl) != 0);
    /* e o digest SHA1(DER) usado em fingerprints */
    uint8_t fp[20];
    T_CHECK(tm_sha1_der_rsa(der, (size_t)dl, fp) == 0);
    OPENSSL_free(der);
    RSA_free(rsa);
    EVP_PKEY_free(k);
}

static void tm_tests_run(void) {
    t_hashes(); t_hmac(); t_kdf(); t_x25519(); t_aesctr(); t_ed25519(); t_rsa();
}
T_MAIN()
