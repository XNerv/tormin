/* tormin — cryptographic primitives (OpenSSL wrapper) */
#ifndef TORMIN_CRYPTO_H
#define TORMIN_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

#define TM_SHA1_LEN   20
#define TM_SHA256_LEN 32
#define TM_SHA3_LEN   32
#define TM_ED_PUB_LEN 32
#define TM_ED_SIG_LEN 64
#define TM_CURVE_LEN  32

void tm_rand(void *p, size_t n);

int tm_sha1(const void *m, size_t n, uint8_t out[20]);
int tm_sha256(const void *m, size_t n, uint8_t out[32]);
int tm_shake256(const void *m, size_t n, uint8_t *out, size_t outlen);
int tm_sha3_256(const void *m, size_t n, uint8_t out[32]);

typedef struct tm_md tm_md; /* incremental */
tm_md *tm_md_new_sha1(void);
tm_md *tm_md_new_sha3_256(void);
int    tm_md_update(tm_md *h, const void *m, size_t n);
int    tm_md_final(tm_md *h, uint8_t *out, size_t cap); /* 20 ou 32; CONSOME o estado */
/* estado intacto; usa clone interno (digest corrente p/ rolling digests) */
int    tm_md_digest_now(tm_md *h, uint8_t *out, size_t cap);
tm_md *tm_md_clone(const tm_md *h);
void   tm_md_free(tm_md *h);

int tm_hmac_sha256(const uint8_t *key, size_t klen, const void *m, size_t n,
                   uint8_t out[32]);

/* KDF-RFC5869 (HKDF-SHA256 Expand) — tor-spec setting-circuit-keys */
int tm_kdf_rfc5869(const uint8_t *key_seed, size_t klen,
                   const uint8_t *info, size_t ilen,
                   uint8_t *out, size_t outlen);

/* MAC(k,m) = SHA3_256(htonll(len k) | k | m): tor-internal framing used by
   some handshake extensions (certificates use plain ed25519 signatures). */
int tm_mac_sha3(const uint8_t *key, size_t klen, const void *m, size_t n,
                uint8_t out[32]);

/* AES-CTR continuous stream (one keystream per cell-crossing) */
typedef struct tm_aes tm_aes;
int     tm_aes_ctr_oneshot(const uint8_t key[32], uint8_t *out, const uint8_t *in, size_t n);
tm_aes *tm_aes_ctr_new(const uint8_t key[16]);
int     tm_aes128_ctr_cell(const uint8_t key16[16], const uint8_t *in, uint8_t *out, size_t n);
int     tm_aes_ctr_crypt(tm_aes *a, const uint8_t *in, size_t n, uint8_t *out);
void    tm_aes_ctr_free(tm_aes *a);

/* X25519 */
int tm_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);
int tm_x25519_scalarmult(uint8_t out[32], const uint8_t priv[32], const uint8_t pub[32]);

/* Ed25519 */
int tm_ed25519_keygen(uint8_t seed[32], uint8_t pub[32]);
int tm_ed25519_sign(const uint8_t seed[32], const uint8_t pub[32],
                    const void *m, size_t n, uint8_t sig[64]);
int tm_ed25519_verify(const uint8_t pub[32],
                     const void *m, size_t n, const uint8_t sig[64]);

/* RSA (PKCS#1 v1.5) sobre DER RSAPublicKey */
int tm_rsa_p1_sha1_verify(const uint8_t *pub_der, size_t dlen,
                          const void *m, size_t n,
                          const uint8_t *sig, size_t slen);
int tm_rsa_p1_sha256_verify(const uint8_t *pub_der, size_t dlen,
                            const void *m, size_t n,
                            const uint8_t *sig, size_t slen);

/* DER digest helpers */
int tm_sha1_der_rsa(const uint8_t *rsapub_der_pkcs1, size_t n, uint8_t out[20]);

/* base64 de chaves etc. ficam em util */
#endif
