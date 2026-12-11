/* tormin - crypto primitives: core-side dispatchers through the crypto
 * interface (ADR-013); the OpenSSL implementation lives in
 * sources/tormin-cli/backends/ */
#ifndef TORMIN_CRYPTO_H
#define TORMIN_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

#define TM_SHA1_LEN 20
#define TM_SHA256_LEN 32
#define TM_ED_PUB_LEN 32
#define TM_ED_SIG_LEN 64

/* fill with CSPRNG bytes: buf (out: n random bytes), n (in: byte count).
 * Fail-stop: aborts if the backend or its CSPRNG fails (ADR-013). */
void tm_rand (void * buf, size_t n);

/* one-shot hashes of msg (in: n bytes); out (out: digest); n (in: byte
 * count). Returns 0 on success, -1 with no backend. */
int tm_sha1 (const void * msg, size_t n, uint8_t out[20]);
int tm_sha256 (const void * msg, size_t n, uint8_t out[32]);
/* extendable output: out (out: outlen bytes). 0, -1. */
int tm_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen);
int tm_sha3_256 (const void * msg, size_t n, uint8_t out[32]);

typedef struct tm_md tm_md; /* incremental */
/* start an incremental SHA-1 / SHA3-256. Returns handle, NULL no backend */
tm_md * tm_md_new_sha1 (void);
tm_md * tm_md_new_sha3_256 (void);
/* append bytes: md (inout: running state), msg (in: n bytes), n (in:
 * count). 0, -1 on failure. */
int tm_md_update (tm_md * md, const void * msg, size_t n);
/* finish: md (inout: CONSUMES the state), out (out: digest), cap (in:
 * 20 or 32). 0, -1 on failure. */
int tm_md_final (tm_md * md, uint8_t * out, size_t cap);
/* keeps state intact; internal clone (current digest for rolling digests):
 * md (in: untouched), out (out), cap (in: 20 or 32). 0, -1. */
int tm_md_digest_now (tm_md * md, uint8_t * out, size_t cap);
/* copy of a live handle: md (in). Returns clone, NULL on failure. */
tm_md * tm_md_clone (const tm_md * md);
/* release the handle: md (inout: freed, may be NULL). */
void tm_md_free (tm_md * md);

/* HMAC-SHA-256: key (in: klen bytes), klen (in), msg (in: n bytes),
 * out (out: 32 bytes). 0, -1. */
int tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg,
                    size_t n, uint8_t out[32]);

/* KDF-RFC5869 (HKDF-SHA256 Expand) — key_seed/info (in: klen/ilen
 * bytes), out (out: outlen bytes). 0, -1.
 * docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869 */
int tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                    size_t ilen, uint8_t * out, size_t outlen);

/* MAC(k,m) = SHA3_256(htonll(len k) | k | m): tor-internal framing used by
   some handshake extensions (certificates use plain ed25519 signatures).
   ENCAP/MAC notation:
   docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3
   key/msg (in: klen/n bytes), out (out: 32 bytes). 0, -1. */
int tm_mac_sha3 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                 uint8_t out[32]);

/* AES-CTR continuous stream (one keystream per cell-crossing) */
typedef struct tm_aes tm_aes;
/* one-shot AES-256-CTR, zero IV: key (in: 32 bytes), in (in: n bytes),
 * out (out), n (in: count). 0, -1. */
int tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out,
                        const uint8_t * in, size_t n);
/* start a rolling AES-128-CTR stream (zero IV): key (in: 16 bytes).
 * Returns state, NULL no backend. */
tm_aes * tm_aes_ctr_new (const uint8_t key[16]);
/* AES-256-CTR rolling stream, zero initial IV: the onion-service end-to-end
 * Kf/Kb ciphers (rend-spec/overview.md:86-87,117 instantiate STREAM with
 * AES256-CTR; rendezvous-protocol.md:100-107 expands Kf/Kb to 32 bytes).
 * key (in: 32 bytes). Returns state, NULL no backend. */
tm_aes * tm_aes256_ctr_new (const uint8_t key[32]);
/* AES-256-CTR one-shot with an explicit initial counter block: the descriptor
 * envelope STREAM(SECRET_IV,SECRET_KEY)
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:560). key/iv (in),
 * in (in: n bytes), out (out), n (in: count). 0, -1. */
int tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16],
                      uint8_t * out, const uint8_t * in, size_t n);
/* crypt n (in: count) bytes in (in) through aes (inout: keystream
 * advances), into out (out). 0, -1. */
int tm_aes_ctr_crypt (tm_aes * aes, const uint8_t * in, size_t n,
                      uint8_t * out);
/* release the stream: aes (inout: freed, may be NULL). */
void tm_aes_ctr_free (tm_aes * aes);

/* X25519: keygen fills priv/pub (out: 32 bytes each); scalarmult
 * computes out (out: 32 bytes) = priv (in) * pub (in). 0, -1. */
int tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32]);
int tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                          const uint8_t pub[32]);

/* Ed25519: keygen fills seed (out: 32 bytes) and pub (out); sign
 * (seed/pub in: 32 bytes, msg in: n bytes, sig out: 64); verify
 * (pub in: 32 bytes, msg in: n bytes, sig in: 64). 0 ok, -1 fail. */
int tm_ed25519_keygen (uint8_t seed[32], uint8_t pub[32]);
int tm_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32],
                     const void * msg, size_t n, uint8_t sig[64]);
int tm_ed25519_verify (const uint8_t pub[32], const void * msg, size_t n,
                       const uint8_t sig[64]);

/* RSA (PKCS#1 v1.5) over DER RSAPublicKey: pub_der (in: dlen bytes),
 * msg (in: n bytes), sig (in: slen bytes). 0 valid, -1 reject/error. */
int tm_rsa_p1_sha1_verify (const uint8_t * pub_der, size_t dlen,
                           const void * msg, size_t n, const uint8_t * sig,
                           size_t slen);
int tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen,
                             const void * msg, size_t n, const uint8_t * sig,
                             size_t slen);

/* DER digest helpers (docs/torspec/spec/tor-spec/preliminaries.md#rsa-digest)
 * rsapub_der_pkcs1 (in: n bytes) -> out (out: 20-byte SHA-1). 0, -1. */
int tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n,
                     uint8_t out[20]);

/* key base64 etc. live in util */
#endif
