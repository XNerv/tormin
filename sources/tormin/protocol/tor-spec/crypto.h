/**
 * @file
 * @brief Internal crypto API for tor-spec and rend-spec protocol code.
 *
 * Dispatches hashing, HMAC, HKDF, AES-CTR, X25519, Ed25519, and RSA
 * verification to the backend crypto table. Fixed widths are TM_*_LEN;
 * variable outputs take an explicit size. Output buffers are caller-owned.
 * Opaque handle creators allocate backend state that the matching free
 * function releases.
 *
 * Integer entry points return 0 on success and nonzero on failure; a missing
 * backend returns -1. Direct backend results are returned unchanged except
 * where an entry says otherwise. Handle creators return NULL on failure.
 * tm_rand aborts on failure; release functions return void. No OpenSSL type
 * reaches a caller.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/preliminaries.md#ciphers: random values and
 *   curve primitives.
 * - docs/torspec/spec/tor-spec/preliminaries.md#hash: hash functions.
 * - docs/torspec/spec/tor-spec/preliminaries.md#rsa-digest: RSA key digest.
 * - docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869: HKDF.
 * - docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3: ntor-v3.
 * - docs/torspec/spec/rend-spec/overview.md#cryptography: rend-spec MAC.
 * - docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS:
 *   descriptor envelope encryption.
 * - docs/torspec/spec/rend-spec/introduction-protocol.md#NTOR-WITH-EXTRA-DATA:
 *   hs-ntor encryption.
 * - docs/torspec/spec/dir-spec/netdoc.md#signing: directory signatures.
 * - docs/torspec/spec/cert-spec.md#rsa-cross-cert: RSA cross-certificate.
 */
#ifndef TORMIN_CRYPTO_H
#define TORMIN_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

/**
 * @brief Bytes in a SHA-1 digest.
 */
#define TM_SHA1_LEN 20

/**
 * @brief Bytes in a SHA-256 or SHA3-256 digest.
 */
#define TM_SHA256_LEN 32

/**
 * @brief Bytes in an Ed25519 public key.
 */
#define TM_ED_PUB_LEN 32

/**
 * @brief Bytes in an Ed25519 signature.
 */
#define TM_ED_SIG_LEN 64

/**
 * @brief Fill dst with n bytes from the backend CSPRNG.
 * @param dst Destination buffer (out: n bytes).
 * @param n Byte count (in).
 * @warning Fail-stop: a missing backend or CSPRNG failure aborts the process.
 * There is no status to inspect and no fallback.
 */
void tm_rand (void * dst, size_t n);

/**
 * @brief One-shot SHA-1 of msg into out.
 * @param msg Bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Digest destination (out: TM_SHA1_LEN bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a nonzero return, out is undefined.
 * @note SHA-1 is limited to Tor's legacy uses; prefer SHA-256 or SHA3-256.
 */
int tm_sha1 (const void * msg, size_t n, uint8_t out[20]);

/**
 * @brief One-shot SHA-256 of msg into out.
 * @param msg Bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Digest destination (out: TM_SHA256_LEN bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a nonzero return, out is undefined.
 */
int tm_sha256 (const void * msg, size_t n, uint8_t out[32]);

/**
 * @brief One-shot SHAKE256 extendable-output function: write outlen bytes of
 * msg into out.
 * @param msg Bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Destination (out: outlen bytes).
 * @param outlen Bytes to squeeze (in); one call takes one width.
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a nonzero return, out is undefined.
 */
int tm_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen);

/**
 * @brief One-shot SHA3-256 of msg into out; the hash behind every ntor-v3 H and
 * MAC.
 * @param msg Bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Digest destination (out: TM_SHA256_LEN bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a nonzero return, out is undefined.
 */
int tm_sha3_256 (const void * msg, size_t n, uint8_t out[32]);

/**
 * @brief Opaque ongoing SHA-1 or SHA3-256 digest state.
 *
 * Create with tm_md_new_sha1() or tm_md_new_sha3_256(); feed with
 * tm_md_update(), finish with tm_md_final(), snapshot with
 * tm_md_digest_now(), duplicate with tm_md_clone(), and release with
 * tm_md_free(). The layout belongs to the backend: never dereference a handle.
 */
typedef struct tm_md tm_md;

/**
 * @brief Open a fresh incremental SHA-1 context.
 * @return Handle for tm_md_update(), or NULL when no backend is installed or
 *         the backend cannot create its context. Release a non-NULL handle
 *         with tm_md_free().
 */
tm_md * tm_md_new_sha1 (void);

/**
 * @brief Open a fresh incremental digest context intended for SHA3-256 use.
 * @return Handle for tm_md_update(), or NULL when no backend is installed or
 *         the backend cannot create its context. Release a non-NULL handle
 *         with tm_md_free().
 * @note The wrapper passes selector 1 (TORMIN_HASH_SHA256) to md_new, outside
 * the selector contract (TORMIN_HASH_SHA1 or TORMIN_HASH_SHA3_256). The
 * reference backend maps every nonzero selector to SHA3-256.
 */
tm_md * tm_md_new_sha3_256 (void);

/**
 * @brief Append msg to a running digest.
 * @param md Digest to extend (in/out: state advances on success; not released
 *           here).
 * @param msg Bytes to append (in: n bytes; not read when n is zero).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. A zero-length update succeeds with a registered backend.
 */
int tm_md_update (tm_md * md, const void * msg, size_t n);

/**
 * @brief Write the digest of everything fed so far into out and finish the
 * running state.
 * @param md Digest to finish (in/out: on success the running state is consumed
 *           but the handle stays allocated until tm_md_free()).
 * @param out Digest destination (out: 20 bytes for SHA-1, 32 for SHA3-256).
 * @param cap Capacity of out (in: bytes; at least the digest size).
 * @return 0 on success; -1 when no backend is installed; otherwise nonzero on
 *         insufficient cap or backend finalization or output-length failure.
 *         After a failure, out is undefined.
 * @note The reference backend checks cap before finalizing; insufficient cap
 * leaves the running state unfinalized.
 * @see tm_md_digest_now(), tm_md_clone(), tm_md_free()
 */
int tm_md_final (tm_md * md, uint8_t * out, size_t cap);

/**
 * @brief Snapshot a running digest without ending its state.
 * @param md Digest to read (in; a valid handle).
 * @param out Digest destination (out: 20 bytes for SHA-1, 32 for SHA3-256).
 * @param cap Capacity of out (in: bytes; at least the digest size).
 * @return 0 on success; -1 when no backend is installed; otherwise nonzero on
 *         clone, finalization, or capacity failure. After a failure, out is
 *         undefined.
 * @see tm_md_final(), tm_md_clone()
 */
int tm_md_digest_now (tm_md * md, uint8_t * out, size_t cap);

/**
 * @brief Duplicate a running digest so both copies keep accumulating apart.
 * @param md Digest to copy (in; a valid handle, unchanged).
 * @return Independent handle for tm_md_free(), or NULL when no backend is
 *         installed or the copy fails.
 */
tm_md * tm_md_clone (const tm_md * md);

/**
 * @brief Release a digest handle.
 * @param md Handle to release (in/out; may be NULL).
 * @note Without a registered backend this is a no-op.
 */
void tm_md_free (tm_md * md);

/**
 * @brief One-shot HMAC-SHA256 of msg under key: the H(x,t) of ntor-v2, where
 * the tag plays the key.
 * @param key HMAC key (in: klen bytes; ntor-v2 passes a tag string and its
 *            strlen).
 * @param klen Key length (in: bytes).
 * @param msg Message to authenticate (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out MAC destination (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. The reference backend fails when the produced tag is not 32
 *         bytes. After a nonzero return, out is undefined.
 */
int tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg,
                    size_t n, uint8_t out[32]);

/**
 * @brief Derive outlen bytes with HKDF-SHA256 Expand (RFC 5869).
 * @param key_seed PRK (pseudorandom key), already extracted from the original
 *                 secret (in: klen bytes).
 * @param klen Seed length (in: bytes).
 * @param info Context string (in: ilen bytes; ntor-v2 passes M_EXPAND).
 * @param ilen Info length (in: bytes).
 * @param out Key material destination (out: outlen bytes).
 * @param outlen Bytes to derive (in: bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a nonzero return, out is undefined.
 * @note Only Expand runs; the caller performs Extract first. For ntor-v2,
 * key_seed is H(secret_input,t_key), the Extract result with salt=t_key and
 * IKM=secret_input, and info is M_EXPAND.
 */
int tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                    size_t ilen, uint8_t * out, size_t outlen);

/**
 * @brief Compute the rend-spec MAC: SHA3-256 over ENCAP(key) then msg, with no
 * domain-separation tag.
 * @param key MAC key (in: klen bytes; ENCAP prefixes it with its 8-byte
 *            big-endian length).
 * @param klen Key length (in: bytes).
 * @param msg Message to authenticate (in: n bytes, appended unchanged).
 * @param n Message length (in: bytes).
 * @param out Digest destination (out: 32 bytes).
 * @return 0 on success; -1 when digest context creation fails (including no
 *         backend); 1 when an update or finalization fails. The wrapper
 *         short-circuits on the first failure and frees the context. After a
 *         nonzero return, out must not be used.
 * @note ENCAP(key) is the 8-byte big-endian key length followed by key, as in
 * MAC(key=k, message=m). The ntor-v3 MAC additionally prefixes ENCAP(tag).
 * @note The digest-selector caveat of tm_md_new_sha3_256() applies here.
 * @warning The 8-byte ENCAP length is built by shifting size_t; targets with a
 * size_t narrower than 64 bits have undefined shift counts.
 */
int tm_mac_sha3 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                 uint8_t out[32]);

/**
 * @brief Opaque ongoing AES-CTR keystream handle: one object is one stream.
 *
 * Create with tm_aes_ctr_new() or tm_aes256_ctr_new(), advance only with
 * tm_aes_ctr_crypt(), and release with tm_aes_ctr_free(). The layout belongs
 * to the backend; never reuse one object for independent streams.
 * @note One stream per hop and direction is kept for the life of a circuit;
 * the keystream advances across cells and is never reinitialized per cell
 * (ADR-007).
 */
typedef struct tm_aes tm_aes;

/**
 * @brief One-shot AES-256-CTR with an all-zero initial counter block: XORs in
 * into out under key.
 * @param key 256-bit key (in: 32 bytes).
 * @param out Result destination (out: n bytes).
 * @param in Bytes to transform (in: n bytes; encryption and decryption are the
 *           same operation).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. The reference backend also fails when its output length
 *         differs from n. After a nonzero return, out is undefined.
 * @note ntor-v3 CM and MSG use this operation.
 */
int tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out,
                        const uint8_t * in, size_t n);

/**
 * @brief Open a rolling AES-128-CTR keystream from a 16-byte key, starting at
 * counter zero.
 * @param key 128-bit key (in: 16 bytes; the Kf/Kb width for tor-spec relay
 *            cell keys).
 * @return Stream for tm_aes_ctr_crypt(), or NULL when no backend is installed
 *         or the backend cannot create it. Release a non-NULL stream with
 *         tm_aes_ctr_free().
 */
tm_aes * tm_aes_ctr_new (const uint8_t key[16]);

/**
 * @brief Open a rolling AES-256-CTR keystream from a 32-byte key, starting at
 * counter zero.
 * @param key 256-bit key (in: 32 bytes; the Kf/Kb width for onion-service
 *            end-to-end streams).
 * @return Stream for tm_aes_ctr_crypt(), or NULL when no backend is installed
 *         or the backend cannot create it. Release a non-NULL stream with
 *         tm_aes_ctr_free().
 */
tm_aes * tm_aes256_ctr_new (const uint8_t key[32]);

/**
 * @brief One-shot AES-256-CTR with an explicit initial counter block
 * (STREAM(iv,k)).
 *
 * Descriptor envelopes pass SECRET_IV; hs-ntor ENCRYPTED_DATA passes an
 * all-zero block. ntor-v3 CM and MSG instead use tm_aes_ctr_oneshot().
 * @param key 256-bit key (in: 32 bytes).
 * @param iv Initial counter block (in: 16 bytes).
 * @param out Result destination (out: n bytes).
 * @param in Bytes to transform (in: n bytes).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. The reference backend also fails when its output length
 *         differs from n. After a nonzero return, out is undefined.
 */
int tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16],
                      uint8_t * out, const uint8_t * in, size_t n);

/**
 * @brief Advance the keystream position by n bytes, XORing in into out.
 * @param aes Rolling stream (in/out: on success its position advances by n
 *            bytes).
 * @param in Bytes to transform (in: n bytes).
 * @param n Byte count (in: bytes).
 * @param out Result destination (out: n bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. The reference backend also fails when its output length
 *         differs from n. After a nonzero return, out is undefined.
 * @note The wrapper does not restore the stream position after a failure.
 * @note Use one object per independent stream and direction. Circuit users keep
 * it for the life of the circuit and never reset it per cell (ADR-007).
 */
int tm_aes_ctr_crypt (tm_aes * aes, const uint8_t * in, size_t n,
                      uint8_t * out);

/**
 * @brief Release a rolling keystream handle.
 * @param aes Stream to release (in/out; may be NULL).
 * @note Without a registered backend this is a no-op.
 */
void tm_aes_ctr_free (tm_aes * aes);

/**
 * @brief Generate an X25519 keypair into priv and pub.
 * @param priv Secret destination (out: 32 bytes).
 * @param pub Public value destination (out: 32 bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a failure, neither output may be used.
 */
int tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32]);

/**
 * @brief Compute the X25519 shared secret out = X25519(priv,pub).
 * @param out Shared secret destination (out: 32 bytes).
 * @param priv Our private value (in: 32 bytes).
 * @param pub Peer public value (in: 32 bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a failure, out is undefined.
 * @warning The dispatcher does not reject an all-zero shared secret; callers
 * must apply the protocol's validation.
 * @note The spec's EXP notation lists the peer public value before the private
 * value; this prototype takes priv before pub.
 */
int tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                          const uint8_t pub[32]);

/**
 * @brief Generate an Ed25519 keypair.
 * @param seed Secret seed destination (out: 32 bytes; the signing key
 *             tm_ed25519_sign() expects).
 * @param pub Public key destination (out: 32 bytes, TM_ED_PUB_LEN).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. After a failure, neither output may be used.
 * @note The reference backend does not check the exported lengths or scrub
 * partial output.
 */
int tm_ed25519_keygen (uint8_t seed[32], uint8_t pub[32]);

/**
 * @brief Sign msg with Ed25519 under the key whose seed is seed.
 * @param seed Signing seed (in: 32 bytes).
 * @param pub Matching public key (in: 32 bytes; required by the backend
 *            interface but not read by the reference backend).
 * @param msg Message to sign (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig Signature destination (out: TM_ED_SIG_LEN bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the backend
 *         status. The reference backend also fails when the signature length is
 *         not 64 bytes. After a nonzero return, sig is undefined.
 */
int tm_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32],
                     const void * msg, size_t n, uint8_t sig[64]);

/**
 * @brief Check an Ed25519 signature against pub.
 * @param pub Claimed signer public key (in: 32 bytes, TM_ED_PUB_LEN).
 * @param msg Signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig Signature to check (in: 64 bytes, TM_ED_SIG_LEN).
 * @return 0 when sig verifies; nonzero when it does not, when pub is unusable,
 *         when the backend fails, or when no backend is installed. A nonzero
 *         result is rejection or failure, not a byte count.
 */
int tm_ed25519_verify (const uint8_t pub[32], const void * msg, size_t n,
                       const uint8_t sig[64]);

/**
 * @brief Verify a directory-style RSA signature over msg under SHA-1.
 * @param pub_der Public key as a PKCS#1 RSAPublicKey in ASN.1 DER (in: dlen
 *                bytes).
 * @param dlen DER length (in: bytes).
 * @param msg Signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig Signature (in: slen bytes).
 * @param slen Signature length (in: bytes).
 * @return 0 when sig verifies, as a PKCS#1 DigestInfo signature or in the
 *         raw-digest form authorities produce; -1 when no backend is installed;
 *         otherwise nonzero when verification fails, the DER does not parse,
 *         or the backend fails.
 * @note DigestInfo-only verification is insufficient for directory documents
 * and RSA cross-certificates, whose PKCS#1 v1.5 blocks omit the digest
 * algorithm identifier.
 * @see tm_rsa_p1_sha256_verify()
 */
int tm_rsa_p1_sha1_verify (const uint8_t * pub_der, size_t dlen,
                           const void * msg, size_t n, const uint8_t * sig,
                           size_t slen);

/**
 * @brief Verify a directory-style RSA signature over msg under SHA-256.
 * @param pub_der Public key as a PKCS#1 RSAPublicKey in ASN.1 DER (in: dlen
 *                bytes).
 * @param dlen DER length (in: bytes).
 * @param msg Signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig Signature (in: slen bytes).
 * @param slen Signature length (in: bytes).
 * @return 0 when sig verifies, as a PKCS#1 DigestInfo signature or in the
 *         raw-digest form; -1 when no backend is installed; otherwise nonzero
 *         when verification fails, the DER does not parse, or the backend
 *         fails.
 * @note DigestInfo-only verification is insufficient for directory documents
 * and RSA cross-certificates, whose PKCS#1 v1.5 blocks omit the digest
 * algorithm identifier.
 * @see tm_rsa_p1_sha1_verify()
 */
int tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen,
                             const void * msg, size_t n, const uint8_t * sig,
                             size_t slen);

/**
 * @brief Hash caller-supplied bytes with SHA-1 as an RSA public-key digest.
 *
 * The bytes are expected to be a PKCS#1 DER RSAPublicKey but are hashed
 * unchanged; no parsing or validation occurs.
 * @param rsapub_der_pkcs1 Bytes expected to be a DER-encoded PKCS#1
 *                         RSAPublicKey (in: n bytes; hashed unchanged).
 * @param n Expected encoded length (in: bytes).
 * @param out Digest destination (out: TM_SHA1_LEN bytes).
 * @return 0 on success; -1 when no backend is installed; otherwise the SHA-1
 *         backend status. After a nonzero return, out is undefined.
 * @note The expected input is DER(key) as defined in the spec's RSA key
 * digest; callers supply the intended encoding.
 * @see tm_sha1()
 */
int tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n,
                     uint8_t out[20]);

#endif
