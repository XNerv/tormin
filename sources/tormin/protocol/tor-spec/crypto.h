/**
 * @file
 * @brief Internal crypto API of the tor-spec handshakes: hashes, HMAC, HKDF,
 * AES-CTR, X25519, Ed25519, and the RSA verify and digest pair.
 * Fixed digest, key and signature widths use TM_*_LEN macros where defined;
 * variable-length outputs use explicit sizes. Output byte arrays are owned by
 * the caller. Opaque handle creators allocate backend state that the caller
 * releases with the matching free function; no output byte buffer is allocated
 * for the caller.
 * The int entry points use 0 for success and a nonzero failure status (the
 * reference backend uses -1), and handle creators use NULL for failure. tm_rand
 * is fail-stop, while the release functions return void. No OpenSSL type reaches
 * a caller.
 * Spec framing the hooks do not cover - the MAC prefix, the one-shot CTR, and
 * the DER digest - lives in the matching .c file.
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
 * @brief Bytes in a SHA-256 digest; also the width of 32-byte SHA3-256 output.
 */
#define TM_SHA256_LEN 32

/**
 * @brief Bytes in an Ed25519 public key, such as a relay identity ID.
 */
#define TM_ED_PUB_LEN 32

/**
 * @brief Bytes in an Ed25519 signature.
 */
#define TM_ED_SIG_LEN 64

/**
 * @brief Fills dst (called out in crypto.c) with n bytes from the backend CSPRNG.
 * @param dst Where the random bytes go (out: n bytes).
 * @param n How many bytes to draw (in: bytes).
 * @warning With no backend installed, this calls abort(). Otherwise it forwards
 * to the backend rand hook; the backend contract requires abort() on CSPRNG
 * failure. There is no status to inspect, so a caller cannot fall back and must
 * not claim it can (docs/torspec/spec/tor-spec/preliminaries.md, ADR-013).
 */
void tm_rand (void * dst, size_t n);

/**
 * @brief One-shot SHA-1 of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 20 bytes, TM_SHA1_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend fails.
 * After -1, out is undefined and must not be read.
 * @note Retained for Tor's legacy SHA-1 uses, including relay identity and RSA
 * key digests and legacy RSA signatures. Do not pick it for new hashing
 * (docs/torspec/spec/tor-spec/preliminaries.md).
 */
int tm_sha1 (const void * msg, size_t n, uint8_t out[20]);

/**
 * @brief One-shot SHA-256 of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend fails.
 * After -1, out is undefined and must not be read.
 */
int tm_sha256 (const void * msg, size_t n, uint8_t out[32]);

/**
 * @brief One-shot SHAKE256 extendable output: squeezes outlen bytes of msg into
 * out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the squeezed bytes go (out: outlen bytes).
 * @param outlen How many bytes to squeeze (in: bytes); one call takes one width.
 * @return 0 on success; -1 when no backend is installed or the backend XOF
 * fails. After -1, out is undefined and must not be read.
 */
int tm_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen);

/**
 * @brief One-shot SHA3-256 of msg into out: the hash behind every ntor-v3 H and
 * MAC.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend fails.
 * After -1, out is undefined and must not be read.
 */
int tm_sha3_256 (const void * msg, size_t n, uint8_t out[32]);

/**
 * @brief Opaque ongoing SHA-1 or SHA3-256 digest state, fed piece by piece.
 * Made by tm_md_new_sha1 or tm_md_new_sha3_256, fed by tm_md_update, finished
 * by tm_md_final, snapshotted by tm_md_digest_now, and released by tm_md_free.
 * The layout belongs to the backend: never dereference one, and duplicate one
 * only with tm_md_clone.
 */
typedef struct tm_md tm_md;

/**
 * @brief Opens a fresh incremental SHA-1 context.
 * @return A handle to feed with tm_md_update, or NULL when no backend is
 * installed or the backend cannot build its context. The caller owns a non-NULL
 * handle and must release it with tm_md_free; NULL needs no release.
 */
tm_md * tm_md_new_sha1 (void);

/**
 * @brief Opens a fresh incremental SHA3-256 context, the hash ntor-v3 MACs are
 * built from.
 * @return A handle to feed with tm_md_update, or NULL when no backend is
 * installed or the backend cannot build its context. The caller owns a non-NULL
 * handle and must release it with tm_md_free; NULL needs no release.
 */
tm_md * tm_md_new_sha3_256 (void);

/**
 * @brief Appends msg to a running digest.
 * @param md The digest to extend (in/out: a valid handle whose state advances
 *           on success; it is not released here).
 * @param msg The bytes to append (in: n bytes; may be NULL when n is zero).
 * @param n How many bytes to append (in: bytes).
 * @return 0 on success; -1 when no backend is installed or the backend rejects
 * the update. With a registered backend, the reference implementation accepts
 * a zero-length update; a missing backend still returns -1.
 */
int tm_md_update (tm_md * md, const void * msg, size_t n);

/**
 * @brief Writes the digest of everything fed so far into out and finishes the
 * running state.
 * @param md The digest to finish (in/out: on success the running state is
 *           consumed, but the handle stays allocated until tm_md_free).
 * @param out Where the digest goes (out: 20 bytes for SHA-1 or 32 bytes for
 *            SHA3-256).
 * @param cap Capacity of out (in: bytes; at least 20 for a SHA-1 handle, 32 for
 *            a SHA3-256 handle).
 * @return 0 on success; -1 when no backend is installed, cap is too small, or
 * the backend finalization or output-length check fails. After -1, out is
 * undefined and must not be read.
 * @see tm_md_digest_now, tm_md_clone, tm_md_free
 */
int tm_md_final (tm_md * md, uint8_t * out, size_t cap);

/**
 * @brief Takes a snapshot of a running digest without ending its state.
 * @param md The digest to read (in: a valid handle; the reference backend leaves
 *           the original state usable afterwards).
 * @param out Where the digest goes (out: 20 bytes for SHA-1 or 32 bytes for
 *            SHA3-256).
 * @param cap Capacity of out (in: bytes; at least 20 for a SHA-1 handle, 32 for
 *            a SHA3-256 handle).
 * @return 0 on success; -1 when no backend is installed, the internal clone or
 * finalization fails, or cap is too small. After -1, out is undefined.
 * @see tm_md_final, tm_md_clone
 */
int tm_md_digest_now (tm_md * md, uint8_t * out, size_t cap);

/**
 * @brief Duplicates a running digest so both copies keep accumulating apart
 * from each other.
 * @param md The digest to copy (in: a valid handle, unchanged).
 * @return An independent handle the caller must release with tm_md_free, or
 * NULL when no backend is installed or the copy fails.
 */
tm_md * tm_md_clone (const tm_md * md);

/**
 * @brief Releases a digest handle and forgets it.
 * @param md The handle to release (in/out: freed; NULL is accepted by the
 * backend interface). If no backend is registered, this wrapper does nothing.
 */
void tm_md_free (tm_md * md);

/**
 * @brief One-shot HMAC-SHA256 of msg under key: the H(x,t) of ntor-v2, where
 * the tag plays the key.
 * @param key The HMAC key (in: klen bytes; ntor-v2 hands in a tag string and its
 *            strlen).
 * @param klen Key length (in: bytes).
 * @param msg The message to authenticate (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the MAC goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend cannot
 * produce a full 32-byte tag. After -1, out is undefined.
 */
int tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg,
                    size_t n, uint8_t out[32]);

/**
 * @brief Derives outlen bytes with HKDF-SHA256 Expand (RFC 5869).
 * @param key_seed The pseudorandom key (PRK), already extracted from the original
 *                 secret (in: klen bytes).
 * @param klen Seed length (in: bytes).
 * @param info The context string (in: ilen bytes; ntor passes M_EXPAND and its
 *             strlen).
 * @param ilen Info length (in: bytes).
 * @param out Where the key material goes (out: outlen bytes).
 * @param outlen How many bytes to derive (in: bytes).
 * @return 0 on success; -1 when no backend is installed or the backend KDF
 * fails. After -1, out is undefined.
 * @note The backend hook performs Expand only; the caller must perform Extract
 * first (include/tormin/tormin.h). For ntor-v2, key_seed is H(secret_input,t_key),
 * the Extract result with salt=t_key and IKM=secret_input, and info is M_EXPAND
 * (docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869).
 */
int tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                    size_t ilen, uint8_t * out, size_t outlen);

/**
 * @brief Computes the tag-less Tor MAC core: SHA3-256 over ENCAP(key) followed
 * by msg.
 * @param key The MAC key (in: klen bytes; ENCAP prefixes it with its length as
 *            8 big-endian bytes).
 * @param klen Key length (in: bytes).
 * @param msg The message to authenticate (in: n bytes, appended unchanged).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes).
 * @return 0 on success; -1 when no backend is installed or context creation, a
 * digest update, or finalization fails. After -1, out is undefined.
 * @note ENCAP(key) is the 8-byte big-endian key length followed by key. The
 * ntor-v3 domain-separation tag is separately encapsulated by helpers in
 * sources/tormin/protocol/tor-spec/ntor.c; this function does not add a tag.
 */
int tm_mac_sha3 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                 uint8_t out[32]);

/**
 * @brief Opaque ongoing AES-CTR keystream handle: one object is one keystream.
 * Made by tm_aes_ctr_new or tm_aes256_ctr_new, advanced only by
 * tm_aes_ctr_crypt, and released by tm_aes_ctr_free; the layout belongs to the
 * backend. Do not reuse one object for independent streams.
 * @note One stream per hop and direction, kept for the life of the circuit: the
 * counter keeps counting across cells and is never re-initialised per cell
 * (ADR-007, and the rolling note at
 * sources/tormin/protocol/tor-spec/crypto.c).
 */
typedef struct tm_aes tm_aes;

/**
 * @brief One-shot AES-256-CTR: XORs in into out under key, counting up from an
 * all-zero counter block.
 * @param key The 256-bit key (in: 32 bytes).
 * @param out Where the result goes (out: n bytes).
 * @param in The bytes to transform (in: n bytes; encryption and decryption are
 *           the same operation).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed or the backend transform
 * fails or produces a different byte count. After -1, out is undefined.
 */
int tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out,
                        const uint8_t * in, size_t n);

/**
 * @brief Opens a rolling AES-128-CTR keystream from a 16-byte key, counting up
 * from zero.
 * @param key The 128-bit key (in: 16 bytes; the circuit cipher width of Kf and
 *            Kb).
 * @return A stream to advance with tm_aes_ctr_crypt, or NULL when no backend is
 * installed or the backend cannot set it up. The caller owns a non-NULL stream
 * and must release it with tm_aes_ctr_free.
 */
tm_aes * tm_aes_ctr_new (const uint8_t key[16]);

/**
 * @brief Opens a rolling AES-256-CTR keystream from a 32-byte key, counting up
 * from zero.
 * @param key The 256-bit key (in: 32 bytes; the width the onion-service
 *            end-to-end streams expand Kf and Kb to).
 * @return A stream to advance with tm_aes_ctr_crypt, or NULL when no backend is
 * installed or the backend cannot set it up. The caller owns a non-NULL stream
 * and must release it with tm_aes_ctr_free.
 */
tm_aes * tm_aes256_ctr_new (const uint8_t key[32]);

/**
 * @brief One-shot AES-256-CTR with an explicit initial counter block.
 * This is the descriptor-envelope STREAM(iv,k) XOR primitive; ntor-v3 CM/MSG1
 * encryption uses tm_aes_ctr_oneshot() with a zero counter instead.
 * @param key The 256-bit key (in: 32 bytes).
 * @param iv The initial counter block (in: 16 bytes, typically the SECRET_IV of
 *           the descriptor envelope).
 * @param out Where the result goes (out: n bytes).
 * @param in The bytes to transform (in: n bytes).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed or the backend transform
 * fails or comes up short. After -1, out is undefined.
 */
int tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16],
                      uint8_t * out, const uint8_t * in, size_t n);

/**
 * @brief Advances this keystream by n bytes, XORing in into out at the current
 * counter position.
 * @param aes The rolling stream (in/out: on success its counter moves forward by
 *            n bytes).
 * @param in The bytes to transform (in: n bytes).
 * @param n Byte count (in: bytes).
 * @param out Where the result goes (out: n bytes).
 * @return 0 on success; -1 when no backend is installed or the backend returns a
 * byte count other than n. Nothing here rewinds the counter. After -1, out is
 * undefined.
 * @note One object per hop and direction, for the life of the circuit: the
 * keystream keeps counting across cells and is never reset per cell (ADR-007).
 */
int tm_aes_ctr_crypt (tm_aes * aes, const uint8_t * in, size_t n,
                      uint8_t * out);

/**
 * @brief Releases a rolling keystream handle.
 * @param aes The stream to release (in/out: freed; NULL is accepted by the
 * backend interface). If no backend is registered, this wrapper does nothing.
 */
void tm_aes_ctr_free (tm_aes * aes);

/**
 * @brief Generates an X25519 keypair into priv and pub.
 * @param priv Where the secret goes (out: 32 bytes).
 * @param pub Where the public value goes (out: 32 bytes).
 * @return 0 on success; -1 when no backend is installed or the provider fails.
 * After -1, neither buffer is usable and their contents are undefined.
 */
int tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32]);

/**
 * @brief Computes the X25519 shared secret out = X25519(priv,pub).
 * @param out Where the shared secret goes (out: 32 bytes).
 * @param priv Our private value (in: 32 bytes).
 * @param pub The peer public value (in: 32 bytes).
 * @return 0 on success; -1 when no backend is installed or the provider fails or
 * rejects a key. After -1, out is undefined.
 * @warning The dispatcher does not reject an all-zero shared secret; ntor
 * callers check is_all_zero before using it. In the spec's EXP notation the
 * handshake expressions list the peer public value before the private value,
 * while this prototype takes priv first.
 */
int tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                          const uint8_t pub[32]);

/**
 * @brief Generates an Ed25519 identity keypair.
 * @param seed Where the secret seed goes (out: 32 bytes; it is also the signing
 *             key tm_ed25519_sign wants).
 * @param pub Where the public key goes (out: 32 bytes, TM_ED_PUB_LEN).
 * @return 0 on success; -1 when no backend is installed or the provider cannot
 * produce both halves. After -1, do not use either buffer; the reference
 * backend does not guarantee that both are cleared.
 */
int tm_ed25519_keygen (uint8_t seed[32], uint8_t pub[32]);

/**
 * @brief Signs msg with Ed25519 under the key whose seed is seed.
 * @param seed The signing key seed (in: 32 bytes).
 * @param pub The matching public key (in: 32 bytes; required by the backend
 *            interface, but the reference OpenSSL backend does not read it).
 * @param msg The message to sign (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig Where the signature goes (out: 64 bytes, TM_ED_SIG_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend fails to
 * produce a 64-byte signature. After -1, sig is undefined.
 */
int tm_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32],
                     const void * msg, size_t n, uint8_t sig[64]);

/**
 * @brief Checks an Ed25519 signature against pub.
 * @param pub The claimed signer public key (in: 32 bytes, TM_ED_PUB_LEN).
 * @param msg The signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig The signature to check (in: 64 bytes, TM_ED_SIG_LEN).
 * @return 0 when sig verifies; nonzero when it does not, when pub is not a
 * usable key, or when no crypto backend is installed. The reference backend
 * uses -1 for rejection, and a nonzero value is never a count.
 */
int tm_ed25519_verify (const uint8_t pub[32], const void * msg, size_t n,
                       const uint8_t sig[64]);

/**
 * @brief Verifies a directory-style RSA signature over msg under SHA-1.
 * @param pub_der The public key as a PKCS#1 RSAPublicKey in ASN.1 DER (in: dlen
 *                bytes).
 * @param dlen DER length (in: bytes).
 * @param msg The signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig The signature (in: slen bytes).
 * @param slen Signature length (in: bytes).
 * @return 0 when sig verifies, either as a PKCS#1 DigestInfo signature or in
 * the raw-digest form the authorities actually produce; -1 when it does not
 * verify, when the DER does not parse, when the backend fails, or when no backend
 * is installed.
 * @note DigestInfo-only verification is insufficient for legacy authority and
 * certificate signatures, which is why the raw-digest path exists (ADR-004).
 * tm_rsa_p1_sha256_verify is the same contract under SHA-256.
 */
int tm_rsa_p1_sha1_verify (const uint8_t * pub_der, size_t dlen,
                           const void * msg, size_t n, const uint8_t * sig,
                           size_t slen);

/**
 * @brief Verifies a directory-style RSA signature over msg under SHA-256.
 * @param pub_der The public key as a PKCS#1 RSAPublicKey in ASN.1 DER (in: dlen
 *                bytes).
 * @param dlen DER length (in: bytes).
 * @param msg The signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig The signature (in: slen bytes).
 * @param slen Signature length (in: bytes).
 * @return 0 when sig verifies under SHA-256, DigestInfo or raw-digest form; -1
 * when it does not verify, when the DER does not parse, when the backend fails,
 * or when no backend is installed.
 */
int tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen,
                             const void * msg, size_t n, const uint8_t * sig,
                             size_t slen);

/**
 * @brief The digest of an RSA public key: SHA-1 over the PKCS#1 DER blob,
 * unchanged.
 * @param rsapub_der_pkcs1 The DER-encoded PKCS#1 RSAPublicKey (in: n bytes,
 *                         exactly as the network sent it).
 * @param n DER length (in: bytes).
 * @param out Where the digest goes (out: 20 bytes, TM_SHA1_LEN).
 * @return 0 on success; -1 when no backend is installed or the SHA-1 backend
 * fails. This only forwards to tm_sha1, so the DER is never parsed; on a
 * successful hash, a malformed key still gets a digest.
 */
int tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n,
                     uint8_t out[20]);

/* key base64 etc. live in util */
#endif
