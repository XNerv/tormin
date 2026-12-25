/**
 * @file
 * @brief Internal cryptographic API used by tor-spec and rend-spec protocol
 * code: hashes, HMAC (hash-based message authentication code), HKDF (HMAC-based
 * extract-and-expand key-derivation function), AES-CTR (Advanced Encryption
 * Standard in counter mode), X25519, Ed25519, and RSA (Rivest-Shamir-Adleman)
 * signature verification and public-key digest helpers.
 * Fixed digest, key and signature widths use TM_*_LEN macros where defined;
 * TM (tormin module tag) is the module prefix. Variable-length outputs use
 * explicit sizes. Output byte arrays are owned by
 * the caller. Opaque handle creators allocate backend state that the caller
 * releases with the matching free function; no output byte buffer is allocated
 * for the caller.
 * The int entry points use 0 for success and nonzero for failure; a missing
 * backend returns -1. Direct backend forwards preserve the backend status (the
 * reference backend uses -1), except where a block documents wrapper-specific
 * behavior. Handle creators use NULL for failure. tm_rand is fail-stop, while
 * the release functions return void. No OpenSSL type reaches a caller.
 * Notation: MAC (message authentication code); KDF (key-derivation function);
 * CSPRNG (cryptographically secure pseudorandom
 * number generator); XOF (extendable-output function); PRK (pseudorandom key);
 * IKM (input keying material); ENCAP (length-prefix encapsulation); IV
 * (initial counter block); DER (Distinguished Encoding Rules); ASN.1
 * (Abstract Syntax Notation One); PKCS#1 (Public-Key Cryptography Standards
 * #1); DigestInfo (ASN.1 digest algorithm identifier and digest wrapper).
 * CM (client handshake message), MSG (encrypted message field), and SM
 * (server handshake message) retain their specification names; Kf/Kb
 * (forward/backward circuit keys); HS (hidden service); EXP (Curve25519 ECDH
 * shared-secret operation); STREAM(iv,k) (stream-cipher XOR). The wrapper
 * code in sources/tormin/protocol/tor-spec/crypto.c supplies the MAC length
 * prefix and the all-zero counter for one-shot CTR. The RSA digest helper
 * hashes caller-supplied bytes intended as RSA public-key DER without parsing
 * or validating them.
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
 * @brief Bytes in an Ed25519 public key, such as a relay identity key.
 */
#define TM_ED_PUB_LEN 32

/**
 * @brief Bytes in an Ed25519 signature.
 */
#define TM_ED_SIG_LEN 64

/**
 * @brief Fills the destination buffer with n bytes from the backend CSPRNG.
 * @param dst Destination buffer (out: n bytes).
 * @param n How many bytes to draw (in: bytes).
 * @warning With no backend installed, this calls abort(). Otherwise it forwards
 * to the backend rand hook; the backend contract requires abort() on CSPRNG
 * failure. There is no status to inspect, so a caller cannot fall back and must
 * not claim it can (include/tormin/tormin.h;
 * docs/torspec/spec/tor-spec/preliminaries.md#random-values).
 */
void tm_rand (void * dst, size_t n);

/**
 * @brief One-shot SHA-1 of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 20 bytes, TM_SHA1_LEN).
 * @return 0 on success; -1 when no backend is installed; nonzero on backend
 * failure (the reference backend uses -1). After a failure, out is undefined
 * and must not be read.
 * @note Retained for Tor's legacy SHA-1 uses, including relay identity and RSA
 * key digests and legacy RSA signatures. Do not pick it for new hashing
 * (docs/torspec/spec/tor-spec/preliminaries.md#hash).
 */
int tm_sha1 (const void * msg, size_t n, uint8_t out[20]);

/**
 * @brief One-shot SHA-256 of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed; nonzero on backend
 * failure (the reference backend uses -1). After a failure, out is undefined
 * and must not be read.
 */
int tm_sha256 (const void * msg, size_t n, uint8_t out[32]);

/**
 * @brief One-shot SHAKE256 XOF (extendable-output function): writes outlen
 * bytes of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the squeezed bytes go (out: outlen bytes).
 * @param outlen How many bytes to squeeze (in: bytes); one call takes one
 *               width.
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend XOF fails (the reference backend uses -1). After a failure, out is
 * undefined and must not be read.
 */
int tm_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen);

/**
 * @brief One-shot SHA3-256 of msg into out: the hash behind every ntor-v3 H and
 * MAC.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed; nonzero on backend
 * failure (the reference backend uses -1). After a failure, out is undefined
 * and must not be read.
 */
int tm_sha3_256 (const void * msg, size_t n, uint8_t out[32]);

/**
 * @brief Opaque ongoing digest state for SHA-1 or SHA3-256 use, fed piece by
 * piece.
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
 * @brief Opens a fresh incremental digest context intended for SHA3-256 use.
 * @return A handle to feed with tm_md_update, or NULL when no backend is
 * installed or the backend cannot build its context. The caller owns a non-NULL
 * handle and must release it with tm_md_free; NULL needs no release.
 * @note Selector caveat: the current definition passes 1 to md_new, namely
 * TORMIN_HASH_SHA256, whereas include/tormin/tormin.h defines
 * TORMIN_HASH_SHA3_256 as 2. This is outside the md_new selector contract;
 * the reference backend maps nonzero selectors to SHA3-256
 * (sources/tormin-cli/backends/crypto/openssl.c).
 */
tm_md * tm_md_new_sha3_256 (void);

/**
 * @brief Appends msg to a running digest.
 * @param md The digest to extend (in/out: a valid handle whose state advances
 *           on success; it is not released here).
 * @param msg The bytes to append (in: n bytes; may be NULL when n is zero).
 * @param n How many bytes to append (in: bytes).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend rejects the update. With a registered backend, the reference
 * implementation accepts a zero-length update.
 */
int tm_md_update (tm_md * md, const void * msg, size_t n);

/**
 * @brief On success, writes the digest of everything fed so far into out and
 * finishes the running state.
 * @param md The digest to finish (in/out: on success the running state is
 *           consumed, but the handle stays allocated until tm_md_free).
 * @param out Where the digest goes (out: 20 bytes for SHA-1 or 32 bytes for
 *            SHA3-256).
 * @param cap Capacity of out (in: bytes; at least 20 for a SHA-1 handle, 32 for
 *            a SHA3-256 handle).
 * @return 0 on success; -1 when no backend is installed; nonzero on failure,
 * including insufficient cap or backend finalization/output-length failure.
 * After a failure, out is undefined and must not be read.
 * @note The reference backend checks cap before finalizing; insufficient cap
 * leaves the running state unfinalized.
 * @see tm_md_digest_now, tm_md_clone, tm_md_free
 */
int tm_md_final (tm_md * md, uint8_t * out, size_t cap);

/**
 * @brief Takes a snapshot of a running digest without ending its state.
 * @param md The digest to read (in: a valid handle; the reference backend
 *           leaves the original state usable afterwards).
 * @param out Where the digest goes (out: 20 bytes for SHA-1 or 32 bytes for
 *            SHA3-256).
 * @param cap Capacity of out (in: bytes; at least 20 for a SHA-1 handle, 32 for
 *            a SHA3-256 handle).
 * @return 0 on success; -1 when no backend is installed; nonzero on failure,
 * including clone, finalization, or capacity failure. After a failure, out is
 * undefined and must not be read.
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
 * @brief One-shot HMAC-SHA256 of msg under key: H(x,t) (ntor-v2 HMAC-SHA256
 * with message x and key t), where the tag plays the key.
 * @param key The HMAC key (in: klen bytes; ntor-v2 hands in a tag string and
 *            its strlen).
 * @param klen Key length (in: bytes).
 * @param msg The message to authenticate (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the MAC goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend HMAC fails. The reference backend also fails if its tag length is
 * not 32 bytes (the reference backend uses -1). After a failure, out is
 * undefined and must not be read.
 */
int tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg,
                    size_t n, uint8_t out[32]);

/**
 * @brief Derives outlen bytes with HKDF-SHA256 Expand (RFC 5869).
 * @param key_seed PRK (pseudorandom key), already extracted from the original
 *                 secret (in: klen bytes).
 * @param klen Seed length (in: bytes).
 * @param info The context string (in: ilen bytes; ntor passes M_EXPAND and its
 *             strlen).
 * @param ilen Info length (in: bytes).
 * @param out Where the key material goes (out: outlen bytes).
 * @param outlen How many bytes to derive (in: bytes).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend KDF fails (the reference backend uses -1). After a failure, out is
 * undefined and must not be read.
 * @note The backend hook performs Expand only; the caller must perform Extract
 * first (include/tormin/tormin.h). For ntor-v2, key_seed is
 * H(secret_input,t_key), the Extract result with salt=t_key and
 * IKM (input keying material) = secret_input, and info is M_EXPAND
 * (docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-rfc5869).
 */
int tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                    size_t ilen, uint8_t * out, size_t outlen);

/**
 * @brief Computes the rend-spec MAC core: SHA3-256 over ENCAP(key), followed
 * by msg, without a domain-separation tag.
 * @param key The MAC key (in: klen bytes; ENCAP prefixes it with its length as
 *            8 big-endian bytes).
 * @param klen Key length (in: bytes).
 * @param msg The message to authenticate (in: n bytes, appended unchanged).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes).
 * @return 0 on success; -1 when digest context creation fails (including no
 * backend); 1 when an update or finalization fails. The current wrapper uses
 * logical OR, so later steps are short-circuited after the first failure. The
 * wrapper calls tm_md_free(md) before returning whenever context creation
 * succeeds. After a nonzero return, out must not be used.
 * @note ENCAP(key) is the 8-byte big-endian key length followed by key, as in
 * MAC(key=k, message=m) (docs/torspec/spec/rend-spec/overview.md#cryptography).
 * The ntor-v3 MAC(k,msg,t) additionally prefixes ENCAP(tag) and is implemented
 * separately in sources/tormin/protocol/tor-spec/ntor.c
 * (docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3).
 * @note The digest selector caveat for tm_md_new_sha3_256 also applies here.
 * @note The current definition shifts native size_t klen directly. The shift
 * counts reach 56; on any target whose promoted type is narrower than 64
 * bits, some shifts are undefined. Thus 32-bit size_t targets are not
 * portable for the 8-byte ENCAP encoding.
 */
int tm_mac_sha3 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                 uint8_t out[32]);

/**
 * @brief Opaque ongoing AES-CTR keystream handle: one object is one keystream.
 * Made by tm_aes_ctr_new or tm_aes256_ctr_new, advanced only by
 * tm_aes_ctr_crypt, and released by tm_aes_ctr_free; the layout belongs to the
 * backend. Do not reuse one object for independent streams.
 * @note One stream per hop and direction, kept for the life of the circuit: the
 * keystream position keeps advancing across cells and is never re-initialised
 * per cell (docs/decisions/ADR-007-rolling-keystream.md; the rolling note at
 * sources/tormin/protocol/tor-spec/crypto.c).
 */
typedef struct tm_aes tm_aes;

/**
 * @brief One-shot AES-256-CTR with an all-zero initial counter block: XORs in
 * into out under key. ntor-v3 CM and MSG use this operation
 * (docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3).
 * @param key The 256-bit key (in: 32 bytes).
 * @param out Where the result goes (out: n bytes).
 * @param in The bytes to transform (in: n bytes; encryption and decryption are
 *           the same operation).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend transform fails. The reference backend also fails if its output
 * length differs from n (the reference backend uses -1). After a failure, out
 * is undefined and must not be read.
 */
int tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out,
                        const uint8_t * in, size_t n);

/**
 * @brief Opens a rolling AES-128-CTR keystream from a 16-byte key, counting up
 * from zero.
 * @param key The 128-bit key (in: 16 bytes; the Kf/Kb width for legacy
 *            tor-spec circuit keys).
 * @return A stream to advance with tm_aes_ctr_crypt, or NULL when no backend is
 * installed or the backend cannot set it up. The caller owns a non-NULL stream
 * and must release it with tm_aes_ctr_free.
 */
tm_aes * tm_aes_ctr_new (const uint8_t key[16]);

/**
 * @brief Opens a rolling AES-256-CTR keystream from a 32-byte key, counting up
 * from zero.
 * @param key The 256-bit key (in: 32 bytes; the Kf/Kb width for onion-service
 *            end-to-end streams).
 * @return A stream to advance with tm_aes_ctr_crypt, or NULL when no backend is
 * installed or the backend cannot set it up. The caller owns a non-NULL stream
 * and must release it with tm_aes_ctr_free.
 */
tm_aes * tm_aes256_ctr_new (const uint8_t key[32]);

/**
 * @brief One-shot AES-256-CTR with an explicit initial counter block.
 * This is the STREAM(iv,k) primitive used for descriptor envelopes and by the
 * hs-ntor ENCRYPTED_DATA implementation. ntor-v3 CM and MSG instead use
 * tm_aes_ctr_oneshot() with an all-zero counter.
 * @param key The 256-bit key (in: 32 bytes).
 * @param iv The initial counter block (in: 16 bytes; SECRET_IV for descriptor
 *           envelopes, or another explicit block).
 * @param out Where the result goes (out: n bytes).
 * @param in The bytes to transform (in: n bytes).
 * @param n Byte count (in: bytes).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend transform fails. The reference backend also fails if its output
 * length differs from n (the reference backend uses -1). After a failure, out
 * is undefined and must not be read.
 * @note Descriptor envelopes use SECRET_IV as iv
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS). The
 * hs-ntor implementation also uses this function for ENCRYPTED_DATA
 * (docs/torspec/spec/rend-spec/introduction-protocol.md#NTOR-WITH-EXTRA-DATA).
 * ntor-v3 CM and MSG use tm_aes_ctr_oneshot() with an all-zero counter
 * (docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3).
 */
int tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16],
                      uint8_t * out, const uint8_t * in, size_t n);

/**
 * @brief Advances the keystream position by n bytes, XORing in into out.
 * @param aes The rolling stream (in/out: on success its keystream position
 *            advances by n bytes).
 * @param in The bytes to transform (in: n bytes).
 * @param n Byte count (in: bytes).
 * @param out Where the result goes (out: n bytes).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend transform fails. The reference backend also fails if its output
 * length differs from n (the reference backend uses -1). The wrapper does not
 * restore prior stream state after a failure. After a failure, out is undefined
 * and must not be read.
 * @note Callers must use one object per independent stream and direction.
 * Circuit users keep it for the life of the circuit and never reset it per cell
 * (docs/decisions/ADR-007-rolling-keystream.md).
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
 * @return 0 on success; -1 when no backend is installed; nonzero on provider
 * failure (the reference backend uses -1). After a failure, neither output may
 * be used; their contents are not guaranteed.
 * @note The reference backend leaves both buffers untouched on context or
 * key-generation failure and zeroes each non-NULL buffer on export or length
 * failure.
 */
int tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32]);

/**
 * @brief Computes the X25519 shared secret out = X25519(priv,pub).
 * @param out Where the shared secret goes (out: 32 bytes).
 * @param priv Our private value (in: 32 bytes).
 * @param pub The peer public value (in: 32 bytes).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * provider fails or rejects a key (the reference backend uses -1). After a
 * failure, out is undefined and must not be read.
 * @warning The dispatcher itself does not inspect for an all-zero shared
 * secret; callers must apply the protocol's validation. The ntor implementation
 * checks its file-local is_all_zero helper after the backend call and before
 * using the result (sources/tormin/protocol/tor-spec/ntor.c). In the spec's EXP
 * notation the handshake expressions list the peer public value before the
 * private value, while this prototype takes priv first.
 */
int tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                          const uint8_t pub[32]);

/**
 * @brief Generates an Ed25519 identity keypair.
 * @param seed Where the secret seed goes (out: 32 bytes; it is also the signing
 *             key tm_ed25519_sign wants).
 * @param pub Where the public key goes (out: 32 bytes, TM_ED_PUB_LEN).
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * provider cannot produce both halves (the reference backend uses -1). After a
 * failure, do not use either buffer; the reference backend does not guarantee
 * that both are cleared.
 * @note The reference backend checks both export calls but does not explicitly
 * verify their returned lengths. Context or key-generation failure leaves the
 * buffers untouched; export failure can leave partial output without scrubbing.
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
 * @return 0 on success; -1 when no backend is installed; nonzero when the
 * backend signing fails. The reference backend also fails if its signature
 * length is not 64 bytes (the reference backend uses -1). After a failure, sig
 * is undefined and must not be read.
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
 * usable key, when the backend fails, or when no crypto backend is installed.
 * A nonzero result is rejection or failure, not a byte count; the reference
 * backend uses -1.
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
 * the raw-digest form the authorities actually produce; -1 when no backend is
 * installed; nonzero when it does not verify, when the DER does not parse, or
 * when the backend fails (the reference backend uses -1).
 * @note DigestInfo-only verification is insufficient for directory-document
 * and RSA cross-certificate signatures, whose PKCS#1 v1.5 blocks omit the
 * digest algorithm identifier (docs/torspec/spec/dir-spec/netdoc.md#signing;
 * docs/torspec/spec/cert-spec.md#rsa-cross-cert;
 * docs/decisions/ADR-004-raw-digest-signatures.md).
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
 * when no backend is installed; nonzero when it does not verify, when the DER
 * does not parse, or when the backend fails (the reference backend uses -1).
 */
int tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen,
                             const void * msg, size_t n, const uint8_t * sig,
                             size_t slen);

/**
 * @brief Hashes caller-supplied bytes with SHA-1 as an RSA public-key digest.
 * The bytes are expected to be PKCS#1 DER but are hashed unchanged; this
 * function does not parse or validate DER.
 * @param rsapub_der_pkcs1 Bytes expected to be a DER-encoded PKCS#1
 *                         RSAPublicKey (in: n bytes; hashed unchanged).
 * @param n Expected encoded length (in: bytes).
 * @param out Where the digest goes (out: 20 bytes, TM_SHA1_LEN).
 * @return 0 on success; -1 when no backend is installed; nonzero on SHA-1
 * backend failure (the reference backend uses -1). After a failure, out is
 * undefined and must not be read. This only forwards to tm_sha1, so a malformed
 * key still gets a digest when hashing succeeds.
 * @note The expected input is DER(key) as defined in
 * docs/torspec/spec/tor-spec/preliminaries.md#rsa-digest; callers are
 * responsible for supplying the intended encoding.
 */
int tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n,
                     uint8_t out[20]);

/*
 * Key base64 helpers live in sources/tormin/protocol/common/util.h.
 */
#endif
