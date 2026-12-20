/**
 * @file
 * @brief Internal crypto API of the tor-spec handshakes: hashes, HMAC, HKDF,
 * AES-CTR, X25519, Ed25519, and the RSA verify and digest pair.
 * Widths are fixed: each digest, key and signature size is a TM_*_LEN macro
 * below, buffers are plain byte arrays the caller owns, and no function here
 * allocates on the caller behalf.
 * Every function is a dispatcher through the backend crypto table (ADR-013):
 * 0 on success, -1 (NULL for a handle creator) when no backend is installed
 * or the backend reports failure, and no OpenSSL type ever reaches a caller.
 * Spec framing the hooks do not cover - the MAC prefix, the one-shot CTR,
 * the DER digest - lives in the matching .c file. */
#ifndef TORMIN_CRYPTO_H
#define TORMIN_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

/** @brief Bytes in a SHA-1 digest, the width of out[20]. */
#define TM_SHA1_LEN 20

/** @brief Bytes in a SHA-256 digest, width of out[32]. */
#define TM_SHA256_LEN 32

/** @brief Bytes in an Ed25519 public key (ID, onion key). */
#define TM_ED_PUB_LEN 32

/** @brief Bytes in an Ed25519 signature, width of sig. */
#define TM_ED_SIG_LEN 64

/** @brief Fills dst with n bytes from the backend CSPRNG, or aborts the
 * process.
 * @param dst Where the random bytes go (out: n bytes).
 * @param n How many bytes to draw (in).
 * @warning Fail-stop by design: with no backend installed, or when its
 * random hook fails, this calls abort() rather than return weak bytes
 * (docs/torspec/spec/tor-spec/preliminaries.md:97-103, ADR-013). There is no
 * status to inspect, so a caller cannot fall back and must not claim it can. */
void tm_rand (void * dst, size_t n);

/** @brief One-shot SHA-1 of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 20 bytes, TM_SHA1_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend fails.
 * After -1, out is not a digest and must not be read.
 * @note Kept only where the spec still requires SHA-1: relay identity
 * digests and legacy RSA signatures. Do not pick it for new hashing
 * (docs/torspec/spec/tor-spec/preliminaries.md:110-114). */
int tm_sha1 (const void * msg, size_t n, uint8_t out[20]);

/** @brief One-shot SHA-256 of msg into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend
 * fails. After -1, out must not be read. */
int tm_sha256 (const void * msg, size_t n, uint8_t out[32]);

/** @brief One-shot SHAKE256 extendable output: squeezes outlen bytes of msg
 * into out.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the squeezed bytes go (out: outlen bytes).
 * @param outlen How many bytes to squeeze (in); one call takes one width.
 * @return 0 on success; -1 when no backend is installed or the backend XOF
 * fails. After -1, out must not be read. */
int tm_shake256 (const void * msg, size_t n, uint8_t * out, size_t outlen);

/** @brief One-shot SHA3-256 of msg into out: the hash behind every ntor-v3 H
 * and MAC.
 * @param msg The bytes to hash (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend
 * fails. After -1, out must not be read. */
int tm_sha3_256 (const void * msg, size_t n, uint8_t out[32]);

/** @brief Ongoing SHA-1 or SHA3-256 digest state, fed piece by piece.
 * Made by tm_md_new_sha1 or tm_md_new_sha3_256, fed by tm_md_update,
 * finished by tm_md_final, snapshotted by tm_md_digest_now, released by
 * tm_md_free. The layout belongs to the backend: never dereference one, and
 * duplicate one only with tm_md_clone. */
typedef struct tm_md tm_md;

/** @brief Opens a fresh incremental SHA-1 context.
 * @return A handle to feed with tm_md_update, or NULL when no backend is
 * installed or the backend cannot build its context. A NULL handle needs no
 * releasing. */
tm_md * tm_md_new_sha1 (void);

/** @brief Opens a fresh incremental SHA3-256 context, the hash ntor-v3 MACs are
 * built from.
 * @return A handle to feed with tm_md_update, or NULL when no backend is
 * installed or the backend cannot build its context. A NULL handle needs no
 * releasing. */
tm_md * tm_md_new_sha3_256 (void);

/** @brief Appends msg to a running digest.
 * @param md The digest to extend (in/out: it keeps accumulating and is not
 *           released here).
 * @param msg The bytes to append (in: n bytes; not read when n is 0).
 * @param n How many bytes to append (in).
 * @return 0 on success, including the zero-length call; -1 when no backend
 * is installed or the backend rejects the update. */
int tm_md_update (tm_md * md, const void * msg, size_t n);

/** @brief Writes the digest of everything fed so far into out.
 * @param md The digest to finish (in/out: consumed, feed it nothing more, and
 *           it stays allocated until tm_md_free).
 * @param out Where the digest goes (out).
 * @param cap Capacity of out (in: at least 20 for a SHA-1 handle, 32 for a
 *            SHA3-256 handle).
 * @return 0 on success; -1 when no backend is installed or cap is smaller
 * than the digest this handle was created for. */
int tm_md_final (tm_md * md, uint8_t * out, size_t cap);

/** @brief Snapshot of a running digest: writes the digest so far and leaves the
 * state alone.
 * @param md The digest to read (in: still usable afterwards, which is what
 *           makes this the rolling-digest call).
 * @param out Where the digest goes (out).
 * @param cap Capacity of out (in: at least 20 for a SHA-1 handle, 32 for a
 *            SHA3-256 handle).
 * @return 0 on success; -1 when no backend is installed, the internal clone
 * fails, or cap is too small. */
int tm_md_digest_now (tm_md * md, uint8_t * out, size_t cap);

/** @brief Duplicates a running digest so both copies keep accumulating apart
 * from each other.
 * @param md The digest to copy (in: unchanged).
 * @return An independent handle the caller must release with tm_md_free, or
 * NULL when no backend is installed or the copy fails. */
tm_md * tm_md_clone (const tm_md * md);

/** @brief Releases a digest handle and forgets it.
 * @param md The handle to release (in/out: freed; NULL is ignored). */
void tm_md_free (tm_md * md);

/** @brief One-shot HMAC-SHA256 of msg under key: the H(x,t) of ntor-v2, where
 * the tag plays the key.
 * @param key The HMAC key (in: klen bytes; ntor-v2 hands in a tag string and
 *            its strlen).
 * @param klen Key length (in: bytes).
 * @param msg The message to authenticate (in: n bytes).
 * @param n Message length (in: bytes).
 * @param out Where the MAC goes (out: 32 bytes, TM_SHA256_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend
 * cannot produce a full 32-byte tag. */
int tm_hmac_sha256 (const uint8_t * key, size_t klen, const void * msg,
                    size_t n, uint8_t out[32]);

/** @brief Derives outlen bytes from key_seed with the backend HKDF-SHA256: the
 * KDF-RFC5869 of the ntor key expansion.
 * @param key_seed The seed to expand (in: klen bytes; ntor hands in a
 *                 tag-derived KEY_SEED).
 * @param klen Seed length (in: bytes).
 * @param info The context string (in: ilen bytes; ntor passes M_EXPAND and its
 *             strlen).
 * @param ilen Info length (in: bytes).
 * @param out Where the key material goes (out: outlen bytes).
 * @param outlen How many bytes to derive (in).
 * @return 0 on success; -1 when no backend is installed or the backend KDF
 * fails.
 * @note Which HKDF step runs, and with what salt, is the public hook
 * contract (include/tormin/tormin.h:567-579); ntor gives it an
 * already-extracted seed and the expand tag as info. */
int tm_kdf_rfc5869 (const uint8_t * key_seed, size_t klen, const uint8_t * info,
                    size_t ilen, uint8_t * out, size_t outlen);

/** @brief The Tor MAC framing: SHA3-256 over the ENCAP-prefixed key followed by
 * msg.
 * @param key The MAC key (in: klen bytes; ENCAP prefixes it with its length as
 *            8 big-endian bytes).
 * @param klen Key length (in: bytes).
 * @param msg The message to authenticate (in: n bytes, appended unchanged).
 * @param n Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes).
 * @return 0 on success; -1 when no backend is installed or the framing buffer
 * cannot grow.
 * @note This is the tag-less core ENCAP(k)|m of the ntor-v3 MAC(k,msg,t):
 * the domain-separation tag is prepended by the helpers in
 * sources/tormin/protocol/tor-spec/ntor.c, not here. */
int tm_mac_sha3 (const uint8_t * key, size_t klen, const void * msg, size_t n,
                 uint8_t out[32]);

/** @brief Ongoing AES-CTR keystream handle: one object is one keystream.
 * Made by tm_aes_ctr_new or tm_aes256_ctr_new, advanced only by
 * tm_aes_ctr_crypt, released by tm_aes_ctr_free; the layout belongs to the
 * backend.
 * @note One stream per hop and direction, kept for the life of the circuit:
 * the counter keeps counting across cells and is never re-initialised per
 * cell (ADR-007, and the rolling note at
 * sources/tormin/protocol/tor-spec/crypto.c:160). */
typedef struct tm_aes tm_aes;

/** @brief One-shot AES-256-CTR: XORs in into out under key, counting up from an
 * all-zero counter block.
 * @param key The 256-bit key (in: 32 bytes).
 * @param out Where the result goes (out: n bytes).
 * @param in The bytes to transform (in: n bytes; encrypt and decrypt are the
 *           same call).
 * @param n Byte count (in).
 * @return 0 on success; -1 when no backend is installed or the backend
 * returns a byte count other than n. */
int tm_aes_ctr_oneshot (const uint8_t key[32], uint8_t * out,
                        const uint8_t * in, size_t n);

/** @brief Opens a rolling AES-128-CTR keystream from a 16-byte key, counting up
 * from zero.
 * @param key The 128-bit key (in: 16 bytes; the circuit cipher width of Kf and
 *            Kb).
 * @return A stream to advance with tm_aes_ctr_crypt, or NULL when no backend
 * is installed or the backend cannot set it up. Release it with
 * tm_aes_ctr_free. */
tm_aes * tm_aes_ctr_new (const uint8_t key[16]);

/** @brief Opens a rolling AES-256-CTR keystream from a 32-byte key, counting up
 * from zero.
 * @param key The 256-bit key (in: 32 bytes; the width the onion-service
 *            end-to-end streams expand Kf and Kb to).
 * @return A stream to advance with tm_aes_ctr_crypt, or NULL when no backend
 * is installed or the backend cannot set it up. Release it with
 * tm_aes_ctr_free. */
tm_aes * tm_aes256_ctr_new (const uint8_t key[32]);

/** @brief AES-256-CTR with an explicit initial counter block: the descriptor
 * envelope STREAM(iv,k) XOR.
 * @param key The 256-bit key (in: 32 bytes).
 * @param iv The initial counter block (in: 16 bytes, typically the SECRET_IV of
 *           the descriptor envelope).
 * @param out Where the result goes (out: n bytes).
 * @param in The bytes to transform (in: n bytes).
 * @param n Byte count (in).
 * @return 0 on success; -1 when no backend is installed or the backend
 * transform fails or comes up short. */
int tm_aes256_ctr_iv (const uint8_t key[32], const uint8_t iv[16],
                      uint8_t * out, const uint8_t * in, size_t n);

/** @brief Advances this keystream by n bytes, XORing in into out at the current
 * counter position.
 * @param aes The rolling stream (in/out: its counter moves forward by n).
 * @param in The bytes to transform (in: n bytes).
 * @param n Byte count (in).
 * @param out Where the result goes (out: n bytes).
 * @return 0 on success; -1 when no backend is installed or the backend returns
 * a byte count other than n. Nothing here rewinds the counter.
 * @note One object per hop and direction, for the life of the circuit: the
 * keystream keeps counting across cells and is never reset per cell
 * (ADR-007). */
int tm_aes_ctr_crypt (tm_aes * aes, const uint8_t * in, size_t n,
                      uint8_t * out);

/** @brief Releases a rolling keystream handle.
 * @param aes The stream to release (in/out: freed; NULL is ignored). */
void tm_aes_ctr_free (tm_aes * aes);

/** @brief Generates an X25519 keypair into priv and pub.
 * @param priv Where the secret goes (out: 32 bytes).
 * @param pub Where the public value goes (out: 32 bytes).
 * @return 0 on success; -1 when no backend is installed or the provider
 * fails, in which case neither buffer may be used. */
int tm_x25519_keygen (uint8_t priv[32], uint8_t pub[32]);

/** @brief The Diffie-Hellman step EXP(priv,pub): the shared secret into out.
 * @param out Where the shared secret goes (out: 32 bytes).
 * @param priv Our private value (in: 32 bytes).
 * @param pub The peer public value (in: 32 bytes).
 * @return 0 on success; -1 when no backend is installed or the provider fails.
 * @warning An all-zero result is a legal return here and a fatal handshake
 * error for the caller: every ntor path tests is_all_zero before using the
 * secret, as the spec requires. */
int tm_x25519_scalarmult (uint8_t out[32], const uint8_t priv[32],
                          const uint8_t pub[32]);

/** @brief Generates an Ed25519 identity keypair.
 * @param seed Where the secret seed goes (out: 32 bytes; it is also the signing
 *             key tm_ed25519_sign wants).
 * @param pub Where the public key goes (out: 32 bytes, TM_ED_PUB_LEN).
 * @return 0 on success; -1 when no backend is installed or the provider
 * cannot produce both halves. */
int tm_ed25519_keygen (uint8_t seed[32], uint8_t pub[32]);

/** @brief Ed25519-signs msg under the key whose seed is seed.
 * @param seed The signing key seed (in: 32 bytes).
 * @param pub The matching public key (in: 32 bytes; the reference backend signs
 *            from the seed alone and never reads this).
 * @param msg The message to sign (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig Where the signature goes (out: 64 bytes, TM_ED_SIG_LEN).
 * @return 0 on success; -1 when no backend is installed or the backend fails
 * to produce a 64-byte signature. */
int tm_ed25519_sign (const uint8_t seed[32], const uint8_t pub[32],
                     const void * msg, size_t n, uint8_t sig[64]);

/** @brief Checks an Ed25519 signature against pub.
 * @param pub The claimed signer public key (in: 32 bytes, TM_ED_PUB_LEN).
 * @param msg The signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig The signature to check (in: 64 bytes, TM_ED_SIG_LEN).
 * @return 0 when sig verifies; -1 when it does not, when pub is not a usable
 * key, or when no crypto backend is installed. Like every int here it is
 * tested against 0, so a nonzero value is a rejection, never a count. */
int tm_ed25519_verify (const uint8_t pub[32], const void * msg, size_t n,
                       const uint8_t sig[64]);

/** @brief Verifies a directory-style RSA signature over msg under SHA-1.
 * @param pub_der The public key as a PKCS#1 RSAPublicKey in ASN.1 DER (in: dlen
 *                bytes).
 * @param dlen DER length (in: bytes).
 * @param msg The signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig The signature (in: slen bytes).
 * @param slen Signature length (in: bytes).
 * @return 0 when sig verifies, either as a PKCS#1 DigestInfo signature or in
 * the raw-digest form the authorities actually produce; -1 when it does not
 * verify, when the DER does not parse, or when no backend is installed.
 * @note DigestInfo-only verification rejects real consensus and
 * extra-certificate signatures, which is why the raw-digest path exists
 * (ADR-004). tm_rsa_p1_sha256_verify is the same contract under SHA-256. */
int tm_rsa_p1_sha1_verify (const uint8_t * pub_der, size_t dlen,
                           const void * msg, size_t n, const uint8_t * sig,
                           size_t slen);

/** @brief Verifies a directory-style RSA signature over msg under SHA-256.
 * @param pub_der The public key as a PKCS#1 RSAPublicKey in ASN.1 DER (in: dlen
 *                bytes).
 * @param dlen DER length (in: bytes).
 * @param msg The signed message (in: n bytes).
 * @param n Message length (in: bytes).
 * @param sig The signature (in: slen bytes).
 * @param slen Signature length (in: bytes).
 * @return 0 when sig verifies under SHA-256, DigestInfo or raw-digest form;
 * -1 when it does not verify, when the DER does not parse, or when no
 * backend is installed. */
int tm_rsa_p1_sha256_verify (const uint8_t * pub_der, size_t dlen,
                             const void * msg, size_t n, const uint8_t * sig,
                             size_t slen);

/** @brief The digest of an RSA public key: SHA-1 over the PKCS#1 DER blob,
 * unchanged.
 * @param rsapub_der_pkcs1 The DER-encoded PKCS#1 RSAPublicKey (in: n bytes,
 *                         exactly as the network sent it).
 * @param n DER length (in: bytes).
 * @param out Where the digest goes (out: 20 bytes, TM_SHA1_LEN).
 * @return 0 on success; -1 when no backend is installed. This only forwards
 * to tm_sha1, so the DER is never parsed and a malformed key still gets a
 * digest. */
int tm_sha1_der_rsa (const uint8_t * rsapub_der_pkcs1, size_t n,
                     uint8_t out[20]);

/* key base64 etc. live in util */
#endif
