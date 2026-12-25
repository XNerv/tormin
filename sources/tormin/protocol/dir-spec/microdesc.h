/**
 * @file
 * @brief Declares microdescriptor records, parsing, and batched fetching.
 *
 * One tm_microdesc represents one relay netdoc from
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md: the ntor
 * circuit-extension key KP_ntor, the ed25519 identity, the RSA identity digest,
 * and exit-policy views. The RSA digest prevents microdescriptor collisions and
 * is also passed to ntor key derivation and circuit hop state; see
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:id:rsa1024.
 *
 * tm_microdesc_parse() adopts its document buffer unchanged. Fetch and cache
 * paths remove trailing LF (line feed) bytes, add one LF, and then verify
 * SHA-256 (Secure Hash Algorithm 256-bit), as described in
 * docs/decisions/ADR-008-md-batching.md. Release every out slot from fetch
 * individually with tm_microdesc_free(), including after a partial failure.
 */
#ifndef TORMIN_MICRODESC_H
#define TORMIN_MICRODESC_H
#include <stdint.h>
#include "../common/util.h"
#include "policy.h"

/**
 * @brief One parsed microdescriptor: identity keys, port and policy views,
 * owned raw document.
 */
typedef struct
{
    /**
     * @brief ntor onion key KP_ntor, 32 bytes - the circuit-extension key of
     * this relay, from the ntor-onion-key line (unpadded base64 for methods 30
     * and later; see docs/torspec/spec/dir-spec/computing-microdescriptors.md
     * (#item:ntor-onion-key)).
     */
    uint8_t ntor_onion[32];

    /**
     * @brief Set after the fixed-length decoder produced exactly 32 bytes for
     * an ntor-onion-key line; initially 0. Decoder errors are not independently
     * rejected, and a later length-check failure does not clear the flag.
     */
    int has_ntor;

    /**
     * @brief ed25519 master identity key, 32 bytes, from the id ed25519 line
     * (unpadded base64; see
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md
     * (#item:id:ed25519)).
     */
    uint8_t ed_pub[32];

    /**
     * @brief Set after the fixed-length decoder produced exactly 32 bytes for
     * an id ed25519 line; initially 0. Decoder errors are not independently
     * rejected, and a later length-check failure does not clear the flag.
     */
    int has_ed;

    /**
     * @brief RSA identity digest, 20 bytes - SHA1(DER(KP_relayid_rsa)), where
     * DER means Distinguished Encoding Rules. The id rsa1024 line supplies the
     * unpadded base64 value. The specification includes it to prevent
     * collisions; this implementation also uses it in ntor and circuit state.
     */
    uint8_t rsa_id_digest[20];

    /**
     * @brief Set after the fixed-length decoder produced the 20-byte digest for
     * an id rsa1024 line; initially 0. Decoder errors are not independently
     * rejected, and a later length-check failure does not clear the flag.
     * Circuit code selects ntor-v3 only when has_ed is set and this flag is
     * clear.
     */
    int has_rsa_digest;

    /**
     * @brief Ordered policy view populated by tm_policy_add() from each
     * recognized p accept|reject payload. The specification defines p as a port
     * summary, not a full descriptor exit-policy list; see
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p and
     * docs/decisions/ADR-011-exit-policy.md.
     */
    tm_policy pol;

    /**
     * @brief Port ranges parsed from p accept lines - the compact
     * path-selection view. Heap-owned by md, released by tm_microdesc_free(),
     * and NULL when no ranges have been appended.
     */
    tm_port_range * accept;

    /**
     * @brief Element count of accept.
     */
    size_t n_accept;

    /**
     * @brief Port ranges parsed from p reject lines - the compact
     * path-selection view. Heap-owned by md, released by tm_microdesc_free(),
     * and NULL when no ranges have been appended.
     */
    tm_port_range * reject;

    /**
     * @brief Element count of reject.
     */
    size_t n_reject;

    /**
     * @brief Owned document bytes, kept so the record can be re-digested to
     * verify; freed with the record. Parse adopts rather than copies the
     * buffer; fetch and cache paths store the normalized document.
     */
    char * raw;

    /**
     * @brief Byte length of raw, excluding the NUL sentinel. For direct parse
     * this is len; fetch/cache records include the appended LF.
     */
    size_t raw_len;
} tm_microdesc;

/**
 * @brief Release the policy engine, port views and the adopted document,
 * zeroing the record.
 * @param md Microdescriptor (in/out; must be non-NULL; policy, port arrays and
 *           raw are freed; the record is zeroed and reusable).
 * @see tm_microdesc_parse()
 */
void tm_microdesc_free (tm_microdesc * md);

/**
 * @brief Parse one microdesc netdoc line by line into a zeroed record.
 * @param md Microdescriptor (out; must not own prior allocations; zeroed first,
 *           then filled from recognized items; unknown lines are ignored).
 * @param doc Document bytes (in; ownership adopted - md->raw aliases this
 *            malloc-allocated, NUL-terminated buffer and tm_microdesc_free()
 *            releases it; do not free it separately. The buffer is not copied
 *            or normalized here).
 * @param len Byte count (in; spans doc before its NUL sentinel).
 * @return 0 after scanning the document. Malformed key lines and port lists are
 *         ignored; presence flags are set only by the fixed-length decoder. A
 *         failed tm_policy_add() for a reject line resets the policy to
 *         deny-all; a failed accept-line call is ignored and may leave a
 *         partial policy. -1 when growing the accept or reject compact array
 *         fails. The adopted document and any allocations made before failure
 *         remain owned by md on either result; call tm_microdesc_free() to
 *         release them.
 */
int tm_microdesc_parse (tm_microdesc * md, const char * doc, size_t len);

/**
 * @brief Fetch and digest-verify microdescriptors for n digests, batched into
 * /tor/micro/d/ URLs.
 * @param digests Wanted digest rows (in; n rows of 32-byte SHA-256 digests;
 *                need not be sorted. Borrowed for the call and not modified;
 *                each batch is sorted in a private copy).
 * @param n Digest and out-slot count (in; nonnegative; requests are split into
 *          batches of TOR_MD_BATCH_MAX).
 * @param out Result array (out; n slots parallel to digests; zeroed at entry
 *            without releasing prior allocations; filled slots own their
 *            documents and must each be released with tm_microdesc_free(),
 *            including after a partial failure).
 * @param use_cache Cache mode (in; nonzero consults and fills the byte-store
 *                  cache; zero bypasses it. Cache write failures are ignored).
 * @return 0 when every slot holds a digest-verified document; -1 when a full
 *         candidate-directory pass for a batch fills no slot. Previously filled
 *         slots remain owned by out. Digest verification precedes parsing: a
 *         verified match counts as filled even if tm_microdesc_parse() returns
 *         -1.
 */
int tm_microdesc_fetch (const uint8_t (*digests)[32], int n, tm_microdesc * out,
                        int use_cache);

#endif
