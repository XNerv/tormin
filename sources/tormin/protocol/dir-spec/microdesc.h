/**
 * @file
 * @brief Declares the microdescriptor record: relay keying, exit-policy view,
 * batch fetch.
 *
 * One tm_microdesc is one relay netdoc from
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md: the ntor
 * circuit-extension key, the ed25519 identity, an optional RSA digest kept only
 * as a collision guard, and the exit policy (both the compact accept/reject
 * port view and the full ordered engine).
 * tm_microdesc_parse adopts its document buffer unchanged; fetch and cache
 * paths verify SHA-256 digests after removing trailing LF bytes and adding one
 * LF (ADR-008). Release every out slot from fetch individually with
 * tm_microdesc_free, including after a partial failure.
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
     * this relay.
     */
    uint8_t ntor_onion[32];

    /**
     * @brief 1 when an ntor-onion-key line decoded to exactly 32 bytes.
     */
    int has_ntor;

    /**
     * @brief ed25519 master identity key, 32 bytes, from the id ed25519 line.
     */
    uint8_t ed_pub[32];

    /**
     * @brief 1 when an id ed25519 line decoded to exactly 32 bytes.
     */
    int has_ed;

    /**
     * @brief RSA identity digest, 20 bytes - SHA1(DER(KP_relayid_rsa)), kept
     * only so microdescriptors cannot collide.
     */
    uint8_t rsa_id_digest[20];

    /**
     * @brief 1 when an id rsa1024 line decoded its 20-byte digest (id rsa1024 =
     * SHA1(DER(K_rsa))).
     */
    int has_rsa_digest;

    /**
     * @brief Ordered policy engine populated from p accept|reject lines.
     */
    tm_policy pol;

    /**
     * @brief Port ranges parsed from p accept lines - the compact
     * path-selection view.
     */
    tm_port_range * accept;

    /**
     * @brief Element count of accept.
     */
    size_t n_accept;

    /**
     * @brief Port ranges parsed from p reject lines - the compact
     * path-selection view.
     */
    tm_port_range * reject;

    /**
     * @brief Element count of reject.
     */
    size_t n_reject;

    /**
     * @brief Owned document bytes, kept so the record can be re-digested to
     * verify; freed with the record.
     */
    char * raw;

    /**
     * @brief Byte length of raw; fetch/cache records include the appended LF.
     */
    size_t raw_len;
} tm_microdesc;

/**
 * @brief Release the policy engine, port views and the adopted document,
 * zeroing the record.
 * @param md Microdescriptor (in/out; must be non-NULL; policy, port arrays and
 *           raw are freed; the record is zeroed and reusable).
 * @see tm_microdesc_parse
 */
void tm_microdesc_free (tm_microdesc * md);

/**
 * @brief Parse one microdesc netdoc line by line into a zeroed record.
 * @param md Microdescriptor (out; must not own prior allocations; zeroed first,
 *           then filled from recognized items; unknown lines are ignored).
 * @param doc Document bytes (in; ownership adopted - md->raw aliases this
 *            malloc-allocated, NUL-terminated buffer and tm_microdesc_free
 *            releases it; do not free it separately. The buffer is not copied
 *            or normalized here).
 * @param len Byte count (in; spans doc before its NUL sentinel).
 * @return 0 after scanning the document. A failed tm_policy_add for a reject
 *         line resets the policy to deny-all; a failed accept-line call is
 *         ignored and may leave a partial policy. -1 when growing the accept or
 *         reject compact array fails. The adopted document remains owned by md
 *         on either result.
 */
int tm_microdesc_parse (tm_microdesc * md, const char * doc, size_t len);

/**
 * @brief Fetch and digest-verify microdescriptors for n digests, batched into
 * /tor/micro/d/ URLs.
 * @param digests Wanted digest rows (in; n rows of 32-byte SHA-256 digests;
 *                need not be sorted).
 * @param n Digest and out-slot count (in; nonnegative; requests are split into
 *          batches of TOR_MD_BATCH_MAX).
 * @param out Result array (out; n slots parallel to digests; zeroed at entry
 *            without releasing prior allocations; filled slots own their
 *            documents and must each be released with tm_microdesc_free,
 *            including after a partial failure).
 * @param use_cache Cache mode (in; nonzero consults and fills the on-disk
 *                  cache; zero bypasses it).
 * @return 0 when every slot holds a digest-verified document; -1 when a full
 *         candidate-directory pass for a batch fills no slot. Previously filled
 *         slots remain owned by out.
 */
int tm_microdesc_fetch (const uint8_t (*digests)[32], int n, tm_microdesc * out,
                        int use_cache);

#endif
