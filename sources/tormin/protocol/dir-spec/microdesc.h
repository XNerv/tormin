/**
 * @file
 * @brief Declares the microdescriptor record: relay keying, exit-policy view,
 * batch fetch.
 *
 * One tm_microdesc is one relay netdoc from
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md:
 * the ntor circuit-extension key, the ed25519 identity, an optional RSA digest
 * kept only as a collision
 * guard, and the exit policy (both the compact accept/reject port view and the
 * full ordered engine).
 * Before any prototype: parse ADOPTS its document buffer (md frees it), digests
 * are SHA-256 over bytes
 * normalized to exactly one trailing newline (ADR-008), and every out slot from
 * fetch is released
 * individually with tm_microdesc_free. */
#ifndef TORMIN_MICRODESC_H
#define TORMIN_MICRODESC_H
#include <stdint.h>
#include "../common/util.h"
#include "policy.h"

/** @brief One parsed microdescriptor: identity keys, port and policy views,
 * owned raw document. */
typedef struct
{
    /** @brief ntor onion key KP_ntor, 32 bytes - the circuit-extension key
     * of this relay. */
    uint8_t ntor_onion[32];
    /** @brief 1 when a ntor-onion-key line decoded to the full 32 bytes. */
    int has_ntor;
    /** @brief ed25519 master identity key, 32 bytes, from the id ed25519
     * line. */
    uint8_t ed_pub[32];
    /** @brief 1 when an id ed25519 line decoded to the full 32 bytes. */
    int has_ed;
    /** @brief RSA identity digest, 20 bytes - SHA1(DER(KP_relayid_rsa)),
     * kept only so microdescriptors cannot collide. */
    uint8_t rsa_id_digest[20];
    /** @brief 1 when an id rsa1024 line decoded its 20-byte digest (id
     * rsa1024 = SHA1(DER(K_rsa))). */
    int has_rsa_digest; /* id rsa1024 = SHA1(DER(K_rsa)) */
    /** @brief Full policy engine: every p accept|reject line, rules in
     * document order. */
    tm_policy pol;
    /** @brief Port ranges parsed from p accept lines - the compact
     * path-selection view. */
    tm_port_range * accept;
    size_t          n_accept /**< Element count of accept. */;
    /** @brief Port ranges parsed from p reject lines - the compact
     * path-selection view. */
    tm_port_range * reject;
    size_t          n_reject /**< Element count of reject. */;
    /** @brief Owned document bytes, kept so the record can be re-digested to
     * verify; freed with the record. */
    char * raw;
    /** @brief Byte length of raw, including the normalized trailing newline. */
    size_t raw_len;
} tm_microdesc;

/** @brief Release the policy engine, port views and the adopted document,
 * zeroing the record.
 * @param md Microdescriptor (in/out; raw freed - the buffer adopted by
 *           parse/fetch, kept by no one else; zeroed on return, reusable). */
void tm_microdesc_free (tm_microdesc * md);
/** @brief Parse one microdesc netdoc line by line into a zeroed record.
 * @param md Microdescriptor (out; zeroed first, then filled from recognized
 *           items; unknown lines are ignored).
 * @param doc Document bytes (in; ADOPTED - md->raw aliases it and
 *            tm_microdesc_free releases it, so callers must pass owned memory).
 * @param len Byte count (in; spans doc).
 * @return 0 when the document was consumed (a malformed reject summary
 * resets the policy to deny-all); -1 when growing a port-range array fails. */
int tm_microdesc_parse (tm_microdesc * md, const char * doc, size_t len);

/** @brief Fetch and digest-verify microdescriptors for n digests, batched into
 * /tor/micro/d/ URLs.
 * @param digests Wanted digests (in; n 32-byte SHA-256 rows; any order, matched
 *                by value not position).
 * @param n Digest count (in; also the out element count; split into batches of
 *          TOR_MD_BATCH_MAX).
 * @param out Result array (out; parallel to digests; filled or left zeroed;
 *            release each element with tm_microdesc_free).
 * @param use_cache Cache mode (in; 1 consults and fills the on-disk cache
 *                  before any fetch).
 * @return 0 when every slot holds a digest-verified document; -1 when one
 * full pass over the candidate directories fills no slot of a batch. */
int tm_microdesc_fetch (const uint8_t (*digests)[32], int n, tm_microdesc * out,
                        int use_cache);

#endif
