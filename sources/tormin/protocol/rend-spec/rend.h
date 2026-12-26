/**
 * @file sources/tormin/protocol/rend-spec/rend.h
 * @brief v3 onion services, internal surface: address codec, key blinding,
 * HSDir (hidden service directory) selection, descriptor fetch planning and
 * outer-descriptor parsing (PHASE A).
 * Implements [ONIONADDRESS], [SUBCRED], [TIME-PERIODS], [WHERE-HSDESC],
 * [CLIENTFETCH], [urls], [addr-validation], [PUB-SHAREDRANDOM], [KEYBLIND]
 * and [DESC-OUTER] (docs/spec-map.md).
 * The outer descriptor is parsed and its cleartext layer validated; encrypted
 * layers are handled in PHASE B. Signature verification is separate from
 * parsing. Functions returning a result code use TM_HS_OK, TM_HS_ERR or
 * TM_HS_ERR_NOBLIND unless their block says otherwise; tm_hs_no_torsion() and
 * the period helpers have separate contracts below. Every doc passed to
 * tm_hs_desc_parse_outer must outlive the tm_hs_desc it fills, whose only
 * owned field is cert_der.
 */
#ifndef TORMIN_REND_H
#define TORMIN_REND_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"
#include "../dir-spec/consensus.h"
#include "../dir-spec/bootstrap.h" /* tm_bootstrap */

/**
 * @brief Success result for status-returning functions in this module.
 */
#define TM_HS_OK 0
/**
 * @brief General failure result, including malformed input or bad crypto.
 */
#define TM_HS_ERR -1

/**
 * @brief Key blinding failed; callers should degrade rather than guess.
 */
#define TM_HS_ERR_NOBLIND -2

/**
 * @brief Number of base32 (RFC 4648) characters encoding the 35-byte onion
 * payload: 56, unpadded.
 * onion_address = base32(PUBKEY | CHECKSUM | VERSION) plus ".onion".
 * The count excludes the ".onion" suffix and the terminating null byte (NUL).
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md#rend-spec-v3.txt-6
 */
#define TM_HS_B32_LEN 56

/**
 * @brief Buffer capacity for a full onion address, in bytes.
 * The 56 encoded characters, six-byte .onion suffix and NUL need 63 bytes;
 * this capacity is 64 bytes.
 */
#define TM_HS_ADDR_CAP 64

/**
 * @brief The six-byte lowercase suffix appended to the 56 base32 characters,
 * excluding its terminating NUL.
 */
#define TM_HS_ONION_SUFFIX ".onion"

/**
 * @brief The VERSION byte of a v3 onion address.
 */
#define TM_HS_VERSION 3

/**
 * @brief Literal mixed into the onion-address checksum preimage.
 * CHECKSUM = SHA3_256(prefix | PUBKEY | VERSION)[:2]
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md#rend-spec-v3.txt-6
 */
#define TM_HS_CHECKSUM_PREFIX ".onion checksum"

/**
 * @brief Fixed time-period length, in minutes; the consensus hsdir-interval
 * parameter is not read.
 */
#define TM_HS_PERIOD_MINUTES 1440

/**
 * @brief Fixed rotation offset subtracted before period division, in minutes
 * (720 = 12 hours); not derived from consensus voting periods.
 */
#define TM_HS_ROTATION_OFFSET_MINUTES 720

/**
 * @brief Fixed hsdir_n_replicas value used by ranking: 2.
 */
#define TM_HS_N_REPLICAS 2

/**
 * @brief Fixed hsdir_spread_fetch value used by the replica picker: at most 3
 * candidates per replica.
 */
#define TM_HS_SPREAD_FETCH 3

/**
 * @brief [KEYBLIND] preimage literal A: the temporary-signing-key label.
 * INT_1(0) is appended after this string in the preimage.
 * docs/torspec/spec/rend-spec/keyblinding-scheme.md#scheme
 */
#define TM_HS_BLIND_STRING "Derive temporary signing key"

/**
 * @brief [KEYBLIND] preimage nonce label. It is followed by
 * INT_8(period-number) and INT_8(period_length).
 * docs/torspec/spec/rend-spec/keyblinding-scheme.md#scheme
 */
#define TM_HS_BLIND_NONCE "key-blind"

/**
 * @brief Label mixed into the subcredential hash:
 * SHA3_256("subcredential" | N_hs_cred | blinded-public-key).
 * docs/torspec/spec/rend-spec/deriving-keys.md#SUBCRED
 */
#define TM_HS_SUBCRED_STRING "subcredential"

/**
 * @brief Label mixed into the service credential hash:
 * SHA3_256("credential" | public-identity-key).
 * docs/torspec/spec/rend-spec/deriving-keys.md#SUBCRED
 */
#define TM_HS_CRED_STRING "credential"

/**
 * @brief [client-disaster] preimage literal used when no shared random value
 * (SRV) is supplied; the derivation is deterministic.
 * docs/torspec/spec/rend-spec/shared-random.md#client-disaster
 */
#define TM_HS_SRDISASTER_STRING "shared-random-disaster"

/**
 * @brief Smallest accepted descriptor-lifetime, in minutes.
 */
#define TM_HS_LIFETIME_MIN 30

/**
 * @brief Largest accepted descriptor-lifetime, in minutes.
 */
#define TM_HS_LIFETIME_MAX 720

/**
 * @brief Descriptor-size ceiling used by the fetch caller, in bytes. It is
 * not enforced by tm_hs_desc_parse_outer().
 */
#define TM_HS_DESC_MAX 50000

/**
 * @brief Prefix string prepended to doc[0:signed_prefix_len] before Ed25519
 * verification; the signature line itself is not included.
 */
#define TM_HS_DESC_SIG_PREFIX "Tor onion service descriptor sig v3"

/**
 * @brief Engineering budget, not a protocol value: capacity of the idx and
 * replica arrays and cap on ranked plus fallback candidates per set.
 */
#define TM_HS_HSDIRS_MAX 1024

/**
 * @brief Ranked HSDir candidates for one (period, blinded key, SRV) pair and
 * route: replicas first, then fallback.
 */
typedef struct
{
    /**
     * @brief Consensus relay indices for the first n entries, in rank order.
     */
    int idx[TM_HS_HSDIRS_MAX];

    /**
     * @brief Replica number 1..TM_HS_N_REPLICAS; 0 marks a fallback entry.
     */
    int replica[TM_HS_HSDIRS_MAX];

    /**
     * @brief Number of valid entries in idx and replica; entries after n are
     * not part of the result.
     */
    int n;
} tm_hs_hsdirs;

/**
 * @brief Cleartext layer of a v3 descriptor, as far as PHASE A reads it.
 * Only cert_der is owned; every other pointer aliases the document, which must
 * outlive this struct. DER means Distinguished Encoding Rules.
 * tm_hs_desc_free() releases the owned DER but not the aliased document.
 */
typedef struct
{
    /**
     * @brief hs-descriptor version; must be 3.
     */
    uint64_t version;

    /**
     * @brief Descriptor-lifetime claim, in minutes.
     */
    uint64_t lifetime_minutes;

    /**
     * @brief revision-counter, a full 64-bit value.
     */
    uint64_t revision_counter;

    /**
     * @brief KP_hs_desc_sign: the certificate CERTIFIED_KEY.
     */
    uint8_t signing_pub[32];

    /**
     * @brief 1 when signing_pub holds a key, else 0.
     */
    int has_signing_pub;

    /**
     * @brief Blinded key carried by the cert signing-key extension.
     */
    uint8_t cert_blinded[32];

    /**
     * @brief 1 when cert_blinded holds a key, else 0.
     */
    int has_cert_blinded;

    /**
     * @brief Signing-key-certificate DER; owned and released by
     * tm_hs_desc_free().
     */
    const uint8_t * cert_der;

    /**
     * @brief Length of cert_der in bytes.
     */
    size_t cert_der_len;

    /**
     * @brief Base64 superencrypted blob aliased from doc; PHASE B decrypts
     * it.
     */
    const uint8_t * superenc;

    /**
     * @brief Length of superenc in bytes.
     */
    size_t superenc_len;

    /**
     * @brief Whole served document; aliased, not owned.
     */
    const uint8_t * doc;

    /**
     * @brief Length of doc in bytes.
     */
    size_t doc_len;

    /**
     * @brief Number of initial document bytes covered by the signature; the
     * signature line itself is excluded.
     */
    size_t signed_prefix_len;

    /**
     * @brief Signature payload, still base64 text and aliased from doc.
     */
    const uint8_t * sig;

    /**
     * @brief Length of sig in bytes.
     */
    size_t sig_len;

    /**
     * @brief 1 when the parser recognized an ed25519 argument prefix, else 0.
     * Signature verification does not consult this flag.
     */
    int sig_type_ed25519;
} tm_hs_desc;

/* --- addresses --------------------------------------------------------- */

/**
 * @brief Decode a base32 onion address into the 32-byte KP_hs_id, verifying
 * checksum, version and torsion-freeness.
 * A trailing lowercase ".onion" is accepted and ignored; the suffix is
 * case-sensitive. Base32 letters may be upper- or lower-case. The input is
 * NUL-terminated text.
 * @param onion56 Address text: 56 base32 characters, optionally followed by
 *                the exact ".onion" suffix (in; must be non-NULL).
 * @param pubkey32 The identity key (out: 32 bytes; must be non-NULL).
 * @return TM_HS_OK only when checksum, version and torsion all pass;
 *         TM_HS_ERR on NULL arguments, malformed text, a validation failure,
 *         or an unavailable crypto backend.
 * @note After version and checksum pass, pubkey32 may already contain the
 *       decoded key even when torsion/backend validation fails.
 */
int tm_hs32_decode (const char * onion56, uint8_t pubkey32[32]);

/**
 * @brief Encode a 32-byte KP_hs_id as 56 base32 characters plus NUL.
 * Lower-case alphabet, unpadded; the ".onion" suffix is not added
 * (docs/torspec/spec/intro/conventions.md#binascii).
 * @param pubkey32 Identity key (in: 32 bytes; must be non-NULL).
 * @param out57 The encoded address (out: TM_HS_B32_LEN + 1 bytes; must be
 *              non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR on NULL arguments or checksum/digest
 *         failure.
 */
int tm_hs32_encode (const uint8_t pubkey32[32], char * out57);

/* --- key material ------------------------------------------------------ */

/**
 * @brief Compute N_hs_cred, the service credential hash.
 * N_hs_cred = SHA3_256(credential | public-identity-key)
 * docs/torspec/spec/rend-spec/deriving-keys.md#SUBCRED
 * @param pubkey32 KP_hs_id (in: 32 bytes; must be non-NULL).
 * @param out32 N_hs_cred (out: 32 bytes; must be non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR when the digest backend is
 *         unavailable or fails.
 * @note The scratch-buffer appends are unchecked; allocation failure can
 *       produce a partial preimage without a separate error return. Required
 *       pointers are dereferenced without local NULL checks.
 */
int tm_hs_credential (const uint8_t pubkey32[32], uint8_t out32[32]);

/**
 * @brief Blind the identity key for one time period and derive the
 * subcredential, using TM_HS_PERIOD_MINUTES as the period length.
 * @param pubkey KP_hs_id (in: 32 bytes; must be non-NULL).
 * @param period Time period index (in).
 * @param blinded_pub Blinded public key k*A (out: 32 bytes; must be
 *                    non-NULL).
 * @param subcred_out N_hs_subcred (out: 32 bytes; may be NULL).
 * @return TM_HS_OK on success; TM_HS_ERR on a required NULL argument or a
 *         later subcredential failure; TM_HS_ERR_NOBLIND when blinding
 *         cannot be performed, including when the crypto backend is
 *         unavailable.
 * @note The scratch-buffer appends are unchecked; allocation failure can
 *       produce a partial preimage without a separate error return. Outputs
 *       may be partially written on failure.
 */
int tm_hs_blind (const uint8_t pubkey[32], uint64_t period,
                 uint8_t blinded_pub[32], uint8_t subcred_out[32]);

/**
 * @brief tm_hs_blind with an explicit period length in minutes.
 * @param pubkey KP_hs_id (in: 32 bytes; must be non-NULL).
 * @param period Time period index (in).
 * @param period_minutes Period length in minutes; 0 selects
 *                       TM_HS_PERIOD_MINUTES (in).
 * @param blinded_pub Blinded public key (out: 32 bytes; must be non-NULL).
 * @param subcred_out N_hs_subcred (out: 32 bytes; may be NULL).
 * @return TM_HS_OK on success; TM_HS_ERR on a required NULL argument or a
 *         later subcredential failure; TM_HS_ERR_NOBLIND when blinding
 *         cannot be performed, including when the crypto backend is
 *         unavailable.
 * @note The scratch-buffer appends are unchecked; allocation failure can
 *       produce a partial preimage without a separate error return. Outputs
 *       may be partially written on failure.
 */
int tm_hs_blind_len (const uint8_t pubkey[32], uint64_t period,
                     uint32_t period_minutes, uint8_t blinded_pub[32],
                     uint8_t subcred_out[32]);

/**
 * @brief Decide whether a public key has no ed25519 torsion component.
 * @param pubkey Candidate curve point (in: 32 bytes; must be non-NULL).
 * @return 1 when order-L multiples are the identity (torsion-free); 0 when a
 *         torsion component exists; -1 when the encoding is invalid, a group
 *         operation fails, or no crypto backend is registered.
 */
int tm_hs_no_torsion (const uint8_t pubkey[32]);

/* --- time periods ------------------------------------------------------ */

/**
 * @brief Map minutes since the epoch to a time-period index.
 * The rotation offset is subtracted first and the division floors.
 * @param minutes_since_epoch Signed minutes since 1970-01-01T00:00:00Z (in).
 * @param period_minutes Period length in minutes; 0 selects
 *                       TM_HS_PERIOD_MINUTES (in).
 * @return The nonnegative period index; 0 when the rotated result is
 *         negative.
 */
uint64_t tm_hs_period_of_minutes (int64_t  minutes_since_epoch,
                                  uint32_t period_minutes);

/**
 * @brief Map Unix seconds to a time-period index via the minutes helper.
 * The seconds are divided by 60 with C integer division (truncation toward
 * zero) before the helper is called; negative values therefore do not use
 * the minutes helper's floor rule at this step.
 * @param unix_seconds Signed seconds since 1970-01-01T00:00:00Z (in).
 * @param period_minutes Period length in minutes; 0 selects the default (in).
 * @return The nonnegative period index; 0 when the rotated result is
 *         negative.
 */
uint64_t tm_hs_period_of_time (int64_t unix_seconds, uint32_t period_minutes);

/* --- HSDir selection --------------------------------------------------- */

/**
 * @brief Pick the shared-random value the consensus pairs with this fetch,
 * plus the retry alternative.
 * Consensus time decides the span, never the local clock. The span uses the
 * fixed 1440-minute day and 720-minute offset; no consensus interval or voting
 * period is read. Returned pointers alias the consensus and remain owned by
 * it.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param out Pointer to the selected 32-byte SRV (out: must be non-NULL; set
 *            to NULL when the consensus has no current SRV).
 * @param other Pointer to the alternative 32-byte SRV for a retry (out: may
 *              be NULL; when supplied, initialized to NULL before selection).
 * @return TM_HS_OK on success, including the no-SRV disaster path;
 *         TM_HS_ERR when cons or out is NULL.
 * @note When the consensus valid-after minutes into the day are < 720 and
 *       has_sr_prev is 0, *out aliases sr_cur; when other is supplied,
 *       *other aliases sr_cur too, so the alternative is not guaranteed to be
 *       distinct.
 */
int tm_hs_hsdir_srv (const tm_consensus * cons, const uint8_t ** out,
                     const uint8_t ** other);

/**
 * @brief Build the ranked HSDir candidate set for a plain-DirPort fetch.
 * The default period length is used; a NULL sr32 selects the [client-disaster]
 * value.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param period Time period fetched (in).
 * @param blinded Service index key KP_hs_blind_id (in: 32 bytes; must be
 *                non-NULL).
 * @param sr32 Shared-random value (in: 32 bytes; may be NULL for the
 *             [client-disaster] value).
 * @param out Filled ranked set (out: must be non-NULL; replicas
 *            1..TM_HS_N_REPLICAS, then eligible, known-identity, DirPort-
 *            carrying fallback).
 * @return TM_HS_OK when built (out->n may be 0); TM_HS_ERR on NULL required
 *         arguments, digest failure, or allocation failure.
 * @note Replica selection uses the ring pool without a DirPort check; only
 *       the fallback sweep requires DirPort. After argument validation, out
 *       is zeroed and a later failure can leave partial idx/replica entries;
 *       out->n is meaningful only on success.
 */
int tm_hs_hsdirs_fetch (const tm_consensus * cons, uint64_t period,
                        const uint8_t blinded[32], const uint8_t * sr32,
                        tm_hs_hsdirs * out);

/**
 * @brief Build the ranked HSDir set for the anonymous BEGIN_DIR route, with
 * the fallback unfiltered by DirPort.
 * The default period length is used; a NULL sr32 selects the [client-disaster]
 * value.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param period Time period fetched (in).
 * @param blinded Service index key KP_hs_blind_id (in: 32 bytes; must be
 *                non-NULL).
 * @param sr32 Shared-random value (in: 32 bytes; may be NULL for the
 *             [client-disaster] value).
 * @param out Filled ranked set (out: must be non-NULL; replicas first, then
 *            remaining eligible HSDirs with known identities, DirPort or
 *            not).
 * @return TM_HS_OK when built (out->n may be 0); TM_HS_ERR on NULL required
 *         arguments, digest failure, or allocation failure.
 * @note Ring candidates and fallback are both considered without a DirPort
 *       check. After argument validation, out is zeroed and a later failure
 *       can leave partial idx/replica entries; out->n is meaningful only on
 *       success.
 */
int tm_hs_hsdirs_fetch_anon (const tm_consensus * cons, uint64_t period,
                             const uint8_t blinded[32], const uint8_t * sr32,
                             tm_hs_hsdirs * out);

/**
 * @brief Build the ranked HSDir set for the anonymous BEGIN_DIR route with an
 * explicit ed25519 identity table.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param period Time period to rank for (in).
 * @param blinded Blinded service key (in: 32 bytes; must be non-NULL).
 * @param sr32 Shared-random value (in: 32 bytes; may be NULL for the
 *             [client-disaster] value).
 * @param eds Consensus-indexed KP_relayid_ed rows (in; may be NULL; an
 *            all-zero row means unknown, NULL uses the consensus has_ed rule).
 * @param out Ranked candidate set (out: must be non-NULL).
 * @return TM_HS_OK when the set was built (out->n may be 0); TM_HS_ERR on
 *         NULL required arguments, digest failure, or allocation failure.
 * @note After argument validation, out is zeroed and a later failure can leave
 *       partial idx/replica entries; out->n is meaningful only on success.
 */
int tm_hs_hsdirs_fetch_anon_ed (const tm_consensus * cons, uint64_t period,
                                const uint8_t blinded[32], const uint8_t * sr32,
                                const uint8_t (*eds)[32], tm_hs_hsdirs *   out);

/**
 * @brief Run one [CLIENTFETCH] fetch-planning phase of the rend_client
 * engine.
 * Phase 0 is the current period with the paired SRV, 1 the same period with the
 * alternative SRV when available (otherwise the paired SRV), 2 the previous
 * period, 3 the next. The selected SRV is reused for every phase; phase 1
 * substitutes the alternative when one is present. The function derives keys
 * and candidates; it does not perform the network fetch.
 * @param boot Bootstrap state carrying the consensus (in: must be loaded with
 *             a non-empty consensus and non-NULL).
 * @param onion_address NUL-terminated service address, 56 base32 characters
 *                      with optional exact ".onion" suffix (in; must be
 *                      non-NULL).
 * @param phase Phase number (in: 0..3).
 * @param period_out Period used (out: written only on success; may be NULL).
 * @param blinded Blinded key (out: 32 bytes; must be non-NULL).
 * @param subcred Subcredential (out: 32 bytes; must be non-NULL).
 * @param out Ranked set (out: must be non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR_NOBLIND when blinding cannot be
 *         performed; TM_HS_ERR for other blinding, argument, address,
 *         bootstrap, phase, period, or candidate-selection failures.
 * @note blinded, subcred, and out can be modified before a later failure;
 *       period_out is written only on success.
 */
int tm_hs_fetch_phase (tm_bootstrap * boot, const char * onion_address,
                       int phase, uint64_t * period_out, uint8_t blinded[32],
                       uint8_t subcred[32], tm_hs_hsdirs * out);

/**
 * @brief tm_hs_fetch_phase with an explicit ed25519 identity table.
 * @param boot Bootstrap state carrying the consensus (in: must be loaded with
 *             a non-empty consensus and non-NULL).
 * @param onion_address NUL-terminated service address, 56 base32 characters
 *                      with optional exact ".onion" suffix (in; must be
 *                      non-NULL).
 * @param phase Phase number (in: 0..3).
 * @param period_out Period used (out: written only on success; may be NULL).
 * @param blinded Blinded key (out: 32 bytes; must be non-NULL).
 * @param subcred Subcredential (out: 32 bytes; must be non-NULL).
 * @param eds Consensus-indexed identity rows (in: 32 bytes per row; may be
 *            NULL, in which case the consensus has_ed rule is used; an
 *            all-zero row means unknown).
 * @param out Ranked set (out: must be non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR_NOBLIND when blinding cannot be
 *         performed; TM_HS_ERR for other blinding, argument, address,
 *         bootstrap, phase, period, or candidate-selection failures.
 * @note blinded, subcred, and out can be modified before a later failure;
 *       period_out is written only on success.
 */
int tm_hs_fetch_phase_ed (tm_bootstrap * boot, const char * onion_address,
                          int phase, uint64_t * period_out, uint8_t blinded[32],
                          uint8_t        subcred[32], const uint8_t (*eds)[32],
                          tm_hs_hsdirs * out);

/* --- URL ---------------------------------------------------------------- */

/**
 * @brief Build the descriptor fetch URL for one blinded key.
 * GET /tor/hs/3/<z> with z the base64 of the blinded key; no ".z" suffix.
 * docs/torspec/spec/rend-spec/deriving-keys.md#urls
 * @param blinded KP_hs_blind_id (in: 32 bytes; must be non-NULL).
 * @param url Output buffer for the URL (out: cap bytes; must be non-NULL when
 *            cap is nonzero).
 * @param cap Size of url in bytes, including space for the terminating NUL
 *            (in).
 * @return TM_HS_OK when the snprintf result is less than (int) cap; TM_HS_ERR
 *         otherwise. A negative formatting result also satisfies that
 *         comparison and is reported as TM_HS_OK.
 * @note blinded is passed to tm_b64_enc without a local NULL check. url may be
 *       NULL only when cap is zero; otherwise it must have cap writable bytes.
 */
int tm_hs_url (const uint8_t blinded[32], char * url, size_t cap);

/* --- outer descriptor -------------------------------------------------- */

/**
 * @brief Parse and validate the [DESC-OUTER] cleartext layer of a served
 * descriptor.
 * Version must be 3 and a lifetime inside 30..720 is required. The cert,
 * superencrypted and signature items must each appear exactly once. At least
 * one revision-counter is required; it may repeat, with the last one winning.
 * A repeated descriptor-lifetime line is also accepted, with the last value
 * winning. The superencrypted blob is extracted, not decrypted. Unknown items
 * are ignored. Certificate structure is parsed, but neither certificate nor
 * descriptor signature verification is performed here.
 * @param doc Whole served document (in: must be non-NULL and outlive out).
 * @param len Document length in bytes (in).
 * @param out Parsed cleartext layer (out: must be non-NULL; zeroed when doc is
 *            also non-NULL; aliases doc except for owned cert_der). Call
 *            tm_hs_desc_free() after this call when doc was non-NULL, including
 *            after an error, to release any cert_der allocated before failure.
 *            Release any previous descriptor before reusing out.
 * @return TM_HS_OK when the layer validates; TM_HS_ERR on NULL arguments,
 *         detected malformed or missing items, or parse/allocation failure.
 * @note Numeric fields use full-token bounded parsing with overflow and range
 *       checks. Required items and repeated revision/lifetime fields are
 *       rejected; the signing-key certificate extension is required.
 */
int tm_hs_desc_parse_outer (const uint8_t * doc, size_t len, tm_hs_desc * out);

/**
 * @brief Release the owned cert DER and zero the parsed descriptor. Aliased
 * document pointers are not freed.
 * @param desc Parsed descriptor (in/out: zeroed; NULL is ignored).
 */
void tm_hs_desc_free (tm_hs_desc * desc);

/**
 * @brief Check the descriptor certificate: type [08], verified against the
 * blinded key.
 * The signing-key extension is compared only when present; a missing extension
 * does not fail this function.
 * @param desc Parsed outer layer (in; must be non-NULL and contain cert_der).
 * @param blinded32 KP_hs_blind_id of the descriptor period (in: 32 bytes; must
 *                  be non-NULL).
 * @return TM_HS_OK when the certificate type and signature verify and the
 *         extension, when present, matches blinded32; TM_HS_ERR on missing or
 *         invalid certificate data, verification failure, or extension
 *         mismatch.
 * @note A missing signing-key extension is accepted here even though
 *       [DESC-OUTER] requires it. The certificate CERTIFIED_KEY is not
 *       compared with desc->signing_pub, and certificate expiration is not
 *       checked.
 */
int tm_hs_desc_check_cert (const tm_hs_desc * desc,
                           const uint8_t      blinded32[32]);

/**
 * @brief Verify the Ed25519 descriptor signature over TM_HS_DESC_SIG_PREFIX
 * plus the document bytes it covers.
 * @param desc Parsed outer layer (in; must be non-NULL and contain doc,
 *             has_signing_pub, sig, and a valid signed_prefix_len). The
 *             implementation checks only desc, has_signing_pub, and sig before
 *             use.
 * @return TM_HS_OK only when the signature verifies; TM_HS_ERR on NULL desc,
 *         missing has_signing_pub or sig, malformed base64, a decoded payload
 *         of the wrong length, allocation/decode/backend failure, or
 *         verification failure.
 * @note desc->doc is not NULL-checked before it is passed to tm_buf_put().
 *       sig_type_ed25519 is not consulted; verification always uses Ed25519.
 */
int tm_hs_desc_verify_sig (const tm_hs_desc * desc);

#endif /* TORMIN_REND_H */
