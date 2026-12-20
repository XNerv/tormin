/** @file sources/tormin/protocol/rend-spec/rend.h
 * @brief v3 onion services, internal surface: address codec, key blinding,
 * HSDir selection, descriptor fetch (PHASE A).
 * Implements [ONIONADDRESS], [SUBCRED], [TIME-PERIODS], [WHERE-HSDESC],
 * [CLIENTFETCH], [urls],
 * [addr-validation], [PUB-SHAREDRANDOM], [KEYBLIND] and [DESC-OUTER]
 * (docs/spec-map.md).
 * The descriptor is fetched and its cleartext layer validated; nothing is
 * decrypted - that is PHASE B.
 * The caller must know: results are TM_HS_OK, TM_HS_ERR or TM_HS_ERR_NOBLIND;
 * every doc passed to
 * tm_hs_desc_parse_outer must outlive the tm_hs_desc it fills, whose only
 * owned field is cert_der. */
#ifndef TORMIN_REND_H
#define TORMIN_REND_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"
#include "../dir-spec/consensus.h"
#include "../dir-spec/bootstrap.h" /* tm_bootstrap */

/** @brief Success result of every function in this module. */
#define TM_HS_OK 0           /* success */
/** @brief Malformed input, nothing fetched, or bad crypto. */
#define TM_HS_ERR -1         /* malformed input, nothing fetched, bad crypto */
#define TM_HS_ERR_NOBLIND -2 /**< Key blinding failed: degrade, never guess. */

/** @brief Characters encoding the 35-byte onion payload: 56, unpadded.
 * onion_address = base32(PUBKEY | CHECKSUM | VERSION) plus .onion.
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md:10-17 */
#define TM_HS_B32_LEN 56
/** @brief Buffer size for an address: B32_LEN plus .onion plus NUL. */
#define TM_HS_ADDR_CAP 64 /* TM_HS_B32_LEN + ".onion" + NUL */
/** @brief The human-facing suffix appended to the 56 base32 characters. */
#define TM_HS_ONION_SUFFIX ".onion"
#define TM_HS_VERSION 3 /**< The VERSION byte of a v3 onion address. */
/** @brief Literal mixed into the onion-address checksum preimage.
 * CHECKSUM = SHA3_256(prefix | PUBKEY | VERSION)[:2]
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md:11 */
#define TM_HS_CHECKSUM_PREFIX                                                  \
    ".onion checksum" /* encoding-onion-addresses.md:11,16 */

/** @brief hsdir-interval: one time period, in minutes. */
#define TM_HS_PERIOD_MINUTES 1440
/** @brief Rotation time offset subtracted before the period division, in
 * minutes: 12 voting periods. */
#define TM_HS_ROTATION_OFFSET_MINUTES 720
/** @brief hsdir_n_replicas: descriptor replicas each service stores. */
#define TM_HS_N_REPLICAS 2
/** @brief hsdir_spread_fetch: relays fetched per replica; the vendored spec
 * says 3. */
#define TM_HS_SPREAD_FETCH 3

/** @brief [KEYBLIND] preimage literal A: the temporary-signing-key label. */
#define TM_HS_BLIND_STRING "Derive temporary signing key"
/** @brief [KEYBLIND] preimage nonce label, prefixed to the period encoding. */
#define TM_HS_BLIND_NONCE "key-blind"
/** @brief Label mixed into the subcredential hash. */
#define TM_HS_SUBCRED_STRING "subcredential"
/** @brief Label mixed into the service credential hash. */
#define TM_HS_CRED_STRING "credential"
/** @brief [client-disaster] preimage literal, used without any SRV. */
#define TM_HS_SRDISASTER_STRING "shared-random-disaster"

/** @brief Smallest accepted descriptor-lifetime, in minutes. */
#define TM_HS_LIFETIME_MIN 30
/** @brief Largest accepted descriptor-lifetime, in minutes. */
#define TM_HS_LIFETIME_MAX 720
/** @brief Hard size cap for a served descriptor document, in bytes. */
#define TM_HS_DESC_MAX 50000
/** @brief Prefix string prepended to the signed descriptor bytes. */
#define TM_HS_DESC_SIG_PREFIX "Tor onion service descriptor sig v3"

/** @brief Engineering budget, not a protocol value: cap on ranked plus
 * fallback candidates per set. */
#define TM_HS_HSDIRS_MAX 1024 /* ranked + fallback candidate cap */

/** @brief Ranked HSDir candidates for one (period, SRV) pair: replicas
 * first, then fallback. */
typedef struct
{
    int idx[TM_HS_HSDIRS_MAX];     /**< Consensus relay indices, in rank order. */
    /** @brief Replica number 1..TM_HS_N_REPLICAS; 0 marks a fallback entry. */
        int replica[TM_HS_HSDIRS_MAX]; /* 1..TM_HS_N_REPLICAS; 0 = fallback */
    int n /**< Entries filled in idx and replica. */;
} tm_hs_hsdirs;

/** @brief Cleartext layer of a v3 descriptor, as far as PHASE A reads it.
 * Only cert_der is owned; every other pointer aliases the document, which must
 * outlive this struct.
 * tm_hs_desc_free() releases the owned DER. */
typedef struct
{
    uint64_t version;          /**< hs-descriptor version; must be 3. */
    uint64_t lifetime_minutes; /**< descriptor-lifetime claim, in minutes. */
    uint64_t revision_counter; /**< revision-counter, a full 64-bit value. */
    uint8_t  signing_pub[32];  /**< KP_hs_desc_sign: the cert CERTIFIED_KEY. */
    int      has_signing_pub /**< 1 when signing_pub holds a key, else 0. */;
    /** @brief Blinded key carried by the cert signing-key extension. */
        uint8_t  cert_blinded[32]; /* blinded key from the certificate extension */
    int      has_cert_blinded /**< 1 when cert_blinded holds a key, else 0. */;
    /** @brief Decoded descriptor-signing-key-cert DER; owned. */
        const uint8_t * cert_der; /* decoded descriptor-signing-key-cert DER */
    size_t          cert_der_len /**< Length of cert_der in bytes. */;
    /** @brief Superencrypted blob bytes; PHASE B decrypts. */
        const uint8_t * superenc; /* superencrypted blob bytes (PHASE B decrypts) */
    size_t          superenc_len /**< Length of superenc in bytes. */;
    const uint8_t * doc; /**< Whole served document; aliased, not owned. */
    size_t          doc_len /**< Length of doc in bytes. */;
    size_t signed_prefix_len; /**< Document bytes covered by the signature. */
    const uint8_t * sig;      /**< Signature payload, still base64 text. */
    size_t          sig_len /**< Length of sig in bytes. */;
    int sig_type_ed25519; /**< 1 when the signature line said ed25519. */
} tm_hs_desc;

/* --- addresses --------------------------------------------------------- */
/** @brief Decode a base32 onion address into the 32-byte KP_hs_id, verifying
 * checksum, version and torsion-freeness.
 * A trailing .onion is accepted and ignored; the spec makes this check
 * mandatory before any fetch.
 * @param onion56 Address text: 56 characters, optional .onion (in).
 * @param pubkey32 The identity key (out: 32 bytes).
 * @return TM_HS_OK when checksum, version and torsion all pass; TM_HS_ERR
 * otherwise. */
int tm_hs32_decode (const char * onion56, uint8_t pubkey32[32]);
/** @brief Encode a 32-byte KP_hs_id as 56 base32 characters plus NUL.
 * Lower-case alphabet, unpadded (conventions #binascii).
 * @param pubkey32 Identity key (in: 32 bytes).
 * @param out57 The encoded address (out: TM_HS_B32_LEN + 1 bytes).
 * @return TM_HS_OK on success; TM_HS_ERR on NULL arguments or checksum
 * failure. */
int tm_hs32_encode (const uint8_t pubkey32[32], char * out57);

/* --- key material ------------------------------------------------------ */
/** @brief Compute N_hs_cred, the service credential hash.
 * N_hs_cred = SHA3_256(credential | public-identity-key)
 * docs/torspec/spec/rend-spec/deriving-keys.md:28-35
 * @param pubkey32 KP_hs_id (in: 32 bytes).
 * @param out32 N_hs_cred (out: 32 bytes).
 * @return TM_HS_OK on success; TM_HS_ERR when the digest failed. */
int tm_hs_credential (const uint8_t pubkey32[32], uint8_t out32[32]);
/** @brief Blind the identity key for one time period and derive the
 * subcredential.
 * @param pubkey KP_hs_id (in: 32 bytes).
 * @param period Time period index (in).
 * @param blinded_pub Blinded public key k*A (out: 32 bytes).
 * @param subcred_out N_hs_subcred, SHA3-256 of subcredential and credential
 *                    (out: 32 bytes; may be NULL).
 * @return TM_HS_OK on success; TM_HS_ERR on NULL arguments;
 * TM_HS_ERR_NOBLIND when the blinding step or the crypto backend is
 * unavailable. */
int tm_hs_blind (const uint8_t pubkey[32], uint64_t period,
                 uint8_t blinded_pub[32], uint8_t subcred_out[32]);
/** @brief tm_hs_blind with an explicit period length in minutes.
 * @param pubkey KP_hs_id (in: 32 bytes).
 * @param period Time period index (in).
 * @param period_minutes Period length in minutes; 0 selects
 *                       TM_HS_PERIOD_MINUTES (in).
 * @param blinded_pub Blinded public key (out: 32 bytes).
 * @param subcred_out N_hs_subcred (out: 32 bytes; may be NULL).
 * @return TM_HS_OK on success; TM_HS_ERR on NULL arguments;
 * TM_HS_ERR_NOBLIND when the blinding step or the crypto backend is
 * unavailable. */
int tm_hs_blind_len (const uint8_t pubkey[32], uint64_t period,
                     uint32_t period_minutes, uint8_t blinded_pub[32],
                     uint8_t subcred_out[32]);
/** @brief Decide whether a public key has no ed25519 torsion component.
 * @param pubkey Candidate curve point (in: 32 bytes).
 * @return 1 when order-l multiples are the identity (torsion-free); 0 when a
 * torsion component exists; -1 when the bytes are not a curve point or no
 * crypto backend is registered. */
int tm_hs_no_torsion (const uint8_t pubkey[32]);

/* --- time periods ------------------------------------------------------ */
/** @brief Map minutes since the epoch to a time-period index.
 * The rotation offset is subtracted first and the division floors.
 * @param minutes_since_epoch Minutes since 1970-01-01T00:00:00Z (in).
 * @param period_minutes Period length in minutes; 0 selects
 *                       TM_HS_PERIOD_MINUTES (in).
 * @return The period index; 0 for times before the first period. */
uint64_t tm_hs_period_of_minutes (int64_t  minutes_since_epoch,
                                  uint32_t period_minutes);
/** @brief Map Unix seconds to a time-period index via the minutes helper.
 * @param unix_seconds Seconds since 1970-01-01T00:00:00Z (in).
 * @param period_minutes Period length in minutes; 0 selects the default (in).
 * @return The period index; 0 for times before the first period. */
uint64_t tm_hs_period_of_time (int64_t unix_seconds, uint32_t period_minutes);

/* --- HSDir selection --------------------------------------------------- */
/** @brief Pick the shared-random value the consensus pairs with this fetch,
 * plus the retry alternative.
 * Consensus time decides the span, never the local clock.
 * @param cons Parsed consensus (in).
 * @param out The paired SRV (out: 32 bytes; set NULL when the consensus carries
 *            none).
 * @param other The second SRV for a retry (out: 32 bytes; may be NULL).
 * @return TM_HS_OK unless cons or out is NULL, which is TM_HS_ERR. */
int tm_hs_hsdir_srv (const tm_consensus * cons, const uint8_t ** out,
                     const uint8_t ** other);
/** @brief Build the ranked HSDir candidate set for a plain-DirPort fetch.
 * @param cons Parsed consensus (in).
 * @param period Time period fetched (in).
 * @param blinded Service index key KP_hs_blind_id (in: 32 bytes).
 * @param sr32 Shared-random value (in; may be NULL for the [client-disaster]
 *             value).
 * @param out Filled ranked set (out: replicas 1..TM_HS_N_REPLICAS, then
 *            DirPort-carrying fallback).
 * @return TM_HS_OK when built (out->n may be 0); TM_HS_ERR on bad arguments
 * or digest failure. */
int tm_hs_hsdirs_fetch (const tm_consensus * cons, uint64_t period,
                        const uint8_t blinded[32], const uint8_t * sr32,
                        tm_hs_hsdirs * out);
/** @brief Build the ranked HSDir set for the anonymous BEGIN_DIR route, with
 * the fallback UNfiltered by DirPort.
 * @param cons Parsed consensus (in).
 * @param period Time period fetched (in).
 * @param blinded Service index key KP_hs_blind_id (in: 32 bytes).
 * @param sr32 Shared-random value (in; may be NULL for the [client-disaster]
 *             value).
 * @param out Filled ranked set (out: replicas first, then every HSDir, DirPort
 *            or not).
 * @return TM_HS_OK when built (out->n may be 0); TM_HS_ERR on bad arguments
 * or digest failure. */
int tm_hs_hsdirs_fetch_anon (const tm_consensus * cons, uint64_t period,
                             const uint8_t blinded[32], const uint8_t * sr32,
                             tm_hs_hsdirs * out);
/** @brief Run one [CLIENTFETCH] fetch phase of the rend_client engine.
 * Phase 0 is the current period with the paired SRV, 1 the same period with the
 * other SRV, 2 the previous period, 3 the next.
 * @param boot Bootstrap state carrying the consensus (in: must be loaded).
 * @param onion_address Service address (in).
 * @param phase Phase number (in: 0..3).
 * @param period_out Period used (out; may be NULL).
 * @param blinded Blinded key (out: 32 bytes).
 * @param subcred Subcredential (out: 32 bytes).
 * @param out Ranked set (out).
 * @return TM_HS_OK on success; the blinding result TM_HS_ERR or
 * TM_HS_ERR_NOBLIND; TM_HS_ERR on any other failure. */
int tm_hs_fetch_phase (tm_bootstrap * boot, const char * onion_address,
                       int phase, uint64_t * period_out, uint8_t blinded[32],
                       uint8_t subcred[32], tm_hs_hsdirs * out);

/* --- URL ---------------------------------------------------------------- */
/** @brief Build the descriptor fetch URL for one blinded key.
 * GET /tor/hs/3/<z> with z the base64 of the blinded key; no .z suffix.
 * @param blinded KP_hs_blind_id (in: 32 bytes).
 * @param url Output buffer for the URL (out).
 * @param cap Size of url in bytes (in).
 * @return TM_HS_OK when it fits; TM_HS_ERR on allocation failure or
 * truncation. */
int tm_hs_url (const uint8_t blinded[32], char * url, size_t cap);
/* The Phase-A plain-DirPort fetch (tm_hs_fetch) was removed 2026-12-11:
 * [urls] requires the anonymous BEGIN_DIR route, which is the
 * tm_hsclient_open pipeline (ADR-012); a test-local pump in
 * tests/unit/test_onion.c keeps the parse-chain scenarios on the mock
 * directory. */

/* --- outer descriptor -------------------------------------------------- */
/** @brief Parse and validate the [DESC-OUTER] cleartext layer of a served
 * descriptor.
 * Version must be 3; lifetime inside 30..720; cert, revision-counter,
 * superencrypted and signature each exactly once; the superencrypted blob is
 * extracted, not decrypted.
 * @param doc Whole served document (in: must outlive out).
 * @param len Document length in bytes (in).
 * @param out Parsed cleartext layer (out: aliases doc except cert_der).
 * @return TM_HS_OK when the layer validates; TM_HS_ERR on any malformed or
 * missing item. */
int tm_hs_desc_parse_outer (const uint8_t * doc, size_t len, tm_hs_desc * out);
/** @brief Release the owned cert DER and zero the parsed descriptor.
 * @param desc Parsed descriptor (in/out: zeroed; NULL is ignored). */
void tm_hs_desc_free (tm_hs_desc * desc);
/** @brief Check the descriptor certificate: type [08], verified against the
 * blinded key, carrying it as the signing-key extension.
 * @param desc Parsed outer layer (in).
 * @param blinded32 KP_hs_blind_id of the descriptor period (in: 32 bytes).
 * @return TM_HS_OK when cert type, signature and extension all check;
 * TM_HS_ERR otherwise. */
int tm_hs_desc_check_cert (const tm_hs_desc * desc,
                           const uint8_t      blinded32[32]);
/** @brief Verify the Ed25519 descriptor signature over the sig prefix plus the
 * document bytes it covers.
 * @param desc Parsed outer layer (in).
 * @return TM_HS_OK only when the signature verifies; TM_HS_ERR when required
 * fields are missing, the decoded payload has the wrong length, or the check
 * fails. */
int tm_hs_desc_verify_sig (const tm_hs_desc * desc);

#endif /* TORMIN_REND_H */
