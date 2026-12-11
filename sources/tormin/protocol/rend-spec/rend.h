/* tormin - v3 onion services: address codec, key blinding, HSDir selection
 * and descriptor fetch (PHASE A: the descriptor is fetched and its cleartext
 * layer validated; nothing is decrypted - that is PHASE B).
 *
 * Spec home (read-only vendored clone; docs/spec-map.md):
 *   docs/torspec/spec/rend-spec/encoding-onion-addresses.md  [ONIONADDRESS]
 *   docs/torspec/spec/rend-spec/deriving-keys.md  [SUBCRED] [TIME-PERIODS]
 *                                                 [WHERE-HSDESC] [urls]
 *                                                 [CLIENTFETCH]
 *                                                 [addr-validation]
 *   docs/torspec/spec/rend-spec/shared-random.md  [PUB-SHAREDRANDOM]
 *   docs/torspec/spec/rend-spec/keyblinding-scheme.md      [KEYBLIND]
 *   docs/torspec/spec/rend-spec/hsdesc-outer.md          [DESC-OUTER]
 *   docs/torspec/spec/dir-spec/general-use-http-urls.md
 */
#ifndef TORMIN_REND_H
#define TORMIN_REND_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"
#include "../dir-spec/consensus.h"
#include "../dir-spec/bootstrap.h" /* tm_bootstrap */

/* Result codes. */
#define TM_HS_OK 0           /* success */
#define TM_HS_ERR -1         /* malformed input, nothing fetched, bad crypto */
#define TM_HS_ERR_NOBLIND -2 /* key blinding failed: degrade, never guess */

/* [ONIONADDRESS]: onion_address = base32(PUBKEY | CHECKSUM | VERSION) plus
 * ".onion"; 35 bytes encode to 56 characters
 * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md:10-17). */
#define TM_HS_B32_LEN 56
#define TM_HS_ADDR_CAP 64 /* TM_HS_B32_LEN + ".onion" + NUL */
#define TM_HS_ONION_SUFFIX ".onion"
#define TM_HS_VERSION 3 /* VERSION byte (encoding-onion-addresses.md:15) */
#define TM_HS_CHECKSUM_PREFIX                                                  \
    ".onion checksum" /* encoding-onion-addresses.md:11,16 */

/* [TIME-PERIODS]: hsdir-interval 1440 minutes; the rotation time offset is 12
 * voting periods = 720 minutes
 * (docs/torspec/spec/rend-spec/deriving-keys.md:69-79,
 * docs/torspec/spec/param-spec.md:334-336) */
#define TM_HS_PERIOD_MINUTES 1440
#define TM_HS_ROTATION_OFFSET_MINUTES 720
/* [WHERE-HSDESC]: hsdir_n_replicas 2, hsdir_spread_fetch 3 per
 * docs/torspec/spec/rend-spec/deriving-keys.md:140-141 and
 * docs/torspec/spec/param-spec.md:338-343. The task brief said 6; the vendored
 * spec says 3, and the spec wins (see the PHASE A report). */
#define TM_HS_N_REPLICAS 2
#define TM_HS_SPREAD_FETCH 3

/* [KEYBLIND] preimage literals
 * (docs/torspec/spec/rend-spec/keyblinding-scheme.md:63-65) */
#define TM_HS_BLIND_STRING "Derive temporary signing key"
#define TM_HS_BLIND_NONCE "key-blind"
/* [SUBCRED] formula labels (docs/torspec/spec/rend-spec/deriving-keys.md:25,31)
 */
#define TM_HS_SUBCRED_STRING "subcredential"
#define TM_HS_CRED_STRING "credential"
/* [client-disaster] SR-less value
 * (docs/torspec/spec/rend-spec/shared-random.md:31) */
#define TM_HS_SRDISASTER_STRING "shared-random-disaster"

/* [DESC-OUTER] bounds (docs/torspec/spec/rend-spec/hsdesc-outer.md:24,82-83) */
#define TM_HS_LIFETIME_MIN 30
#define TM_HS_LIFETIME_MAX 720
#define TM_HS_DESC_MAX 50000
/* signature name prefix (docs/torspec/spec/rend-spec/hsdesc-outer.md:76-77) */
#define TM_HS_DESC_SIG_PREFIX "Tor onion service descriptor sig v3"

/* Engineering budgets, not protocol values */
#define TM_HS_HSDIRS_MAX 1024 /* ranked + fallback candidate cap */

/* Ranked HSDir candidates for one (period, SRV) pair. */
typedef struct
{
    int idx[TM_HS_HSDIRS_MAX];     /* consensus relay indices */
    int replica[TM_HS_HSDIRS_MAX]; /* 1..TM_HS_N_REPLICAS; 0 = fallback */
    int n;
} tm_hs_hsdirs;

/* Cleartext layer of a v3 descriptor. Only cert_der is owned (and released by
 * tm_hs_desc_free()); every other pointer aliases the document passed to
 * tm_hs_desc_parse_outer(). */
typedef struct
{
    uint64_t version;          /* "hs-descriptor": must be 3 */
    uint64_t lifetime_minutes; /* "descriptor-lifetime" */
    uint64_t revision_counter; /* "revision-counter", 64-bit */
    uint8_t  signing_pub[32];  /* KP_hs_desc_sign = the cert's CERTIFIED_KEY */
    int      has_signing_pub;
    uint8_t  cert_blinded[32]; /* blinded key from the certificate extension */
    int      has_cert_blinded;
    const uint8_t * cert_der; /* decoded descriptor-signing-key-cert DER */
    size_t          cert_der_len;
    const uint8_t * superenc; /* superencrypted blob bytes (PHASE B decrypts) */
    size_t          superenc_len;
    const uint8_t * doc; /* the whole served document */
    size_t          doc_len;
    size_t signed_prefix_len; /* document bytes covered by the signature */
    const uint8_t * sig;      /* signature payload (base64 text) */
    size_t          sig_len;
    int sig_type_ed25519; /* 1 when the line said "signature ed25519" */
} tm_hs_desc;

/* --- addresses --------------------------------------------------------- */
/* Decode a base32 onion address (56 characters; a trailing ".onion" is
 * accepted and ignored) into the 32-byte KP_hs_id, verifying the two-byte
 * SHA3-256 checksum, the version byte and - because clients MUST do this
 * before fetching ([addr-validation],
 * docs/torspec/spec/rend-spec/deriving-keys.md:450-468) - that the key has no
 * torsion component. TM_HS_OK / TM_HS_ERR. */
int tm_hs32_decode (const char * onion56, uint8_t pubkey32[32]);
/* Encode a 32-byte KP_hs_id into 56 base32 characters plus NUL; out57 needs
 * TM_HS_B32_LEN + 1 bytes. pubkey32 in: identity key. Lower-case alphabet
 * abcdefghijklmnopqrstuvwxyz234567, unpadded
 * (docs/torspec/spec/intro/conventions.md#binascii). TM_HS_OK / TM_HS_ERR. */
int tm_hs32_encode (const uint8_t pubkey32[32], char * out57);

/* --- key material ------------------------------------------------------ */
/* N_hs_cred = SHA3_256("credential" | public-identity-key)
 * (docs/torspec/spec/rend-spec/deriving-keys.md:28-35). pubkey32 in:
 * KP_hs_id; out32 out: N_hs_cred. TM_HS_OK / TM_HS_ERR. */
int tm_hs_credential (const uint8_t pubkey32[32], uint8_t out32[32]);
/* [KEYBLIND]: k = SHA3_256(BLIND_STRING | INT_1(0) | A | s | B |
 * "key-blind" | INT_8(period) | INT_8(period_length)) with the ed25519 clamp,
 * blinded = k*A, then N_hs_subcred = SHA3_256("subcredential" | N_hs_cred |
 * blinded) (keyblinding-scheme.md:59-85, deriving-keys.md:22-26).
 * subcred_out may be NULL. TM_HS_OK / TM_HS_ERR / TM_HS_ERR_NOBLIND. */
int tm_hs_blind (const uint8_t pubkey[32], uint64_t period,
                 uint8_t blinded_pub[32], uint8_t subcred_out[32]);
/* As tm_hs_blind with an explicit period length in minutes. */
int tm_hs_blind_len (const uint8_t pubkey[32], uint64_t period,
                     uint32_t period_minutes, uint8_t blinded_pub[32],
                     uint8_t subcred_out[32]);
/* 1 if the 32 bytes decode to an ed25519 point whose order-l multiple is the
 * identity (no torsion component), 0 if it has a torsion component, -1 if the
 * bytes are not a curve point (docs/torspec/spec/rend-spec/deriving-keys.md:
 * 464-468). */
int tm_hs_no_torsion (const uint8_t pubkey[32]);

/* --- time periods ------------------------------------------------------ */
/* [TIME-PERIODS]: (minutes since the epoch - rotation offset) / period,
 * floored (docs/torspec/spec/rend-spec/deriving-keys.md:73-90; the worked
 * example there puts 2016-04-13 11:15:01 UTC in period 16903). */
uint64_t tm_hs_period_of_minutes (int64_t  minutes_since_epoch,
                                  uint32_t period_minutes);
uint64_t tm_hs_period_of_time (int64_t unix_seconds, uint32_t period_minutes);

/* --- HSDir selection --------------------------------------------------- */
/* The shared random value that [CLIENTFETCH] pairs with this consensus: the
 * current value in the segment between a new time period and a new SRV, else
 * the previous one (docs/torspec/spec/rend-spec/deriving-keys.md:238-262).
 * *out stays NULL when the consensus carries no SRV at all, which sends
 * tm_hs_hsdirs_fetch down the [client-disaster] path
 * (docs/torspec/spec/rend-spec/shared-random.md:22-38). *other, when the
 * consensus carries both values, receives the second SR value so the fetch can
 * retry with it; it stays NULL when there is none. */
int tm_hs_hsdir_srv (const tm_consensus * cons, const uint8_t ** out,
                     const uint8_t ** other);
/* [WHERE-HSDESC] ranked candidate set: replicas 1..TM_HS_N_REPLICAS, each
 * taking the first TM_HS_SPREAD_FETCH relays whose node indices immediately
 * follow hs_service_index(replica), skipping relays already chosen for a lower
 * replica (docs/torspec/spec/rend-spec/deriving-keys.md:151-192), then the
 * remaining HSDir-flagged relays as the fetch fallback
 * (docs/torspec/spec/rend-spec/deriving-keys.md:196-246). sr32 == NULL uses
 * the SR-less disaster value. TM_HS_OK (with out->n possibly 0) / TM_HS_ERR.
 * cons in: parsed consensus; period: the time period fetched; blinded in:
 * service index key; sr32 in: 32-byte shared-random value or NULL for
 * [client-disaster]; out: filled ranked set. */
int tm_hs_hsdirs_fetch (const tm_consensus * cons, uint64_t period,
                        const uint8_t blinded[32], const uint8_t * sr32,
                        tm_hs_hsdirs * out);
/* Same [WHERE-HSDESC] ranking but with the fallback set UNfiltered by
 * DirPort: on the anonymous BEGIN_DIR route every HSDir answers
 * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream;
 * PHASE B). Same parameter roles as tm_hs_hsdirs_fetch. */
int tm_hs_hsdirs_fetch_anon (const tm_consensus * cons, uint64_t period,
                             const uint8_t blinded[32], const uint8_t * sr32,
                             tm_hs_hsdirs * out);
/* One fetch phase of the [CLIENTFETCH] plan (rend_client engine): phase 0 is
 * the current period with the paired SRV, 1 the same period with the other
 * SRV, 2 the previous period, 3 the next. Outputs the blinded key,
 * subcredential and ranked candidate set for that phase.
 * TM_HS_OK / TM_HS_ERR / TM_HS_ERR_NOBLIND. */
int tm_hs_fetch_phase (tm_bootstrap * boot, const char * onion_address,
                       int phase, uint64_t * period_out, uint8_t blinded[32],
                       uint8_t subcred[32], tm_hs_hsdirs * out);

/* --- URL ---------------------------------------------------------------- */
/* [urls]: GET /tor/hs/3/<z>, z = base64(blinded public key), no ".z" suffix
 * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437). blinded in:
 * KP_hs_blind_id; url/cap: output buffer and its size. TM_HS_OK when it
 * fits, TM_HS_ERR on allocation failure or truncation. */
int tm_hs_url (const uint8_t blinded[32], char * url, size_t cap);
/* The Phase-A plain-DirPort fetch (tm_hs_fetch) was removed 2026-12-11:
 * [urls] requires the anonymous BEGIN_DIR route, which is the
 * tm_hsclient_open pipeline (ADR-012); a test-local pump in
 * tests/unit/test_onion.c keeps the parse-chain scenarios on the mock
 * directory. */

/* --- outer descriptor -------------------------------------------------- */
/* [DESC-OUTER] parse and validate the cleartext layer: version 3, the 30..720
 * lifetime bounds, the descriptor-signing-key-cert via cert.c (type [08]), the
 * 64-bit revision-counter, and extraction (not decryption) of the
 * superencrypted blob. doc/len in: the whole served document — out only
 * aliases it, so doc must outlive desc. TM_HS_OK / TM_HS_ERR. */
int tm_hs_desc_parse_outer (const uint8_t * doc, size_t len, tm_hs_desc * out);
/* Release what the parse allocated (the owned cert DER). Safe on NULL. */
void tm_hs_desc_free (tm_hs_desc * desc);
/* The cert must be type [08], must verify against the blinded public key and
 * must carry it as the signing-key extension
 * (docs/torspec/spec/rend-spec/hsdesc-outer.md:34-38). desc in: parsed outer
 * layer; blinded32 in: KP_hs_blind_id of the descriptor's period.
 * TM_HS_OK / TM_HS_ERR. */
int tm_hs_desc_check_cert (const tm_hs_desc * desc,
                           const uint8_t      blinded32[32]);
/* Ed25519 signature by KP_hs_desc_sign over the [DESC-OUTER] prefix string
 * followed by the document bytes it covers
 * (docs/torspec/spec/rend-spec/hsdesc-outer.md:71-79). desc in: parsed outer
 * layer; TM_HS_OK only when the signature verifies, TM_HS_ERR otherwise. */
int tm_hs_desc_verify_sig (const tm_hs_desc * desc);

#endif /* TORMIN_REND_H */
