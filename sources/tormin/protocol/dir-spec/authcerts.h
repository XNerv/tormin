/**
 * @file
 * @brief Directory-authority identities, fallback directory mirrors, and the
 * authority key set a consensus is verified against.
 * Declares the read-only tables tm_authorities and tm_fallback_dirs, the
 * tm_authkey and tm_authkeys types, and their lifecycle: init, parse, find,
 * merge, fetch. Normative home: docs/spec-map.md maps this module to
 * docs/torspec/spec/dir-spec/creating-key-certificates.md (certificate
 * grammar) and docs/torspec/spec/dir-spec/general-use-http-urls.md (the
 * /tor/keys/all form); decision docs/decisions/ADR-005-keys-all-union.md.
 * A caller must know before any prototype below that presence in a
 * tm_authkeys set is itself the trust gate - tm_authkeys_parse admits a key
 * only after its dir-key-certification signature verified - and that no
 * code here consults dir-key-expires. */
#ifndef TORMIN_AUTHCERTS_H
#define TORMIN_AUTHCERTS_H
#include <stdint.h>
#include "../common/util.h"

/** @brief One row of the built-in directory-authority table: how to reach an
 * authority and how to recognise the keys that speak for it. */
typedef struct
{
    /** @brief Published nickname of the authority (tor26, dizum, and so on);
     * identification only - the fetch path indexes the table, not the name. */
    const char * nick;

    /** @brief Dotted-quad IPv4 address the authority serves its directory
     * on. */
    const char * ip;

    /** @brief TCP port of that directory: 80 for six authorities, 443 for
     * maatuska, 9231 for moria1. */
    uint16_t dirport;

    /** @brief Authority identity fingerprint: the 20-byte v3 ident, the SHA1 of
     * the DER identity key. Carried with the row for reference; the fetch path
     * routes on ip and dirport alone. */
    uint8_t v3ident[20];
} tm_authority;

/** @brief The built-in directory-authority table, defined once in the
 * implementation with tm_n_authorities rows. */
extern const tm_authority tm_authorities[];

/** @brief Number of rows in tm_authorities, derived from the table itself. */
extern const int tm_n_authorities;

/** @brief One fallback directory mirror, from the list embedded from Tor
 * releases: an address, an ORPort to reach it on, and its identity digest. */
typedef struct
{
    const char * ip; /**< Dotted-quad IPv4 address of the mirror. */

    /** @brief ORPort the mirror advertises; the bootstrap fetches directory
     * documents from it over HTTPS. */
    uint16_t orport;

    /** @brief Identity digest published beside the mirror (out: 20 bytes, the
     * SHA1 of its DER identity key); the bootstrap does not verify it today. */
    uint8_t id[20];
} tm_fallback;

/** @brief Embedded fallback directory mirror table, generated from the tor
 * release list. */
extern const tm_fallback tm_fallback_dirs[];

/** @brief Row count of tm_fallback_dirs, derived from the table itself. */
extern const int tm_n_fallbacks;

/** @brief One authority key as extracted from /tor/keys/all: the two public
 * keys in PKCS#1 DER form, the digests consensus matching uses, and the
 * certificate fingerprint that binds them. */
typedef struct
{
    /** @brief fingerprint item of the certificate: SHA1 of the DER identity
     * key,
     * the same value as the authority v3 ident, and the match key for
     * tm_authkeys_find (out: 20 bytes). */
    uint8_t fingerprint[20];

    /** @brief dir-identity-key body as PKCS#1 DER, held in a tm_buf the key set
     * owns and tm_authkeys_free releases. */
    tm_buf id_der;

    /** @brief dir-signing-key body as PKCS#1 DER, the key a consensus signature
     * is checked against; owned by the set and freed by tm_authkeys_free. */
    tm_buf sign_der;

    /** @brief SHA1 of the DER identity key as the parse recomputed it from the
     * key itself (out: 20 bytes). */
    uint8_t id_digest[20];

    /** @brief SHA1 of the DER signing key as the parse recomputed it (out: 20
     * bytes); matched against the signing-key field of a
     * directory-signature. */
    uint8_t sign_digest[20];

    /** @brief dir-key-published instant in unix UTC seconds; tm_authkeys_parse
     * never reads that item, so a parsed key carries 0 here. */

    /** @brief dir-key-expires instant in unix UTC seconds; tm_authkeys_parse
     * never reads that item, so a parsed key carries 0 and no expiry gate is
     * possible on it. */
    int64_t published, expires;
} tm_authkey;

/** @brief Fixed-capacity set of authority keys, grown by parsing and merging
 * the /tor/keys/all views of several authorities. */
typedef struct
{
    /** @brief Key rows in insertion order; the first n are in use, 24 at
     * most. */
    tm_authkey keys[24];

    /** @brief Rows in use, bounded by the 24-row array; the fetch measures the
     * quorum against it. */
    int n;
} tm_authkeys;

/** @brief Put a key set into the empty state, ready for parse, merge or free.
 * @param auth Set to empty (out; zeroed, which also leaves every tm_buf
 * inside it unallocated). */
void tm_authkeys_init (tm_authkeys * auth);

/** @brief Release the DER storage of every held key and return the set to
 * the empty state.
 * @param auth Set to release (in/out; zeroed on return, so it is safe to
 * free again or to reuse). */
void tm_authkeys_free (tm_authkeys * auth);

/** @brief Walk a /tor/keys/all document and append every dir-key-certificate
 * whose own dir-key-certification signature verifies.
 * @param auth Destination set (in/out; accepted keys are appended after those
 *             already held, and a rejected certificate leaves the earlier ones
 *             in place).
 * @param doc Document bytes (in; owned by the caller, referenced only during
 *            the call).
 * @param len Byte count of doc (in).
 * @return 0 when the walk finished, including a document that held no
 * certificate at all; -1 on the first certificate that is truncated, whose
 * fingerprint line does not decode, that lacks dir-key-certification, whose
 * certification signature does not verify, or once 24 keys are already held. */
int tm_authkeys_parse (tm_authkeys * auth, const char * doc, size_t len);
/* (tm_authkey_validate was declared with no definition anywhere - removed
 * as dead declaration 2026-12-11; the internal certification (RSA
 * raw-digest over the prefix up to "dir-key-certification"+NL) and digest
 * consistency are verified inside tm_authkeys_parse itself
 * (docs/torspec/spec/dir-spec/creating-key-certificates.md)) */

/** @brief Locate a key by the identity fingerprint a directory-signature
 * line names.
 * @param auth Set to search (in).
 * @param identity Authority identity fingerprint to match (in; 20 bytes,
 * compared against tm_authkey.fingerprint, the v3 ident).
 * @return Index into auth->keys of the first row carrying that fingerprint,
 * or -1 when no row does. */
int tm_authkeys_find (const tm_authkeys * auth, const uint8_t identity[20]);

/** @brief Build the key set from the directory: query the configured overrides,
 * else union the partial /tor/keys/all views across the built-in authorities
 * until a quorum of keys is present.
 * @param auth Set to rebuild (in/out; the production path empties it first,
 *             then fills it with the union; the override path empties it only
 *             after an override HTTP request returns 0, before parsing that
 *             body, so on HTTP failure for every override it is left as passed
 *             in; on -1 it holds whatever partial union or parsed view was
 *             collected).
 * @return 0 once a majority of tm_n_authorities keys is held, being
 * tm_n_authorities / 2 + 1; -1 below that. With overrides configured the
 * answer is 0 as soon as one override yields a single key. */
int tm_authkeys_fetch (tm_authkeys * auth);

/** @brief Union a second key set into this one, taking by fingerprint only
 * the keys this set does not already hold.
 * @param auth Destination (in/out; both DER buffers are copied, so the
 * result stays valid after src is freed).
 * @param src Set to draw from (in; borrowed, never written, never emptied).
 * @return Number of keys auth holds after the union; the walk stops early
 * once the 24-row array is full. */
int tm_authkeys_merge (tm_authkeys * auth, const tm_authkeys * src);

#endif
