/**
 * @file
 * @brief Directory-authority identities, fallback directory mirrors, and the
 * authority key set a consensus is verified against.
 *
 * Terminology: ORPort (Onion Router Port), DER (Distinguished Encoding
 * Rules), PKCS#1 (Public-Key Cryptography Standards #1), RSA
 * (Rivest-Shamir-Adleman), SHA1 (Secure Hash Algorithm 1), and HTTPS
 * (HTTP Secure) are used below.
 *
 * Declares the read-only tables tm_authorities and tm_fallback_dirs, the
 * tm_authkey and tm_authkeys types, and their lifecycle: init, parse, find,
 * merge, fetch. A caller must know before any prototype below that
 * tm_authkeys_parse admits a key only after RSA verification of its
 * dir-key-certification signature over the parser's signed prefix succeeds,
 * while tm_authkeys_merge copies existing rows without re-verification. No
 * code here checks dir-key-published and dir-key-expires presence and syntax;
 * expiry policy remains with the caller. Key-union policy:
 * docs/decisions/ADR-005-keys-all-union.md.
 * @par Spec
 * - docs/torspec/spec/dir-spec/creating-key-certificates.md: certificate
 *   grammar.
 * - docs/torspec/spec/dir-spec/general-use-http-urls.md: the /tor/keys/all
 *   form.
 */
#ifndef TORMIN_AUTHCERTS_H
#define TORMIN_AUTHCERTS_H
#include <stdint.h>
#include "../common/util.h"

/**
 * @brief One row of the built-in directory-authority table: how to reach an
 * authority and how to recognise the keys that speak for it.
 */
typedef struct
{
    /**
     * @brief Published nickname of the authority (tor26, dizum, and so on).
     *
     * Identification only: the fetch path indexes the table, not the name.
     */
    const char * nick;

    /**
     * @brief Dotted-quad IPv4 address on which the authority serves its
     * directory service.
     */
    const char * ip;

    /**
     * @brief TCP port of that directory: 80 for six authorities, 443 for
     * maatuska, 9231 for moria1.
     */
    uint16_t dirport;

    /**
     * @brief Authority identity fingerprint: the 20-byte v3 ident, the SHA1 of
     * the DER identity key in the built-in table.
     *
     * The fetch path routes on ip and dirport alone; this value is carried for
     * reference.
     */
    uint8_t v3ident[20];
} tm_authority;

/**
 * @brief The built-in directory-authority table, defined once in the
 * implementation with tm_n_authorities rows.
 */
extern const tm_authority tm_authorities[];

/**
 * @brief Number of rows in tm_authorities, derived from the table itself.
 */
extern const int tm_n_authorities;

/**
 * @brief One fallback directory mirror, from the list embedded from Tor
 * releases: an address, an ORPort to reach it on, and its identity digest.
 */
typedef struct
{
    /**
     * @brief Dotted-quad IPv4 address of the mirror.
     */
    const char * ip;

    /**
     * @brief ORPort the mirror advertises; the bootstrap fetches directory
     * documents from it over HTTPS.
     */
    uint16_t orport;

    /**
     * @brief Identity digest published beside the mirror: 20 bytes, the SHA1
     * of its DER identity key.
     *
     * The bootstrap does not verify this digest.
     */
    uint8_t id[20];
} tm_fallback;

/**
 * @brief Embedded fallback directory mirror table, generated from the tor
 * release list.
 */
extern const tm_fallback tm_fallback_dirs[];

/**
 * @brief Row count of tm_fallback_dirs, derived from the table itself.
 */
extern const int tm_n_fallbacks;

/**
 * @brief One authority key as extracted from /tor/keys/all: the two public
 * keys in PKCS#1 DER form, the digests consensus matching uses, and the
 * certificate fingerprint that binds them.
 */
typedef struct
{
    /**
     * @brief Certificate fingerprint item decoded from hex (20 bytes).
     *
     * The normative value is SHA1 of the DER identity key, and this field is
     * the match key for tm_authkeys_find. The parser does not compare it with
     * id_digest.
     */
    uint8_t fingerprint[20];

    /**
     * @brief dir-identity-key body as PKCS#1 DER, held in a tm_buf owned by
     * the key set and released by tm_authkeys_free.
     */
    tm_buf id_der;

    /**
     * @brief dir-signing-key body as PKCS#1 DER, the key a consensus signature
     * is checked against; owned by the set and freed by tm_authkeys_free.
     */
    tm_buf sign_der;

    /**
     * @brief SHA1 recomputed by the parser from id_der (20 bytes).
     *
     * The parser ignores tm_sha1's return status, so a backend failure can
     * leave this field undefined even when the row is counted.
     */
    uint8_t id_digest[20];

    /**
     * @brief SHA1 recomputed by the parser from sign_der (20 bytes); matched
     * against the signing-key field of a directory-signature.
     *
     * The parser ignores tm_sha1's return status, so a backend failure can
     * leave this field undefined even when the row is counted.
     */
    uint8_t sign_digest[20];

    /**
     * @brief Certificate publication and expiry instants in Unix UTC seconds.
     *
     * tm_authkeys_parse leaves both fields unchanged for the row being parsed;
     * it does not read dir-key-published or dir-key-expires.
     * tm_authkeys_merge copies both values from src. A zero-initialized set
     * therefore carries zero here unless a merged row supplies other values;
     * no expiry gate is applied.
     */
    int64_t published, expires;
} tm_authkey;

/**
 * @brief Fixed-capacity set of authority keys, grown by parsing and merging
 * the /tor/keys/all views of several authorities.
 */
typedef struct
{
    /**
     * @brief Key rows in insertion order; the first n are in use, at most 24.
     */
    tm_authkey keys[24];

    /**
     * @brief Rows in use, bounded by the 24-row array; the fetch measures the
     * quorum against it.
     */
    int n;
} tm_authkeys;

/**
 * @brief Put a key set into the empty state, ready for parse, merge or free.
 * @param auth Key set storage (out; zeroed, which also leaves every tm_buf
 *             inside it unallocated; prior allocations are not released).
 */
void tm_authkeys_init (tm_authkeys * auth);

/**
 * @brief Release the DER storage of every held key and return the set to
 * the empty state.
 * @param auth Key set to release (in/out; zeroed on return, so it is safe to
 *             free again or to reuse).
 */
void tm_authkeys_free (tm_authkeys * auth);

/**
 * @brief Walk a /tor/keys/all document and append every dir-key-certificate
 * whose own dir-key-certification signature verifies.
 * @param auth Destination set (in/out; initialized storage; accepted keys are
 *             appended after those already held, and earlier keys remain in
 *             place when a later certificate fails).
 * @param doc Document bytes (in; owned by the caller, referenced only during
 *            the call).
 * @param len Byte count of doc (in).
 * @return 0 when the line walk finishes, including a document that held no
 *         certificate; -1 when a certificate cannot be completed or verified,
 *         a fingerprint line cannot be decoded to 20 bytes, certification is
 *         absent or invalid, or a certificate is encountered when 24 keys are
 *         already held. The failed key is not counted.
 * @note The parser enforces certificate version 3, required-item presence and
 *       multiplicity, cross-certificate verification, and fingerprint/digest
 *       consistency. Object armor and base64 errors are not independently
 *       rejected.
 *
 * @note Implementation caveat: verification covers the bytes from the
 *       certificate start through one byte after the 21-byte
 *       dir-key-certification keyword. With no arguments, that byte is NL;
 *       with arguments, it is the first separator and the arguments and NL
 *       are excluded. The specification includes the keyword arguments
 *       through NL in the signed prefix
 *       (docs/torspec/spec/dir-spec/netdoc.md#signing), so nonempty arguments
 *       do not follow the specified signing contract.
 */
int tm_authkeys_parse (tm_authkeys * auth, const char * doc, size_t len);
/* tm_authkey_validate is not declared. Certification is verified inside
 * tm_authkeys_parse(); fingerprint/digest consistency and expiry are not
 * checked (docs/torspec/spec/dir-spec/creating-key-certificates.md)
 */

/**
 * @brief Locate a key by the identity fingerprint a directory-signature
 * line names.
 * @param auth Set to search (in).
 * @param identity Authority identity fingerprint to match (in; 20 bytes,
 *                 compared against tm_authkey.fingerprint).
 * @return Index into auth->keys of the first row carrying that fingerprint,
 *         or -1 when no row does.
 */
int tm_authkeys_find (const tm_authkeys * auth, const uint8_t identity[20]);

/**
 * @brief Build the key set from the directory: query the configured overrides,
 * else union the partial /tor/keys/all views across the built-in authorities.
 * @param auth Set to rebuild (in/out; the production path empties it first.
 *             An override request empties it only after that HTTP request
 *             returns 0, before parsing the body; if every override HTTP GET
 *             fails, the prior contents remain. A later failure can leave a
 *             partial union or parsed view).
 * @return 0 when the production path holds a majority of tm_n_authorities
 *         keys (tm_n_authorities / 2 + 1), or when an override response
 *         parses successfully and yields at least one key; -1 otherwise.
 *         Production fetching tries authorities until all have been tried or
 *         the set reaches or exceeds tm_n_authorities keys, rather than
 *         stopping at the majority threshold. Override responses use the
 *         tm_http_get 0 (2xx) result rather than a status == 200 check.
 * @note In production, every HTTP 200 response is cached under its
 *       TOR_DOC_KEYSALL_FMT key before parsing; cache failures do not affect
 *       the fetch result.
 */
int tm_authkeys_fetch (tm_authkeys * auth);

/**
 * @brief Union a second key set into this one, taking by fingerprint only
 * the keys this set does not already hold.
 * @param auth Destination (in/out; both DER buffers are copied when allocation
 *             succeeds, so the result is intended to stay valid after src is
 *             freed).
 * @param src Set to draw from (in; borrowed, never written, never emptied;
 *            its rows are not re-verified).
 * @return Number of keys auth holds after the union; the walk stops early
 *         once the 24-row array is full. A DER-copy allocation failure is not
 *         returned and the row remains counted. Each tm_buf_put result is
 *         ignored, so the pair of DER buffers can be empty or only partially
 *         populated after such a failure.
 */
int tm_authkeys_merge (tm_authkeys * auth, const tm_authkeys * src);

#endif
