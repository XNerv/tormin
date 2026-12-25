/**
 * @file
 * @brief Tor binary certificates and the CERTS cell that carries them.
 * @par Spec
 * - docs/torspec/spec/cert-spec.md#binary-certificate-formats: the Tor binary
 *   certificate field definitions.
 * - docs/torspec/spec/cert-spec.md#ed-certs: the Tor Ed25519 certificate
 *   layout and key type lists.
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells: the CERTS
 *   cell framing, built and split by the functions below.
 *
 * tm_torcert_parse() retains a pointer to the final signature in the caller's
 * DER (Distinguished Encoding Rules) buffer, which must outlive the parsed
 * tm_torcert. tm_torcert_verify() checks that signature; tm_torcert_build()
 * is for test and mock certificate generation only.
 */
#ifndef TORMIN_CERT_H
#define TORMIN_CERT_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief The only certificate version this parser accepts (spec VERSION
 * field).
 */
#define TM_CERT_VERSION 1
/**
 * @brief CERT_TYPE value 04: the relay signing key certified by the Ed25519
 * identity key.
 */
#define TM_CERTTYPE_IDENTITY_V_SIGNING 0x04
/**
 * @brief CERT_TYPE value 05: a TLS certificate hash certified by the relay
 * signing key.
 */
#define TM_CERTTYPE_SIGNING_V_TLS_CERT 0x05
/**
 * @brief CERT_TYPE value 06: the link authentication key certified by the
 * relay signing key. This type is not used by tm_verify_relay_identity().
 */
#define TM_CERTTYPE_SIGNING_V_LINK_AUTH 0x06
/**
 * @brief CERT_TYPE value 07: an Ed25519 identity certified by an RSA identity
 * key (an RSA-to-Ed25519 cross-certificate). tm_torcert_parse() implements
 * only the Ed25519 certificate layout, not the RSA cross-certificate layout.
 */
#define TM_CERTTYPE_RSA_ID_V_IDENTITY 0x07
/**
 * @brief CERT_TYPE value 08: a v3 onion service descriptor signing key
 * certified by the blinded identity key.
 */
#define TM_CERTTYPE_BLINDED_ID_V_SIGNING 0x08
/**
 * @brief CERT_KEY_TYPE 01: the certified key is an Ed25519 point.
 */
#define TM_KEYTYPE_ED25519 0x01
/**
 * @brief CERT_KEY_TYPE 03: the certified key is the SHA-256 digest of the
 * DER-encoded X.509 certificate.
 */
#define TM_KEYTYPE_SHA256_X509 0x03
/**
 * @brief Extension type 04: carries the 32-byte Ed25519 public key used to
 * sign the certificate.
 */
#define TM_CERTEXT_SIGNED_WITH_ED25519_KEY 0x04

/**
 * @brief One parsed Tor binary certificate: its fields, the retained
 * extension, and a pointer into the caller's DER.
 */
typedef struct
{
    /**
     * @brief Version byte; the parser rejects anything but TM_CERT_VERSION.
     */
    uint8_t version;
    /**
     * @brief CERT_TYPE: which key certifies which (TM_CERTTYPE_*).
     */
    uint8_t cert_type;
    /**
     * @brief EXPIRATION_DATE: hours since the Unix epoch, not seconds.
     */
    uint32_t expires_hours;
    /**
     * @brief CERT_KEY_TYPE: what the certified 32 bytes mean
     * (TM_KEYTYPE_*).
     */
    uint8_t key_type;
    /**
     * @brief CERTIFIED_KEY: the key being certified (meaning per key_type).
     */
    uint8_t certified[32];
    /**
     * @brief 1 when a 32-byte signed-with-ed25519-key extension was retained;
     * otherwise 0.
     */
    int has_ext_ed_key;
    /**
     * @brief The Ed25519 key from that extension; valid only with
     * has_ext_ed_key.
     */
    uint8_t ext_ed_key[32];
    /**
     * @brief The final 64 signature bytes, pointing INTO der: it never owns
     * them. The DER must remain alive and unchanged while this pointer is
     * used.
     */
    const uint8_t * sig;
} tm_torcert;

/**
 * @brief Parse one DER-encoded Tor binary certificate into its fields.
 * @param der The certificate bytes (in; not copied, retained by cert->sig; the
 * buffer must outlive the parsed certificate).
 * @param n Their size (in; sizes below TOR_CERT_MIN_DER are rejected before
 *          any der byte is read).
 * @param cert Fields to fill (out; zeroed on entry, then filled as parsing
 * proceeds; sig points into der on success). On failure the fields may be
 * partially populated.
 * @return 0 parsed; -1 for a detected short input, wrong version, or bounds
 * violation in a field or extension.
 * @note Only a 32-byte signed-with-ed25519-key extension is retained; other
 * lengths of that type are ignored after their bounds checks. Unknown
 * extension types are skipped after their bounds checks. ExtFlags are read
 * but ignored; unknown extensions are not rejected solely for being unknown
 * or for AFFECTS_VALIDATION. Parsing does not verify the signature. The
 * signature is always the final 64 bytes; the parser does not require the
 * extension list to end immediately before it. The implementation also has
 * next-list-byte handling for multi-extension input that is not present in
 * the cited Ed25519 layout.
 */
int tm_torcert_parse (const uint8_t * der, size_t n, tm_torcert * cert);

/**
 * @brief Verify a certificate's signature over its own DER bytes.
 * @param der The certificate bytes (in; the signed part is everything but the
 *            last 64).
 * @param n Their size (in).
 * @param signer_pub The 32-byte Ed25519 key to verify with (in; NULL uses the
 * certificate's own extension key, and fails if that key was not retained).
 * @return 0 when valid; -1 for a parse failure or no key, otherwise the
 * nonzero result from tm_ed25519_verify().
 * @note With a non-NULL signer_pub, the retained extension key is not compared
 * with signer_pub.
 * @see tm_torcert_parse().
 */
int tm_torcert_verify (const uint8_t * der, size_t n,
                       const uint8_t * signer_pub /*32*/);

/**
 * @brief Build a signed certificate (test and mock path only: production never
 * mints one).
 * @param out The initialized DER stream to append to (in/out; certificate
 *            fields are appended before signing, and remain there if signing
 *            fails).
 * @param cert_type TM_CERTTYPE_* value to stamp (in).
 * @param key_type TM_KEYTYPE_* value to stamp (in).
 * @param certified The certified key (in: 32 bytes).
 * @param expires_hours Expiry in hours since the epoch (in).
 * @param add_ed_key_ext Nonzero to append the signed-with-ed25519-key
 * extension (in).
 * @param ed_key The extension key (in: 32 bytes when add_ed_key_ext is
 * nonzero; may be NULL when it is zero).
 * @param signer_seed The Ed25519 seed to sign with (in: 32 bytes).
 * @param signer_pub The matching public key (in: 32 bytes).
 * @return 0 when tm_ed25519_sign() succeeded; -1 when it failed. The signature
 * is appended only after successful signing. The return values of the buffer
 * append operations are not checked, so 0 does not guarantee that every
 * certificate byte was appended.
 */
int tm_torcert_build (tm_buf * out, uint8_t cert_type, uint8_t key_type,
                      const uint8_t certified[32], uint32_t expires_hours,
                      int add_ed_key_ext, const uint8_t ed_key[32],
                      const uint8_t signer_seed[32],
                      const uint8_t signer_pub[32]);

/**
 * @brief One certificate inside a parsed CERTS cell: its wire type plus its
 * own DER buffer.
 */
typedef struct
{
    /**
     * @brief The one-octet certificate type as it appeared on the wire,
     * stored in a uint16_t member.
     */
    uint16_t cert_wire_type;
    /**
     * @brief The certificate's DER bytes, owned by this item and released
     * by tm_cert_item_free().
     */
    tm_buf der;
} tm_cert_item;

/**
 * @brief Split a CERTS cell payload into its items.
 * @param body The cell body (in: n bytes).
 * @param n Its size (in).
 * @param items Caller-owned array to fill (out: at most max entries).
 * @param max Capacity of items (in; more certificates than this are rejected).
 * @param count How many were parsed (out; untouched when n is below 1, reset
 * to 0 on a framing or capacity failure).
 * @return 0 when the declared entry framing is accepted; -1 when n is below
 * 1, an entry header or length exceeds n, or the entry capacity is exceeded.
 * On framing or capacity failure, every item already written is freed and
 * count is reset to 0. Trailing bytes are ignored. Certificate DER is not
 * parsed or validated here. A tm_buf_put failure inside the loop is not
 * checked or reported as -1; the item is still counted and its DER buffer may
 * be empty.
 */
int tm_certs_cell_parse (const uint8_t * body, size_t n, tm_cert_item * items,
                         int max, int * count);

/**
 * @brief Release the DER buffer of one item.
 * @param item The item (in/out; its der buffer is freed and reset to empty,
 * while cert_wire_type is unchanged). NULL is not ignored; the item is
 * dereferenced.
 */
void tm_cert_item_free (tm_cert_item * item);

/**
 * @brief One certificate as input to tm_certs_cell_build(): a type and
 * borrowed DER bytes.
 */
typedef struct
{
    /**
     * @brief The certificate type to write. Only its low 8 bits are emitted;
     * the CERTS wire field is one octet.
     */
    uint16_t wire_type;
    /**
     * @brief The certificate DER (in: borrowed for the call, never freed
     * here).
     */
    const uint8_t * der;
    /**
     * @brief Size of der in bytes. tm_certs_cell_build() writes only the low
     * 16 bits in CertLen but copies len bytes.
     */
    size_t len;
} tm_cert_wire_item;

/**
 * @brief Serialize a CERTS cell into a stream.
 * @param out The initialized stream to append to (in/out: for a well-formed
 *            cell, a complete cell is appended on success; on a mid-loop
 *            allocation failure the partial cell already appended is left in
 *            out).
 * @param items The certificates (in: n entries, caller-owned).
 * @param n How many entries (in; use 0 through 255 for a well-formed cell.
 * The range is not validated: the count octet uses the low 8 bits and the loop
 * uses n; a negative n writes only the count octet).
 * @return 0 when all requested appends succeed, including the count-only
 * result for negative n; -1 when an append fails, with out holding whatever
 * was already appended. Lengths above 65535 and wire types above 255 are not
 * rejected; their wire fields are truncated as described by the item members.
 */
int tm_certs_cell_build (tm_buf * out, const tm_cert_wire_item * items, int n);

/**
 * @brief Check the implemented type-04/type-05 relay authentication chain:
 * type 04 (identity signs the signing key) plus type 05 (signing key signs the
 * TLS certificate hash).
 * The wrapper accepts at most eight CERTS entries; payloads declaring more
 * than eight entries are rejected.
 * @param certs_body The CERTS cell body (in: certs_len bytes).
 * @param certs_len Its size (in).
 * @param tls_der The DER-encoded X.509 certificate presented at TLS level
 *                (in: tls_len bytes).
 * @param tls_len Its size (in).
 * @param expected_id_ed The relay identity from the consensus (in; must point
 * to 32 bytes).
 * @param out_signing_pub KP_relaysign_ed on success (out; 32 bytes written,
 * may be NULL; untouched on failure).
 * @return 0 when all implemented chain checks pass; -1 when a check rejects
 * the chain.
 * @note ExtFlags are ignored by tm_torcert_parse(); this function does not
 * reject an unknown extension solely because it is marked AFFECTS_VALIDATION.
 * @par Spec
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#auth-responder: the
 *   chain this walks, step by step.
 */
int tm_verify_relay_identity (const uint8_t * certs_body, size_t certs_len,
                              const uint8_t * tls_der, size_t tls_len,
                              const uint8_t expected_id_ed[32],
                              uint8_t       out_signing_pub[32]);

#endif
