/**
 * @file
 * @brief Tor binary certificates and the CERTS cell that carries them.
 * @par Spec
 * - docs/torspec/spec/cert-spec.md#binary-certificate-formats: Tor binary
 *   certificate fields.
 * - docs/torspec/spec/cert-spec.md#ed-certs: the Ed25519 certificate layout and
 *   key type lists.
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells: CERTS cell
 *   framing.
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#auth-responder: the
 *   relay authentication chain.
 *
 * tm_torcert_parse() retains a pointer to the final signature in the caller's
 * DER buffer, which must outlive the parsed tm_torcert. tm_torcert_build() is
 * for test and mock generation only.
 */
#ifndef TORMIN_CERT_H
#define TORMIN_CERT_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"

/**
 * @brief The only certificate version this parser accepts (spec VERSION
 * field).
 */
#define TM_CERT_VERSION 1
/**
 * @brief CERT_TYPE 04: the relay signing key certified by the Ed25519 identity
 * key.
 */
#define TM_CERTTYPE_IDENTITY_V_SIGNING 0x04
/**
 * @brief CERT_TYPE 05: a TLS certificate hash certified by the relay signing
 * key.
 */
#define TM_CERTTYPE_SIGNING_V_TLS_CERT 0x05
/**
 * @brief CERT_TYPE 06: the link authentication key certified by the relay
 * signing key; tm_verify_relay_identity() does not use it.
 */
#define TM_CERTTYPE_SIGNING_V_LINK_AUTH 0x06
/**
 * @brief CERT_TYPE 07: an Ed25519 identity certified by an RSA identity key
 * (an RSA-to-Ed25519 cross-certificate); tm_torcert_parse() accepts only the
 * Ed25519 layout.
 */
#define TM_CERTTYPE_RSA_ID_V_IDENTITY 0x07
/**
 * @brief CERT_TYPE 08: a v3 onion service descriptor signing key certified by
 * the blinded identity key.
 */
#define TM_CERTTYPE_BLINDED_ID_V_SIGNING 0x08
/**
 * @brief CERT_KEY_TYPE 01: the certified key is an Ed25519 key.
 */
#define TM_KEYTYPE_ED25519 0x01
/**
 * @brief CERT_KEY_TYPE 03: the certified key is the SHA-256 digest of the
 * DER-encoded X.509 certificate.
 */
#define TM_KEYTYPE_SHA256_X509 0x03
/**
 * @brief Extension type 04: the 32-byte Ed25519 public key that signs the
 * certificate.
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
     * @brief CERT_KEY_TYPE: what the certified 32 bytes mean (TM_KEYTYPE_*).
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
 * @param der Certificate bytes (in; not copied; cert->sig points into this
 *            buffer, which must outlive cert).
 * @param n Byte count (in; a size below TOR_CERT_MIN_DER is rejected before
 *          any byte is read).
 * @param cert Fields to fill (out; zeroed on entry, then filled as parsing
 *             proceeds; sig points into der on success). On failure the fields
 *             may be partially populated.
 * @return 0 on success; -1 for a short input, wrong version, or a bounds
 *         violation in a field or extension.
 * @note Only a 32-byte signed-with-ed25519-key extension is retained. Unknown
 * extension types are skipped unless AFFECTS_VALIDATION is set, in which case
 * they are rejected. Signature verification is separate. The signature is
 * always the final 64 bytes; the extension list need not end immediately before
 * it.
 */
int tm_torcert_parse (const uint8_t * der, size_t n, tm_torcert * cert);

/**
 * @brief Verify a certificate's signature over its own DER bytes.
 * @param der Certificate bytes (in; everything but the final 64 bytes is
 *            signed).
 * @param n Byte count (in).
 * @param signer_pub 32-byte Ed25519 key to verify with (in; NULL uses the
 *                   certificate's retained extension key and fails if that key
 *                   was not retained).
 * @return 0 when valid; -1 on a parse failure or a missing key; otherwise the
 *         nonzero result from tm_ed25519_verify().
 * @note A non-NULL signer_pub is not compared with the extension key.
 * @see tm_torcert_parse()
 */
int tm_torcert_verify (const uint8_t * der, size_t n,
                       const uint8_t * signer_pub /*32*/);

/**
 * @brief Build a signed certificate (test and mock generation only).
 * @param out Initialized stream to append to (in/out; certificate fields are
 *            appended before signing and remain there if signing fails).
 * @param cert_type TM_CERTTYPE_* value to stamp (in).
 * @param key_type TM_KEYTYPE_* value to stamp (in).
 * @param certified The certified key (in: 32 bytes).
 * @param expires_hours Expiry in hours since the epoch (in).
 * @param add_ed_key_ext Nonzero to append the signed-with-ed25519-key
 *                      extension (in).
 * @param ed_key The extension key (in: 32 bytes when add_ed_key_ext is
 *               nonzero; may be NULL when it is zero).
 * @param signer_seed The Ed25519 seed to sign with (in: 32 bytes).
 * @param signer_pub The matching public key (in: 32 bytes).
 * @return 0 when tm_ed25519_sign() succeeds; -1 when it fails. The signature
 *         is appended only after a successful sign. Buffer append results are
 *         not checked, so 0 does not guarantee a complete certificate.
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
     * @brief The certificate's DER bytes, owned by this item and released by
     * tm_cert_item_free().
     */
    tm_buf der;
} tm_cert_item;

/**
 * @brief Split a CERTS cell payload into its items.
 * @param body Cell body (in: n bytes).
 * @param n Byte count (in).
 * @param items Caller-owned array to fill (out: at most max entries).
 * @param max Capacity of items (in; more certificates are rejected).
 * @param count How many were parsed (out; untouched when n is below 1,
 *              otherwise reset to 0 on a framing or capacity failure).
 * @return 0 when the declared entry framing is accepted; -1 when n is below 1,
 *         an entry header or length exceeds n, or capacity is exceeded. On
 *         framing or capacity failure every item already written is freed and
 *         count is reset to 0. Trailing bytes are ignored. Certificate DER is
 *         not parsed or validated here. A tm_buf_put failure inside the loop is
 *         not checked or reported as -1; the item is still counted and its DER
 *         buffer may be empty.
 */
int tm_certs_cell_parse (const uint8_t * body, size_t n, tm_cert_item * items,
                         int max, int * count);

/**
 * @brief Release the DER buffer of one item.
 * @param item The item (in/out; dereferenced, not NULL-checked; its der buffer
 *             is freed and reset to empty while cert_wire_type is unchanged).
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
 * @param out Initialized stream to append to (in/out; a partial cell remains
 *            appended when an append fails).
 * @param items The certificates (in: n entries, caller-owned).
 * @param n Entry count (in; 0 through 255 for a well-formed cell). The value is
 *          not validated: only its low 8 bits are written as the count and the
 *          loop runs n times, so a negative n writes only the count octet.
 * @return 0 when all appends succeed (including the count-only result for
 *         negative n); -1 when an append fails. Lengths above 65535 and wire
 *         types above 255 are not rejected; their wire fields are truncated as
 *         described on tm_cert_wire_item.
 */
int tm_certs_cell_build (tm_buf * out, const tm_cert_wire_item * items, int n);

/**
 * @brief Check the type-04/type-05 relay authentication chain: type 04
 * (identity signs the signing key) plus type 05 (signing key signs the TLS
 * certificate hash).
 *
 * At most eight CERTS entries are accepted; a payload declaring more is
 * rejected.
 * @param certs_body The CERTS cell body (in: certs_len bytes).
 * @param certs_len Its size (in).
 * @param tls_der The DER-encoded X.509 certificate presented at TLS level (in:
 *                tls_len bytes).
 * @param tls_len Its size (in).
 * @param expected_id_ed The relay identity from the consensus (in; must point
 *                       to 32 bytes).
 * @param out_signing_pub KP_relaysign_ed on success (out; 32 bytes written,
 *                        may be NULL; untouched on failure).
 * @return 0 when all implemented chain checks pass; -1 when a check rejects
 *         the chain.
 * @see tm_torcert_parse()
 */
int tm_verify_relay_identity (const uint8_t * certs_body, size_t certs_len,
                              const uint8_t * tls_der, size_t tls_len,
                              const uint8_t expected_id_ed[32],
                              uint8_t       out_signing_pub[32]);

#endif
