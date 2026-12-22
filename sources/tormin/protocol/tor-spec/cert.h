/**
 * @file
 * @brief Tor binary certificates (ED-CERTs) and the CERTS cell that carries
 * them.
 * @par Spec
 * - docs/torspec/spec/cert-spec.md#binary-certificate-formats: the DER layout
 *   every parser here reads.
 * - docs/torspec/spec/cert-spec.md#tor-ed25519-certificates: the certificate
 *   and key type lists.
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells: the CERTS
 *   cell framing, built and split by the functions below.
 * A certificate is parsed and, on the test and mock path only, rebuilt by
 * tm_torcert_build: the signature is checked over the caller's own bytes, so
 * the DER buffer must outlive the tm_torcert that points into it. */
#ifndef TORMIN_CERT_H
#define TORMIN_CERT_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/** @brief The only certificate version this parser accepts (spec VERSION
 * field). */
#define TM_CERT_VERSION 1
/** @brief CERT_TYPE value 04: an identity key certifying a signing key. */
#define TM_CERTTYPE_IDENTITY_V_SIGNING 0x04
/** @brief CERT_TYPE value 05: a signing key certifying the hash of a TLS
 * certificate. */
#define TM_CERTTYPE_SIGNING_V_TLS_CERT 0x05
/** @brief CERT_TYPE value 06: a signing key certifying link authority
 * (RSA-era; not accepted here). */
#define TM_CERTTYPE_SIGNING_V_LINK_AUTH 0x06
/** @brief CERT_TYPE value 07: an RSA identity cross-certifying an Ed25519
 * identity. */
#define TM_CERTTYPE_RSA_ID_V_IDENTITY 0x07
/** @brief CERT_TYPE value 08: a v3 onion service blinded id certifying its
 * signing key. */
#define TM_CERTTYPE_BLINDED_ID_V_SIGNING 0x08
/** @brief CERT_KEY_TYPE 01: the certified key is an Ed25519 point. */
#define TM_KEYTYPE_ED25519 0x01
/** @brief CERT_KEY_TYPE 03: the certified key is the SHA-256 of an X.509
 * certificate. */
#define TM_KEYTYPE_SHA256_X509 0x03
/** @brief Extension type 04: the certificate was also signed by an Ed25519
 * key, which follows. */
#define TM_CERTEXT_SIGNED_WITH_ED25519_KEY 0x04

/** @brief One parsed Tor binary certificate: its fields, the retained
 * extension, and a pointer into the caller's DER. */
typedef struct
{
    /** @brief Version byte; the parser rejects anything but TM_CERT_VERSION. */
    uint8_t version;
    /** @brief CERT_TYPE: which key certifies which (TM_CERTTYPE_*). */
    uint8_t cert_type;
    /** @brief EXPERTIME_HOURS: hours since the Unix epoch, not seconds. */
    uint32_t expires_hours; /* hours since the Unix epoch */
    /** @brief CERT_KEY_TYPE: what the certified 32 bytes mean
     * (TM_KEYTYPE_*). */
    uint8_t key_type;
    /** @brief CERTIFIED_KEY: the key being certified (meaning per key_type). */
    uint8_t certified[32];
    /** @brief 1 when a signed-with-ed25519-key extension was retained. */
    int has_ext_ed_key;
    /** @brief The Ed25519 key from that extension; valid only with
     * has_ext_ed_key. */
    uint8_t ext_ed_key[32];
    /** @brief The final 64 signature bytes, pointing INTO der: it never owns
     * them. */
    const uint8_t * sig; /* the final 64 bytes, inside the DER */
} tm_torcert;

/** @brief Parse one DER-encoded Tor binary certificate into its fields.
 * @param der The certificate bytes (in; not copied, retained by cert->sig).
 * @param n Their size (in; below the minimum length is rejected without
 *          reading).
 * @param cert Fields to fill (out: zeroed first, then filled; sig points into
 *             der).
 * @return 0 parsed; -1 too short, wrong version, or a field running past the
 * end.
 * @note Only the signed-with-ed25519-key extension is retained; an extension
 * of that type whose length is not 32 is skipped and the certificate still
 * parses. */
int tm_torcert_parse (const uint8_t * der, size_t n, tm_torcert * cert);

/** @brief Verify a certificate's signature over its own DER bytes.
 * @param der The certificate bytes (in; the signed part is everything but the
 *            last 64).
 * @param n Their size (in).
 * @param signer_pub The 32-byte Ed25519 key to verify with (in; NULL uses the
 *                   certificate's own extension key).
 * @return 0 valid; -1 parse failure, verification failure, or no key to
 * verify with. */
int tm_torcert_verify (const uint8_t * der, size_t n,
                       const uint8_t * signer_pub /*32*/);

/** @brief Build a signed certificate (test and mock path only: production never
 * mints one).
 * @param out The DER to append (inout: bytes are appended even when signing
 *            later fails).
 * @param cert_type TM_CERTTYPE_* value to stamp (in).
 * @param key_type TM_KEYTYPE_* value to stamp (in).
 * @param certified The certified key (in: 32 bytes).
 * @param expires_hours Expiry in hours since the epoch (in).
 * @param add_ed_key_ext 1 to append the signed-with-ed25519-key extension (in).
 * @param ed_key The extension key (in: 32 bytes, used when add_ed_key_ext).
 * @param signer_seed The Ed25519 seed to sign with (in: 32 bytes).
 * @param signer_pub The matching public key (in: 32 bytes).
 * @return 0 built and signed; -1 the signature failed. */
int tm_torcert_build (tm_buf * out, uint8_t cert_type, uint8_t key_type,
                      const uint8_t certified[32], uint32_t expires_hours,
                      int add_ed_key_ext, const uint8_t ed_key[32],
                      const uint8_t signer_seed[32],
                      const uint8_t signer_pub[32]);

/** @brief One certificate inside a parsed CERTS cell: its wire type plus its
 * own DER buffer. */
typedef struct
{
    /** @brief The 2-octet certificate type as it appeared on the wire. */
    uint16_t cert_wire_type;
    /** @brief The certificate's DER bytes, owned by this item and released
     * by tm_cert_item_free(). */
    tm_buf der;
} tm_cert_item;

/** @brief Split a CERTS cell payload into its items.
 * @param body The cell body (in: n bytes).
 * @param n Its size (in).
 * @param items Caller-owned array to fill (out: at most max entries).
 * @param max Capacity of items (in; more certificates than this are rejected).
 * @param count How many were parsed (out; untouched when n is below 1, reset to
 *              0 on a malformed or over-capacity parse).
 * @return 0 parsed; -1 when n is below 1, or when the payload is malformed
 * or over capacity - in the latter cases every item already written is freed
 * and count is reset to 0. A tm_buf_put failure inside the loop is not
 * checked and is not reported as -1. */
int tm_certs_cell_parse (const uint8_t * body, size_t n, tm_cert_item * items,
                         int max, int * count);

/** @brief Release the DER buffer of one item.
 * @param item The item (inout: buffer freed, zeroed, do not reuse; NULL is
 *             not ignored - the item is dereferenced). */
void tm_cert_item_free (tm_cert_item * item);

/** @brief One certificate as input to tm_certs_cell_build(): a type and
 * borrowed DER bytes. */
typedef struct
{
    uint16_t wire_type /**< The 2-octet certificate type to write. */;
    /** @brief The certificate DER (in: borrowed for the call, never freed
     * here). */
    const uint8_t * der;
    size_t          len /**< Size of der in bytes. */;
} tm_cert_wire_item;

/** @brief Serialize a CERTS cell into a stream.
 * @param out The stream to append to (inout: a complete cell is appended on
 *            success; on a mid-loop allocation failure the partial cell already
 *            appended is left in out).
 * @param items The certificates (in: n entries, caller-owned).
 * @param n How many entries (in).
 * @return 0 the cell was built; -1 an allocation failed, with out holding
 * whatever was already appended. */
int tm_certs_cell_build (tm_buf * out, const tm_cert_wire_item * items, int n);

/** @brief Validate a channel's authentication chain: type 04 (identity signs
 * the signing key) plus type 05 (signing key signs the TLS certificate hash).
 * @param certs_body The CERTS cell body (in: certs_len bytes).
 * @param certs_len Its size (in).
 * @param tls_der The X.509 certificate presented at TLS level (in: tls_len
 *                bytes).
 * @param tls_len Its size (in).
 * @param expected_id_ed The relay identity from the consensus (in: 32 bytes).
 * @param out_signing_pub KP_relaysign_ed on success (out; may be NULL).
 * @return 0 the chain holds and is not expired; -1 rejected.
 * @par Spec
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#auth-responder: the
 *   chain this walks, step by step. */
int tm_verify_relay_identity (const uint8_t * certs_body, size_t certs_len,
                              const uint8_t * tls_der, size_t tls_len,
                              const uint8_t expected_id_ed[32],
                              uint8_t       out_signing_pub[32]);

#endif
