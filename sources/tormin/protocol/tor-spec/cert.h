/* tormin — Tor binary certificates (docs/torspec/spec/cert-spec.md) + CERTS
 * cells */
#ifndef TORMIN_CERT_H
#define TORMIN_CERT_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

#define TM_CERT_VERSION 1
/* CERT_TYPE values */
#define TM_CERTTYPE_IDENTITY_V_SIGNING 0x04
#define TM_CERTTYPE_SIGNING_V_TLS_CERT 0x05
#define TM_CERTTYPE_SIGNING_V_LINK_AUTH 0x06
#define TM_CERTTYPE_RSA_ID_V_IDENTITY 0x07
/* v3 onion service descriptor signing-key cross-certificate: the type the
 * outer wrapper mandates (docs/torspec/spec/rend-spec/hsdesc-outer.md:37,
 * docs/torspec/spec/cert-spec.md:186 [08] BLINDED_ID_V_SIGNING) */
#define TM_CERTTYPE_BLINDED_ID_V_SIGNING 0x08
/* CERT_KEY_TYPE */
#define TM_KEYTYPE_ED25519 0x01
#define TM_KEYTYPE_SHA256_X509 0x03
/* ext type */
#define TM_CERTEXT_SIGNED_WITH_ED25519_KEY 0x04

typedef struct
{
    uint8_t  version;
    uint8_t  cert_type;
    uint32_t expires_hours; /* hours since the Unix epoch */
    uint8_t  key_type;
    uint8_t  certified[32];
    /* signed-with-ed25519-key extension, when present */
    int             has_ext_ed_key;
    uint8_t         ext_ed_key[32];
    const uint8_t * sig; /* the final 64 bytes, inside the DER */
} tm_torcert;

/* parse one DER-encoded Tor binary certificate into *out */
int tm_torcert_parse (const uint8_t * der, size_t n, tm_torcert * out);
/* verify signature with signer_pub (uses ext_ed_key if signer is NULL) */
int tm_torcert_verify (const uint8_t * der, size_t n,
                       const uint8_t * signer_pub /*32*/);
/* build (tests/mocks): signed part = fields before the signature */
int tm_torcert_build (tm_buf * out, uint8_t cert_type, uint8_t key_type,
                      const uint8_t certified[32], uint32_t expires_hours,
                      int add_ed_key_ext, const uint8_t ed_key[32],
                      const uint8_t signer_seed[32],
                      const uint8_t signer_pub[32]);

/* CERTS cell item (CERTS cell layout:
 * docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells) */
typedef struct
{
    uint16_t cert_wire_type;
    tm_buf   der;
} tm_cert_item;
int tm_certs_cell_parse (const uint8_t * body, size_t n, tm_cert_item * items,
                         int max, int * count);
/* release the item’s der buffer */
void tm_cert_item_free (tm_cert_item * it);
typedef struct
{
    uint16_t        wire_type;
    const uint8_t * der;
    size_t          len;
} tm_cert_wire_item;
int tm_certs_cell_build (tm_buf * out, const tm_cert_wire_item * items, int n);

/* Validate a channel authentication chain from a CERTS cell:
   cert type 4 (identity->signing) + type 5 (signing->hash of the TLS cert).
   tls_der = the X.509 DER presented at TLS level; expected_id_ed = consensus
   id. Fills out_signing_pub[32] with KP_relaysign_ed. Chain rules:
   docs/torspec/spec/tor-spec/negotiating-channels.md#auth-responder */
int tm_verify_relay_identity (const uint8_t * certs_body, size_t certs_len,
                              const uint8_t * tls_der, size_t tls_len,
                              const uint8_t expected_id_ed[32],
                              uint8_t       out_signing_pub[32]);

#endif
