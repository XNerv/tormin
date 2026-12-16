/* tormin - binary Tor certificates and CERTS cells: parse, build and
 * verify certs (type 4/5 chains, ed cross-certificates) and bind a
 * channel's TLS peer to its ed25519 identity.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells
 *   docs/torspec/spec/cert-spec.md
 */
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "cert.h"
#include "crypto.h"
#include "../common/util.h"
#include "../common/proto.h"

#define GET16(p) ((uint16_t) (((uint16_t) (p)[0] << 8) | (p)[1]))
#define GET32(p)                                                               \
    (((uint32_t) (p)[0] << 24) | ((uint32_t) (p)[1] << 16) |                   \
     ((uint32_t) (p)[2] << 8) | (p)[3])

/* Parse a Tor binary certificate (docs/torspec/spec/cert-spec.md):
 * VERSION(1) CERT_TYPE(1) EXPERTIME_HOURS(4) CERT_KEY_TYPE(1)
 * CERTIFIED_KEY(32) <extension list> SIGNATURE(64 last bytes).
 * Only the ext-signed-with-ed25519 extension is retained. */
int
tm_torcert_parse (const uint8_t * der, size_t n, tm_torcert * cert)
{
    memset(cert, 0, sizeof *cert);
    if (n < TOR_CERT_MIN_DER)
        return -1;
    size_t pos    = 0;
    cert->version = der[pos++];
    if (cert->version != TM_CERT_VERSION)
        return -1;
    cert->cert_type     = der[pos++];
    cert->expires_hours = GET32(der + pos);
    pos += 4;
    cert->key_type = der[pos++];
    memcpy(cert->certified, der + pos, 32);
    pos += 32;
    uint8_t n_extensions =
        der[pos++]; /* N_EXTENSIONS; later replaced by next-list offsets */
    for (int i = 0; i < n_extensions; i++)
    {
        if (pos + 4 > n)
            return -1;
        uint16_t ext_len = GET16(der + pos);
        pos += 2;
        uint8_t ext_type  = der[pos++];
        uint8_t ext_flags = der[pos++];
        if (pos + ext_len > n)
            return -1;
        (void) ext_flags;
        if (ext_type == TM_CERTEXT_SIGNED_WITH_ED25519_KEY)
        {
            if (ext_len == 32)
            {
                memcpy(cert->ext_ed_key, der + pos, 32);
                cert->has_ext_ed_key = 1;
            }
        }
        pos += ext_len;
        if (i + 1 < n_extensions)
        { /* jump to the next extension list */
            if (pos >= n)
                return -1;
            n_extensions =
                der[pos++]; /* next-list byte (legacy chained form); the
                             * ed-certs of docs/torspec/spec/cert-spec.md
                             * carry a single N_EXTENSIONS list, so this loop
                             * runs once */
        }
    }
    if (n < pos + TOR_CERT_SIG_LEN)
        return -1;
    cert->sig = der + n - TOR_CERT_SIG_LEN;
    return 0;
}

int
tm_torcert_verify (const uint8_t * der, size_t n, const uint8_t * signer_pub)
{
    tm_torcert cert;
    if (tm_torcert_parse(der, n, &cert))
        return -1;
    if (!signer_pub)
    {
        if (!cert.has_ext_ed_key)
            return -1;
        signer_pub = cert.ext_ed_key;
    }
    return tm_ed25519_verify(signer_pub, der, n - TOR_CERT_SIG_LEN, cert.sig);
}

int
tm_torcert_build (tm_buf * out, uint8_t cert_type, uint8_t key_type,
                  const uint8_t certified[32], uint32_t expires_hours,
                  int add_ed_key_ext, const uint8_t ed_key[32],
                  const uint8_t signer_seed[32], const uint8_t signer_pub[32])
{
    size_t start = out->len;
    tm_buf_putc(out, TM_CERT_VERSION);
    tm_buf_putc(out, cert_type);
    tm_buf_put_be(out, expires_hours, 4);
    tm_buf_putc(out, key_type);
    tm_buf_put(out, certified, 32);
    if (add_ed_key_ext)
    {
        tm_buf_putc(out, 1);       /* N_EXTENSIONS */
        tm_buf_put_be(out, 32, 2); /* ExtLen */
        tm_buf_putc(out, TM_CERTEXT_SIGNED_WITH_ED25519_KEY);
        tm_buf_putc(out, 1); /* AFFECTS_VALIDATION */
        tm_buf_put(out, ed_key, 32);
    }
    else
    {
        tm_buf_putc(out, 0);
    }
    uint8_t sig[TOR_CERT_SIG_LEN];
    if (tm_ed25519_sign(signer_seed, signer_pub, out->bytes + start,
                        out->len - start, sig))
        return -1;
    tm_buf_put(out, sig, TOR_CERT_SIG_LEN);
    return 0;
}

/* release the already-parsed prefix of items (inout: items[0..*count)
 * freed) and zero count (out); no return */
static void
certs_fail (tm_cert_item * items, int * count)
{
    for (int j = 0; j < *count; j++)
        tm_cert_item_free(&items[j]);
    *count = 0;
}

int
tm_certs_cell_parse (const uint8_t * body, size_t n, tm_cert_item * items,
                     int max, int * count)
{
    if (n < 1)
        return -1;
    size_t n_certs = body[0];
    size_t pos     = 1;
    *count         = 0;
    for (size_t i = 0; i < n_certs; i++)
    {
        /* CERTS cell entry header: Type(1) Len(2);
           docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells */
        if (pos + 3 > n)
        { /* Type(1) Len(2) */
            certs_fail(items, count);
            return -1;
        }
        uint16_t wire_type = body[pos];
        pos += 1;
        uint16_t len = GET16(body + pos);
        pos += 2;
        if (pos + len > n)
        {
            certs_fail(items, count);
            return -1;
        }
        if ((int) *count >= max)
        { /* too many to track: error */
            certs_fail(items, count);
            return -1;
        }
        items[*count].cert_wire_type = wire_type;
        tm_buf_init(&items[*count].der);
        tm_buf_put(&items[*count].der, body + pos, len);
        (*count)++;
        pos += len;
    }
    return 0; /* trailing bytes ignored */
}

void
tm_cert_item_free (tm_cert_item * item)
{
    tm_buf_free(&item->der);
}

int
tm_certs_cell_build (tm_buf * out, const tm_cert_wire_item * items, int n)
{
    if (tm_buf_putc(out, (uint8_t) n))
        return -1; /* OOM: a truncated CERTS cell must never ship
                    * (ADR-014 discipline, ADR-015 fail-closed) */
    for (int i = 0; i < n; i++)
    {
        if (tm_buf_putc(out, (uint8_t) items[i].wire_type) ||
            tm_buf_put_be(out, items[i].len, 2) ||
            tm_buf_put(out, items[i].der, items[i].len))
            return -1;
    }
    return 0;
}

/* the check chain itself, allocation-free so failures can return early;
 * items (in: cnt parsed CERTS entries, owned by the caller), tls_der/
 * tls_len (in), expected_id_ed (in), out_signing_pub (out, may be NULL).
 * 0 ok, -1 rejected */
static int
chain_validate (tm_cert_item * items, int n_certs, const uint8_t * tls_der,
                size_t tls_len, const uint8_t expected_id_ed[32],
                uint8_t out_signing_pub[32])
{
    tm_torcert     cert4, cert5;
    const uint8_t *der4 = NULL, *der5 = NULL;
    size_t         len4 = 0, len5 = 0;
    for (int i = 0; i < n_certs; i++)
    {
        /* docs/torspec/spec/tor-spec/negotiating-channels.md: at most ONE cert
         * per type */
        if (items[i].cert_wire_type == TM_CERTTYPE_IDENTITY_V_SIGNING)
        {
            if (der4)
                return -1;
            der4 = items[i].der.bytes;
            len4 = items[i].der.len;
        }
        else if (items[i].cert_wire_type == TM_CERTTYPE_SIGNING_V_TLS_CERT)
        {
            if (der5)
                return -1;
            der5 = items[i].der.bytes;
            len5 = items[i].der.len;
        }
    }
    if (!der4 || !der5)
        return -1;
    if (tm_torcert_parse(der4, len4, &cert4))
        return -1;
    if (cert4.cert_type != TM_CERTTYPE_IDENTITY_V_SIGNING)
        return -1;
    if (cert4.key_type != TM_KEYTYPE_ED25519)
        return -1; /* docs/torspec/spec/cert-spec.md */
    if (!cert4.has_ext_ed_key)
        return -1;
    /* type-4 must be signed by the master identity, which must match the
     * identity from the consensus:
     * docs/torspec/spec/tor-spec/negotiating-channels.md */
    if (tm_ed25519_verify(cert4.ext_ed_key, der4, len4 - TOR_CERT_SIG_LEN,
                          cert4.sig))
        return -1;
    if (memcmp(cert4.ext_ed_key, expected_id_ed, 32))
        return -1;
    if (tm_torcert_parse(der5, len5, &cert5))
        return -1;
    if (cert5.cert_type != TM_CERTTYPE_SIGNING_V_TLS_CERT)
        return -1;
    if (cert5.key_type != TM_KEYTYPE_SHA256_X509)
        return -1;
    /* docs/torspec/spec/cert-spec.md: expires_hours is hours since the epoch;
     * an expired certificate MUST NOT be accepted */
    {
        uint32_t now_hours =
            (uint32_t) (tm_now_sec() / TOR_SECONDS_PER_HOUR); /* ADR-013 seam */
        if (cert4.expires_hours <= now_hours ||
            cert5.expires_hours <= now_hours)
            return -1;
    }
    if (tm_ed25519_verify(cert4.certified, der5, len5 - TOR_CERT_SIG_LEN,
                          cert5.sig))
        return -1;
    /* type-5 certifies SHA-256 of the TLS certificate DER (cert binding):
     * docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells */
    uint8_t dig[32];
    if (tm_sha256(tls_der, tls_len, dig))
        return -1;
    if (memcmp(dig, cert5.certified, 32))
        return -1;
    if (out_signing_pub)
        memcpy(out_signing_pub, cert4.certified, 32);
    return 0;
}

int
tm_verify_relay_identity (const uint8_t * certs_body, size_t certs_len,
                          const uint8_t * tls_der, size_t tls_len_,
                          const uint8_t expected_id_ed[32],
                          uint8_t       out_signing_pub[32])
{
    tm_cert_item items[8];
    int          n_certs = 0;
    if (tm_certs_cell_parse(certs_body, certs_len, items, 8, &n_certs))
        return -1;
    int rc = chain_validate(items, n_certs, tls_der, tls_len_, expected_id_ed,
                            out_signing_pub);
    for (int i = 0; i < n_certs; i++)
        tm_cert_item_free(&items[i]);
    return rc;
}
