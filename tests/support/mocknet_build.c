/**
 * @file
 * @brief Synthetic consensus, key-certificate, and microdescriptor documents.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include "mocknet.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/proto.h"
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "../../sources/tormin/protocol/common/util.h"
#include "mocknet_backend.h"

/**
 * @brief Append the unpadded base64 encoding of a byte sequence to a buffer.
 * @param[in,out] buf Destination buffer.
 * @param[in] src Source bytes.
 * @param[in] n Number of source bytes.
 * @note Base64 allocation and buffer append failures are not checked.
 */
static void
b64_nopad (tm_buf * buf, const uint8_t * src, size_t n)
{
    char * b64 = tm_b64_enc(src, n);
    size_t len = strlen(b64);
    while (len && b64[len - 1] == '=')
        len--;
    tm_buf_put(buf, b64, len);
    free(b64);
}
/**
 * @brief Append a labeled "RSA PUBLIC KEY" Privacy-Enhanced Mail (PEM) object
 * to a buffer.
 * @param[in,out] buf Destination buffer.
 * @param[in] label Text written before the PEM header.
 * @param[in] src Distinguished Encoding Rules (DER) public-key bytes.
 * @param[in] n Number of DER bytes.
 * @note Base64 allocation and buffer append failures are not checked.
 */
static void
pem_obj (tm_buf * buf, const char * label, const uint8_t * src, size_t n)
{
    char * b64 = tm_b64_enc(src, n);
    char   hdr[80];
    snprintf(hdr, sizeof hdr, "%s\n-----BEGIN %s-----\n", label,
             "RSA PUBLIC KEY");
    tm_buf_put(buf, hdr, strlen(hdr));
    size_t i = 0, b64_len = strlen(b64);
    while (i < b64_len)
    {
        size_t take = b64_len - i < 64 ? b64_len - i : 64;
        tm_buf_put(buf, b64 + i, take);
        tm_buf_putc(buf, '\n');
        i += take;
    }
    snprintf(hdr, sizeof hdr, "-----END %s-----\n", "RSA PUBLIC KEY");
    tm_buf_put(buf, hdr, strlen(hdr));
    free(b64);
}
/**
 * @brief Append a base64 signature object with the requested PEM marker.
 * @param[in,out] buf Destination buffer.
 * @param[in] sig Signature bytes.
 * @param[in] n Number of signature bytes.
 * @param[in] marker Text used in the BEGIN and END markers.
 * @note Base64 allocation and buffer append failures are not checked.
 */
static void
sig_obj (tm_buf * buf, const uint8_t * sig, size_t n, const char * marker)
{
    char * b64 = tm_b64_enc(sig, n);
    char   hdr[80];
    snprintf(hdr, sizeof hdr, "-----BEGIN %s-----\n", marker);
    tm_buf_put(buf, hdr, strlen(hdr));
    size_t i = 0, b64_len = strlen(b64);
    while (i < b64_len)
    {
        size_t take = b64_len - i < 64 ? b64_len - i : 64;
        tm_buf_put(buf, b64 + i, take);
        tm_buf_putc(buf, '\n');
        i += take;
    }
    snprintf(hdr, sizeof hdr, "-----END %s-----\n", marker);
    tm_buf_put(buf, hdr, strlen(hdr));
    free(b64);
}
/**
 * @brief Format the current UTC time plus an offset as YYYY-MM-DD HH:MM:SS.
 * @param[out] out Destination for the 19-character timestamp and its null
 *                 terminator.
 * @param[in] offset Offset from the current time in seconds.
 * @note Calendar conversion and strftime() failures are not checked.
 */
static void
iso_time (char out[20], int64_t offset)
{
    time_t    epoch = time(NULL) + (time_t) offset;
    struct tm cal;
#ifdef _WIN32
    gmtime_s(&cal, &epoch);
#else
    gmtime_r(&epoch, &cal);
#endif
    strftime(out, 20, "%Y-%m-%d %H:%M:%S", &cal);
}

/**
 * @brief Generate an RSA key using the RSA_F4 public exponent.
 * @param[in] bits Requested RSA key size in bits.
 * @return The RSA object allocated by RSA_new(), without a separate generation
 *         status. Allocation and key-generation failures are not checked.
 */
static RSA *
gen_rsa (int bits)
{
    RSA *    rsa = RSA_new();
    BIGNUM * e   = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, bits, e, NULL);
    BN_free(e);
    return rsa;
}

/**
 * @brief Encode an RSA public key as Distinguished Encoding Rules (DER).
 * @param[in] rsa RSA key to encode.
 * @param[out] out Destination for the DER bytes.
 * @param[in] cap Capacity of out in bytes.
 * @return DER length in bytes, or 0 when encoding fails or the result exceeds
 *         cap.
 * @note i2d_RSAPublicKey() may write the full DER result before cap is checked;
 *       out must have storage for the entire result even when cap is smaller.
 */
static size_t
rsa_pub_der (RSA * rsa, uint8_t * out, size_t cap)
{
    uint8_t * der = out;
    int       len = i2d_RSAPublicKey(rsa, &der);
    return len > 0 && (size_t) len <= cap ? (size_t) len : 0;
}

/**
 * @brief Append a null-terminated string to a buffer.
 *
 * Expands to tm_buf_put(b, s, strlen(s)); append failures are not checked.
 */
#define PUT(b, s) tm_buf_put(b, s, strlen(s))

int
mocknet_build_material (mocknet_material * material, int n_relays)
{
    memset(material, 0, sizeof *material);
    material->n         = n_relays;
    material->auth_id   = gen_rsa(2048);
    material->auth_sign = gen_rsa(2048);
    uint8_t der[2048];
    size_t  len;
    len = rsa_pub_der(material->auth_id, der, sizeof der);
    tm_sha1(der, len, material->auth_id_fp);
    len = rsa_pub_der(material->auth_sign, der, sizeof der);
    tm_sha1(der, len, material->auth_sign_fp);
    for (int i = 0; i < n_relays; i++)
    {
        mock_relay_keys * relay = &material->relays[i];
        tm_ed25519_keygen(relay->id_seed, relay->id_pub);
        tm_ed25519_keygen(relay->signing_seed, relay->signing_pub);
        uint8_t priv[32];
        tm_x25519_keygen(priv, relay->onion_pub);
        memcpy(relay->onion_priv, priv, 32);
        tm_rand(relay->rsa_digest, 20);
        relay->orport = 0; /* filled in by tests/support/mocknet_run.c */
    }
    return 0;
}

/**
 * @brief Generate the fixed onion service identity and base32 address.
 *
 * The test fabricates the descriptor and its signing material independently;
 * this helper generates only the fixed service identity and address.
 * @param[in,out] material Material whose hs member is populated; must not be
 *                         NULL.
 * @return 0 on success; -1 when address encoding fails. Ed25519 key-generation
 *         failures are not checked.
 * @see docs/torspec/spec/rend-spec/encoding-onion-addresses.md
 */
int
mocknet_hs_material (mocknet_material * material)
{
    tm_ed25519_keygen(material->hs.id_seed, material->hs.id_pub);
    if (tm_hs32_encode(material->hs.id_pub, material->hs.addr) != TM_HS_OK)
        return -1;
    return 0;
}

/**
 * @brief Build a microdescriptor and write its SHA-256 digest.
 * @param[in] relay Relay key material to encode; must not be NULL.
 * @param[out] out Destination for the NUL-terminated document; for a successful
 *                 call, must be non-NULL and have room for the document and its
 *                 terminating NUL.
 * @param[in] cap Capacity of out in bytes, including the terminating NUL.
 * @param[out] digest Destination for the 32-byte document digest; must not be
 *                    NULL on a successful call.
 * @return Document length excluding the terminating NUL, or 0 when cap is too
 *         small. On that failure, out and digest are not written.
 * @note Buffer append and allocation failures are not checked; the explicit
 *       size failure is the buf.len + 1 > cap check. The synthetic document
 *       uses an empty onion-key marker and a random rsa_digest placeholder; it
 *       is not a complete consensus-method-38 microdescriptor generator.
 * @see docs/torspec/spec/dir-spec/computing-microdescriptors.md
 */
size_t
mocknet_microdesc (const mock_relay_keys * relay, char * out, size_t cap,
                   uint8_t digest[32])
{
    tm_buf buf;
    tm_buf_init(&buf);
    /* onion-key opens the microdesc:
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md */
    PUT(&buf, "onion-key\n"); /* mandatory first item (spec) */
    tm_buf_put(&buf, TOR_MD_NTOR_ONION_KEY, sizeof TOR_MD_NTOR_ONION_KEY - 1);
    b64_nopad(&buf, relay->onion_pub, 32);
    tm_buf_put(&buf, "\n" TOR_MD_ID_ED25519,
               sizeof("\n" TOR_MD_ID_ED25519) - 1);
    b64_nopad(&buf, relay->id_pub, 32);
    tm_buf_put(&buf, "\n" TOR_MD_ID_RSA1024,
               sizeof("\n" TOR_MD_ID_RSA1024) - 1);
    b64_nopad(&buf, relay->rsa_digest, 20);
    PUT(&buf, "\np accept " MOCK_MD_ACCEPT
              "\n"); /* item:p: exactly one, ports only */
    if (buf.len + 1 > cap)
    {
        tm_buf_free(&buf);
        return 0;
    }
    memcpy(out, buf.bytes, buf.len);
    out[buf.len] = 0;
    tm_sha256(buf.bytes, buf.len, digest);
    size_t len = buf.len;
    tm_buf_free(&buf);
    return len;
}

/**
 * @brief Build the full synthetic consensus document.
 *
 * The returned document is allocated with malloc; *out_len receives its length
 * excluding the terminating NUL.
 * @param[in] material Initialized mock material; must not be NULL.
 * @param[in] md_len Accepted but not read; may be NULL.
 * @param[in] md_digest Array of 32-byte microdescriptor digests, one per relay;
 *                      must contain material->n entries.
 * @param[in] ports Array of ORPorts (onion router ports) in host byte order,
 *                  one per relay; must contain material->n entries.
 * @param[out] out_len Receives the document length in bytes excluding the
 *                     terminating NUL; must not be NULL.
 * @return Newly allocated, NUL-terminated document, or NULL when RSA signing
 *         fails; out_len is then left unchanged. The caller frees a successful
 *         result. Allocation failures are not uniformly checked.
 * @see docs/torspec/spec/dir-spec/consensus-formats.md
 */
char *
mocknet_consensus (const mocknet_material * material, const size_t * md_len,
                   const uint8_t (*md_digest)[32], const uint16_t *  ports,
                   size_t * out_len)
{
    char t_after[20], t_fresh[20], t_until[20];
    iso_time(t_after, -TOR_SECONDS_PER_HOUR);
    iso_time(t_fresh, TOR_SECONDS_PER_HOUR);
    iso_time(t_until, 2 * TOR_SECONDS_PER_HOUR);
    tm_buf cons;
    tm_buf_init(&cons);
    PUT(&cons, "network-status-version 3 microdesc\n"
               "vote-status consensus\nconsensus-method 38\n");
    char line[256];
    snprintf(line, sizeof line,
             "valid-after %s\nfresh-until %s\nvalid-until %s\n", t_after,
             t_fresh, t_until);
    PUT(&cons, line);
    PUT(&cons,
        "voting-delay 300 300\n"
        "known-flags Authority Exit Fast Guard HSDir Running Stable V2Dir "
        "Valid\n"
        "bandwidth-weights "
        "Wmd=1.0,Wme=1.0,Wmg=1.0,Wsd=1.0,Wse=1.0,Wsg=1.0,Wcb=1.0,Wb=1.0,"
        "Wkg=1.0,Wkb=1.0,Wkl=1."
        "0,Wik=1.0\n"
        "dir-source mockauth dead0000000000000000000000000000000000 "
        "mockauth 127.0.0.1 1 1\n"
        "contact mock@localhost\nvote-digest "
        "0000000000000000000000000000000000000000\n");
#ifdef MKCONS_TRACE
    printf("[tr] after header len=%zu tail=[%.40s]\n", cons.len,
           cons.bytes + cons.len - 20);
#endif
    for (int i = 0; i < material->n; i++)
    {
#ifdef MKCONS_TRACE
        printf("[tr] loop i=%d len=%zu tail=[%.30s]\n", i, cons.len,
               cons.bytes + (cons.len > 30 ? cons.len - 30 : 0));
#endif
        const mock_relay_keys * relay = &material->relays[i];
        tm_buf                  b64;
        tm_buf_init(&b64);
        b64_nopad(&b64, relay->rsa_digest, 20);
        /* the DirPort (directory port) column is 0 unless this relay publishes
         * a directory port:
         * the onion-service scenarios give one relay the role, and a client can
         * only fetch over HTTP from a relay whose DirPort is nonzero
         * (docs/torspec/spec/dir-spec/consensus-formats.md#item:r) */
        snprintf(line, sizeof line,
                 "r M%02d %s 2026-01-01 00:00:00 127.0.0.1 %u %u\n", i + 1,
                 (char *) b64.bytes, ports[i], material->dirports[i]);
        tm_buf_put(&cons, line, strlen(line));
#ifdef MKCONS_TRACE
        printf("[tr] rline i=%d slen=%zu out=[%s]\n", i, strlen(line), line);
#endif
        tm_buf_free(&b64);
        if (material->hsdir)
        {
            /* [WHERE-HSDESC] ranks hidden-service directories (HSDirs) on
             * KP_relayid_ed
             * (docs/torspec/spec/rend-spec/deriving-keys.md#WHERE-HSDESC). A
             * live method-38 consensus carries that key only inside the
             * microdescriptor; the mock publishes the vote-side id line so the
             * ring can be built from the consensus document alone. */
            PUT(&cons, "id ed25519 ");
            b64_nopad(&cons, relay->id_pub, 32);
            tm_buf_putc(&cons, '\n');
        }
        {
            const char * base =
                i == 0 ? "s Fast Guard Running Stable V2Dir Valid"
                       : (i + 1 == material->n ? "s Exit Fast Running Valid"
                                               : "s Fast Running Valid");
            snprintf(line, sizeof line, "%s%s\n", base,
                     material->hsdir == i + 1 ? " HSDir" : "");
            tm_buf_put(&cons, line, strlen(line));
        }
        if (material->hsdir == i + 1)
            /* v3 descriptors live only on relays advertising HSDir=2
             * (docs/torspec/spec/rend-spec/hsdesc.md,
             * docs/torspec/spec/tor-spec/subprotocol-versioning.md) */
            PUT(&cons, "pr HSDir=2\n");
        PUT(&cons, "p accept 80,443,1024-65535\nw Bandwidth=1000000\n");
        tm_buf_put(&cons, "m ", 2);
        b64_nopad(&cons, md_digest[i], 32);
        tm_buf_put(&cons, "\n", 1);
    }
    /* The signed part includes "directory-signature " (keyword plus space);
     * the literal token "sha256" stays outside the hash.
     * docs/torspec/spec/dir-spec/consensus-formats.md#item:directory-signature
     */
    PUT(&cons, TOR_ND_SIGNATURE " ");
    {
        uint8_t sig[1024];
        uint8_t dig[32];
        size_t  signed_len = cons.len;
        PUT(&cons, TOR_ND_ALG_SHA256 " ");
        tm_sha256(cons.bytes, signed_len, dig);
        int rc = RSA_private_encrypt(32, dig, sig, material->auth_sign,
                                     RSA_PKCS1_PADDING);
        if (rc <= 0)
        {
            tm_buf_free(&cons);
            return NULL;
        }
        char   fp_hex[64];
        char * hex = tm_hex_enc(material->auth_id_fp, 20);
        memcpy(fp_hex, hex, 41);
        free(hex);
        tm_buf_put(&cons, fp_hex, 40);
        tm_buf_putc(&cons, ' ');
        hex = tm_hex_enc(material->auth_sign_fp, 20);
        memcpy(fp_hex, hex, 41);
        free(hex);
        tm_buf_put(&cons, fp_hex, 40);
        tm_buf_putc(&cons, '\n');
        sig_obj(&cons, sig, (size_t) rc, "SIGNATURE");
    }
    char * doc = tm_malloc(cons.len + 1);
    memcpy(doc, cons.bytes, cons.len);
    doc[cons.len] = 0;
    *out_len      = cons.len;
    tm_buf_free(&cons);
    return doc;
}

/**
 * @brief Build a /tor/keys/all key-certificate document.
 * @param[in] material Initialized fake-authority key material; must not be
 *                     NULL.
 * @param[out] out_len Receives the document length in bytes excluding the
 *                     terminating NUL; must not be NULL.
 * @return Newly allocated, NUL-terminated document; the caller frees a
 *         successful result. Allocation and RSA signing failures are not
 *         checked.
 * @see docs/torspec/spec/dir-spec/creating-key-certificates.md
 */
char *
mocknet_keys_all (const mocknet_material * material, size_t * out_len)
{
    tm_buf scratch;
    tm_buf_init(&scratch);
    char line[128];
    PUT(&scratch, TOR_ND_KEY_CERT_VERSION " 3\n");
    char * hex = tm_hex_enc(material->auth_id_fp, 20);
    snprintf(line, sizeof line, "fingerprint %s\n", hex);
    free(hex);
    tm_buf_put(&scratch, line, strlen(line));
    char iso[20];
    iso_time(iso, -(24 * TOR_SECONDS_PER_HOUR) * 30);
    snprintf(line, sizeof line, "dir-key-published %s\n", iso); /* -30d */
    tm_buf_put(&scratch, line, strlen(line));
    iso_time(iso, (24 * TOR_SECONDS_PER_HOUR) * 300);
    snprintf(line, sizeof line, TOR_ND_KEY_EXPIRES " %s\n", iso); /* +300d */
    tm_buf_put(&scratch, line, strlen(line));
    uint8_t der[2048];
    size_t  len;
    len = rsa_pub_der(material->auth_id, der, sizeof der);
    pem_obj(&scratch, "dir-identity-key", der, len);
    len = rsa_pub_der(material->auth_sign, der, sizeof der);
    pem_obj(&scratch, "dir-signing-key", der, len);
    /* crosscert: the signing key signs SHA1(DER(identity))
       docs/torspec/spec/dir-spec/creating-key-certificates.md#item:dir-key-crosscert
     */
    {
        uint8_t dig[20], sig[1024];
        len = rsa_pub_der(material->auth_id, der, sizeof der);
        tm_sha1(der, len, dig);
        int rc = RSA_private_encrypt(20, dig, sig, material->auth_sign,
                                     RSA_PKCS1_PADDING);
        PUT(&scratch, "dir-key-crosscert\n");
        sig_obj(&scratch, sig, (size_t) rc, "ID SIGNATURE");
    }
    /* certification: the identity key signs from the start through the
       line "dir-key-certification" itself
       (netdoc prefix: docs/torspec/spec/dir-spec/netdoc.md#signing) */
    {
        PUT(&scratch, TOR_ND_KEY_CERTIFICATION "\n");
        uint8_t dig[20], sig[1024];
        tm_sha1(scratch.bytes, scratch.len, dig);
        int rc = RSA_private_encrypt(20, dig, sig, material->auth_id,
                                     RSA_PKCS1_PADDING);
        sig_obj(&scratch, sig, (size_t) rc, "SIGNATURE");
    }
    char * doc = tm_malloc(scratch.len + 1);
    memcpy(doc, scratch.bytes, scratch.len);
    doc[scratch.len] = 0;
    *out_len         = scratch.len;
    tm_buf_free(&scratch);
    return doc;
}
