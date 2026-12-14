/* tormin - v3 onion services PHASE B: descriptor envelope crypto, the
 * two-layer plaintext parse, the hs-ntor handshake and the rendezvous
 * end-to-end cipher. Normative home (read-only vendored torspec clone;
 * citations are file:line into docs/torspec/):
 *   rend-spec/hsdesc-encrypt.md      [HS-DESC-ENC] layers (:5-24), first
 *       layer (:15-182: SECRET_DATA/STRING_CONSTANT :29-32, NUL padding to
 *       10k :41-42, fake restricted-discovery lines :60-122, the "encrypted"
 *       MESSAGE block :124-137), second layer (:186-524: SECRET_DATA
 *       :205-209, second-layer plaintext items :216-524, [NUM_INTRO_POINT]
 *       :571-576), [HS-DESC-ENCRYPTION-KEYS] (:528-567)
 *   rend-spec/overview.md            primitives (:81-139), link-specifier
 *       block (:152-176), HS relay commands (:188-245)
 *   rend-spec/introduction-protocol.md [SEND_INTRO1] (:278-310), [FMT_INTRO1]
 *       (:314-357), [INTRO_ACK] (:361-384), [PROCESS_INTRO2] (:388-472),
 *       [NTOR-WITH-EXTRA-DATA] (:651-781)
 *   rend-spec/rendezvous-protocol.md [JOIN_REND] (:53-108), key expansion
 *       and cell layering (:94-117)
 *   rend-spec/test-vectors.md        G.1 vectors for hs-ntor (:5-98)
 *   tor-spec/relay-cells.md          relay envelope (:16-27)
 * MAC(k,m) is SHA3_256(htonll(len k)|k|m) (rend-spec/overview.md:131-132);
 * STREAM is AES-256-CTR (overview.md:117); KDF is SHAKE256_KDF
 * (overview.md:127).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS /* getenv: MSVC deprecation is not a behavior  \
                                 * issue for this C99 code */
#endif
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "rend_e2e.h"
#include "../tor-spec/cert.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"
#include "../common/net.h" /* tm_ls_find */
#include "rend.h"

#define HS_NTOR_HSKEYS_LEN                                                     \
    64 /* S_KEY_LEN + MAC_LEN                                                  \
        * (docs/torspec/spec/rend-spec/introduction-protocol.md:694) */

static void
be8 (uint8_t out8[8], uint64_t value)
{
    /* INT_8: multi-byte integers are big-endian
     * (docs/torspec/spec/intro/conventions.md:48-57) */
    for (int i = 0; i < 8; i++)
        out8[i] = (uint8_t) (value >> (8 * (7 - i)));
}

static int
hs_h3 (const void * key, size_t klen, const void * m, size_t ml,
       uint8_t out[32])
{
    /* MAC(k, m) = SHA3_256(htonll(len k) | k | m)
     * (docs/torspec/spec/rend-spec/overview.md:131-132) == tm_mac_sha3. */
    return tm_mac_sha3((const uint8_t *) key, klen, m, ml, out);
}

static int
shake_kdf (const uint8_t * m, size_t ml, uint8_t * out, size_t outlen)
{
    /* SHAKE256_KDF(message, n) = SHAKE256(message, n*8)
     * (docs/torspec/spec/rend-spec/overview.md:113-129) */
    return tm_shake256(m, ml, out, outlen);
}

/* --- [HS-DESC-ENCRYPTION-KEYS] ------------------------------------------- */

static int
env_derive (const uint8_t * secret_data, size_t sd_len,
            const uint8_t subcred[32], uint64_t revision,
            const uint8_t salt[16], const char * strconst,
            uint8_t keys[TM_HS_ENV_KEYS_LEN])
{
    /* keys = SHAKE256_KDF(SECRET_DATA | N_hs_subcred | INT_8(revision)
     *        | SALT | STRING_CONSTANT, S_KEY_LEN+S_IV_LEN+MAC_KEY_LEN)
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:546-552) */
    tm_buf  scratch;
    int     rc;
    uint8_t rn[8];
    tm_buf_init(&scratch);
    be8(rn, revision);
    tm_buf_put(&scratch, secret_data, sd_len);
    tm_buf_put(&scratch, subcred, 32);
    tm_buf_put(&scratch, rn, 8);
    tm_buf_put(&scratch, salt, 16);
    tm_buf_put(&scratch, strconst, strlen(strconst));
    rc = shake_kdf(scratch.bytes, scratch.len, keys, TM_HS_ENV_KEYS_LEN);
    tm_buf_free(&scratch);
    return rc;
}

static int
env_mac (const uint8_t mac_key[32], const uint8_t salt[16], const uint8_t * enc,
         size_t enc_len, uint8_t out[32])
{
    /* D_MAC = SHA3_256(htonll(32) | MAC_KEY | htonll(16) | SALT | ENCRYPTED)
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:558,562-566): the
     * htonll(32)|MAC_KEY prefix is the MAC framing itself
     * (rend-spec/overview.md:131-132); the message is
     * salt_len|SALT|ENCRYPTED with salt_len = htonll(16). */
    tm_buf  scratch;
    int     rc;
    uint8_t l16[8];
    be8(l16, 16);
    tm_buf_init(&scratch);
    tm_buf_put(&scratch, l16, 8);
    tm_buf_put(&scratch, salt, 16);
    tm_buf_put(&scratch, enc, enc_len);
    rc = hs_h3(mac_key, 32, scratch.bytes, scratch.len, out);
    tm_buf_free(&scratch);
    return rc;
}

int
tm_hs_envelope_seal (const uint8_t * plain, size_t plen,
                     const uint8_t * secret_data, size_t sd_len,
                     const uint8_t subcred[32], uint64_t revision,
                     const char * strconst, tm_buf * out)
{
    uint8_t   rnd[32], sha[32], salt[16], keys[TM_HS_ENV_KEYS_LEN], mac[32];
    uint8_t * enc;
    if (!plain || !secret_data || !subcred || !strconst || !out)
        return TM_HS_ERR;
    tm_rand(rnd, sizeof rnd);
    /* SALT = the first 16 bytes of SHA3_256(random) - the digest itself is
     * 32 bytes (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:542-544) */
    if (tm_sha3_256(rnd, sizeof rnd, sha))
        return TM_HS_ERR;
    memcpy(salt, sha, 16);
    if (env_derive(secret_data, sd_len, subcred, revision, salt, strconst,
                   keys))
        return TM_HS_ERR;
    enc = tm_malloc(plen ? plen : 1);
    if (!enc)
        return TM_HS_ERR;
    /* ENCRYPTED = STREAM(SECRET_IV,SECRET_KEY) XOR Plaintext
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:560) */
    if (tm_aes256_ctr_iv(keys, keys + TM_HS_ENV_KEY_LEN, enc, plain, plen))
    {
        free(enc);
        return TM_HS_ERR;
    }
    if (env_mac(keys + TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN, salt, enc, plen,
                mac))
    {
        free(enc);
        return TM_HS_ERR;
    }
    tm_buf_put(out, salt, 16);
    tm_buf_put(out, enc, plen);
    tm_buf_put(out, mac, 32);
    free(enc);
    return TM_HS_OK;
}

int
tm_hs_envelope_open (const uint8_t * blob, size_t blen,
                     const uint8_t * secret_data, size_t sd_len,
                     const uint8_t subcred[32], uint64_t revision,
                     const char * strconst, tm_buf * out_plain)
{
    uint8_t        keys[TM_HS_ENV_KEYS_LEN], mac[32];
    const uint8_t *salt, *enc, *want;
    size_t         enc_len;
    if (!blob || !secret_data || !subcred || !strconst || !out_plain)
        return TM_HS_ERR;
    if (blen < TM_HS_ENV_OVERHEAD)
        return TM_HS_ERR; /* SALT | MAC minimum */
    salt    = blob;
    enc     = blob + TM_HS_ENV_SALT_LEN;
    enc_len = blen - TM_HS_ENV_OVERHEAD;
    want    = blob + blen - TM_HS_ENV_MAC_LEN;
    if (env_derive(secret_data, sd_len, subcred, revision, salt, strconst,
                   keys))
        return TM_HS_ERR;
    if (env_mac(keys + TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN, salt, enc, enc_len,
                mac))
        return TM_HS_ERR;
    /* verify-then-decrypt: the MAC covers SALT and ENCRYPTED
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:554-566) */
    if (!tm_memeq(mac, want, TM_HS_ENV_MAC_LEN))
        return TM_HS_ERR;
    {
        size_t before = out_plain->len;
        if (tm_buf_reserve(out_plain, enc_len ? enc_len : 1))
            return TM_HS_ERR;
        if (tm_aes256_ctr_iv(keys, keys + TM_HS_ENV_KEY_LEN,
                             out_plain->bytes + before, enc, enc_len))
        {
            out_plain->len = before;
            return TM_HS_ERR;
        }
        out_plain->len = before + enc_len;
    }
    return TM_HS_OK;
}

/* PEM/netdoc object extraction: raw = the base64 payload between the armor
 * lines (docs/torspec/spec/dir-spec/netdoc.md:105-124, the same rules the
 * outer-layer parser in rend.c applies to the descriptor objects) */
static int
pem_block (const uint8_t * doc, size_t len, const char * label,
           const uint8_t * from, const uint8_t ** raw, size_t * rawlen)
{
    return tm_pem_block(doc, len, from, label, raw, rawlen) ? TM_HS_ERR
                                                            : TM_HS_OK;
}

/* first line starting with the keyword kw (word boundary), or NULL */
static const uint8_t *
find_line (const uint8_t * doc, size_t len, const char * kw,
           const uint8_t ** lineend)
{
    size_t kl = strlen(kw), offset = 0;
    while (offset < len)
    {
        const uint8_t * nl =
            (const uint8_t *) memchr(doc + offset, '\n', len - offset);
        size_t llen = nl ? (size_t) (nl - (doc + offset)) : (len - offset);
        if (llen >= kl && !memcmp(doc + offset, kw, kl) &&
            (llen == kl || doc[offset + kl] == ' ' ||
             doc[offset + kl] == '\r' || doc[offset + kl] == '\t'))
        {
            *lineend = doc + offset + llen;
            return doc + offset;
        }
        offset += llen + (nl ? 1 : 0);
    }
    return NULL;
}

static const uint8_t *
line_tok (const uint8_t * line, const uint8_t * end, size_t skip, size_t * tl)
{
    const uint8_t * pos = line + skip;
    size_t          i   = 0;
    while (pos + i < end && (pos[i] == ' ' || pos[i] == '\t'))
        i++;
    pos += i;
    i = 0;
    while (pos + i < end && pos[i] != ' ' && pos[i] != '\t' && pos[i] != '\r' &&
           pos[i] != '\n')
        i++;
    *tl = i;
    return i ? pos : NULL;
}

/* move the walker past the Object that begins at *from, to the line after
 * its END armor (docs/torspec/spec/dir-spec/netdoc.md:69-71) */
static size_t
skip_object (const uint8_t * doc, size_t len, const uint8_t * raw,
             size_t rawlen, size_t fallback)
{
    const uint8_t *cur = raw + rawlen, *end = doc + len;
    (void) rawlen;
    while (cur < end && *cur != '\n')
        cur++;
    return cur < end ? (size_t) (cur - doc) + 1 : fallback;
}

/* --- layer-2 plaintext parse --------------------------------------------- */
static void link_scan (tm_hs_intro * intro);

int
tm_hs_desc_parse_inner (const uint8_t * plain, size_t len, tm_hs_service * out)
{
    int    cur    = -1;
    size_t offset = 0;
    if (!plain || !out)
        return TM_HS_ERR;
    while (offset < len)
    {
        const uint8_t * nl =
            (const uint8_t *) memchr(plain + offset, '\n', len - offset);
        size_t llen = nl ? (size_t) (nl - (plain + offset)) : (len - offset);
        const uint8_t * line = plain + offset;
        offset += llen + (nl ? 1 : 0);
        while (llen && (line[llen - 1] == '\r' || line[llen - 1] == '\n'))
            llen--;
        if (llen >= 10 && !memcmp(line, "-----BEGIN", 10))
        {
            /* an Object nobody consumes here: step over it */
            while (offset < len)
            {
                const uint8_t * nl2 = (const uint8_t *) memchr(
                    plain + offset, '\n', len - offset);
                size_t l2 =
                    nl2 ? (size_t) (nl2 - (plain + offset)) : (len - offset);
                int at_end = l2 >= 8 && !memcmp(plain + offset, "-----END", 8);
                offset += l2 + (nl2 ? 1 : 0);
                if (at_end)
                    break;
            }
            continue;
        }
        if (llen >= 18 && !memcmp(line, "introduction-point", 18) &&
            (llen == 18 || line[18] == ' '))
        {
            /* "introduction-point" SP link-specifiers NL, one per intro point
             * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:357-364) */
            size_t          tl = 0;
            tm_buf          ls;
            const uint8_t * tok = line_tok(line, line + llen, 18, &tl);
            if (cur + 1 >= TM_HS_MAX_INTROS)
                return TM_HS_ERR; /* [NUM_INTRO_POINT] maximum 20
                                   * (hsdesc-encrypt.md:571-576) */
            if (!tok)
                return TM_HS_ERR;
            cur++;
            memset(&out->intro[cur], 0, sizeof out->intro[cur]);
            out->n_intro = cur + 1;
            tm_buf_init(&ls);
            if (tm_b64_dec((const char *) tok, tl, &ls) || ls.len < 1 ||
                ls.len > TM_HS_LINK_MAX)
            {
                tm_buf_free(&ls);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].link, ls.bytes, ls.len);
            out->intro[cur].link_len = ls.len;
            tm_buf_free(&ls);
            continue;
        }
        if (llen >= 10 && !memcmp(line, "onion-key ", 10))
        {
            /* "onion-key" SP "ntor" SP key NL (hsdesc-encrypt.md:391-397);
             * other KeyTypes are accepted and ignored (:401-408) */
            size_t          t1 = 0, t2 = 0;
            const uint8_t * typ = line_tok(line, line + llen, 10, &t1);
            const uint8_t * arg;
            tm_buf          kb;
            if (cur < 0 || !typ || t1 != 4 || memcmp(typ, "ntor", 4))
                continue;
            arg = line_tok(line, line + llen, 10 + t1 + 1, &t2);
            if (!arg)
                return TM_HS_ERR;
            tm_buf_init(&kb);
            if (tm_b64_dec((const char *) arg, t2, &kb) || kb.len != 32)
            {
                tm_buf_free(&kb);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].onion_key, kb.bytes, 32);
            out->intro[cur].has_onion_key = 1;
            tm_buf_free(&kb);
            continue;
        }
        if (llen == 8 && !memcmp(line, "auth-key", 8))
        {
            /* "auth-key" NL certificate NL (hsdesc-encrypt.md:410-431):
             * certificate type [09]; CERTIFIED_KEY is the introduction point
             * authentication key KP_hs_ipt_sid as implemented
             * (docs/torspec/spec/cert-spec.md:187,223-232). The signature
             * needs no separate check: the whole descriptor is already signed
             * by the same key (hsdesc-encrypt.md:428-430). */
            const uint8_t * raw    = NULL;
            size_t          rawlen = 0;
            tm_buf          der;
            tm_torcert      tc;
            if (cur < 0)
                return TM_HS_ERR;
            if (pem_block(plain, len, "ED25519 CERT", plain + offset, &raw,
                          &rawlen))
                return TM_HS_ERR;
            tm_buf_init(&der);
            if (tm_b64_dec((const char *) raw, rawlen, &der) ||
                der.len < TOR_CERT_MIN_DER ||
                tm_torcert_parse(der.bytes, der.len, &tc))
            {
                tm_buf_free(&der);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].auth_key, tc.certified, 32);
            out->intro[cur].has_auth_key = 1;
            tm_buf_free(&der);
            offset = skip_object(plain, len, raw, rawlen, offset);
            continue;
        }
        if (llen >= 8 && !memcmp(line, "enc-key ", 8))
        {
            /* "enc-key" SP "ntor" SP key NL = KP_hss_ntor
             * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:434-440) */
            size_t          t1 = 0, t2 = 0;
            const uint8_t * typ = line_tok(line, line + llen, 8, &t1);
            const uint8_t * arg;
            tm_buf          kb;
            if (cur < 0 || !typ || t1 != 4 || memcmp(typ, "ntor", 4))
                continue;
            arg = line_tok(line, line + llen, 8 + t1 + 1, &t2);
            if (!arg)
                return TM_HS_ERR;
            tm_buf_init(&kb);
            if (tm_b64_dec((const char *) arg, t2, &kb) || kb.len != 32)
            {
                tm_buf_free(&kb);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].enc_key, kb.bytes, 32);
            out->intro[cur].has_enc_key = 1;
            tm_buf_free(&kb);
            continue;
        }
        if (llen >= 12 && !memcmp(line, "enc-key-cert", 12))
        {
            /* skip the certificate Object (hsdesc-encrypt.md:452-486): the
             * enc-key line carries the key, and the document signature
             * already covers the certificate */
            const uint8_t * raw    = NULL;
            size_t          rawlen = 0;
            if (cur < 0)
                return TM_HS_ERR;
            if (pem_block(plain, len, "ED25519 CERT", plain + offset, &raw,
                          &rawlen) == TM_HS_OK)
                offset = skip_object(plain, len, raw, rawlen, offset);
            continue;
        }
        if (llen >= 5 && !memcmp(line, "ports", 5) &&
            (llen == 5 || line[5] == ' '))
        {
            /* The vendored second-layer section (hsdesc-encrypt.md:216-524)
             * lists no "ports" item, but live descriptors carry
             * "ports" SP PortList NL; parsed leniently (flagged as a spec gap
             * in the report). Unknown content drops the list. */
            size_t          tl  = 0;
            const uint8_t * tok = line_tok(line, line + llen, 5, &tl);
            if (tok && !out->has_ports)
            {
                char * tmp = tm_malloc(tl + 1);
                if (tmp)
                {
                    memcpy(tmp, tok, tl);
                    tmp[tl] = 0;
                    if (!tm_parse_portlist(tmp, &out->ports, &out->n_ports))
                        out->has_ports = 1;
                    free(tmp);
                }
            }
            continue;
        }
        if (llen >= 17 && !memcmp(line, "intro-auth-required", 17))
        {
            /* "intro-auth-required" SP types NL (hsdesc-encrypt.md:289-297):
             * ed25519 introduction authentication is not implemented here
             * (introduction-protocol.md:796-801: the page says so); a client
             * that lacks it cannot contact the host (:295-297) */
            size_t          tl  = 0;
            const uint8_t * tok = line_tok(line, line + llen, 18, &tl);
            if (cur >= 0 && tok && tl >= 7 && !memcmp(tok, "ed25519", 7))
                out->intro[cur].intro_auth_ed25519 = 1;
            continue;
        }
        /* create2-formats, single-onion-service, proto, flow-control,
         * pow-params, legacy-key*: recognized-but-unused or unknown lines are
         * ignored (hsdesc-encrypt.md:268-286,300-351,513-516) */
    }
    /* split the IPv4/ed25519 members out of every link block now that the
     * parse is complete (rend-spec/overview.md:152-176) */
    for (int i = 0; i < out->n_intro; i++)
        link_scan(&out->intro[i]);
    return TM_HS_OK;
}

void
tm_hs_service_free (tm_hs_service * service)
{
    if (!service)
        return;
    free(service->plain);
    free(service->ports);
    memset(service, 0, sizeof *service);
}

/* split the [00] IPv4+port and [03] ed25519 identity out of a link-specifier
 * block (docs/torspec/spec/rend-spec/overview.md:158-170,
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND); the block is
 * kept verbatim for EXTEND2 (hsdesc-encrypt.md:381-384) */
static void
link_scan (tm_hs_intro * intro)
{
    const uint8_t * v4 =
        tm_ls_find(intro->link, intro->link_len, TOR_LS_IPV4, 6);
    const uint8_t * ed =
        tm_ls_find(intro->link, intro->link_len, TOR_LS_ED25519, 32);
    if (v4)
    {
        memcpy(&intro->ipv4_be, v4, 4);
        intro->ipv4_port = (uint16_t) ((v4[4] << 8) | v4[5]);
        intro->has_ipv4  = 1;
    }
    if (ed)
    {
        memcpy(intro->ed, ed, 32);
        intro->has_ed = 1;
    }
}

int
tm_hs_desc_decrypt (const tm_hs_desc * desc, const uint8_t blinded[32],
                    const uint8_t subcred[32], tm_hs_service * out)
{
    tm_buf          b64, blob1, blob2, p2;
    const uint8_t * raw    = NULL;
    size_t          rawlen = 0, l1_content = 0;
    int             rc = TM_HS_ERR;
    if (!desc || !blinded || !subcred || !out)
        return TM_HS_ERR;
    memset(out, 0, sizeof *out);
    tm_buf_init(&b64);
    tm_buf_init(&blob1);
    tm_buf_init(&blob2);
    tm_buf_init(&p2);
    do
    {
        if (!desc->superenc)
            break;
        /* the "superencrypted" MESSAGE armor holds the layer-1 ciphertext
         * (docs/torspec/spec/rend-spec/hsdesc-outer.md:60-68) */
        if (tm_b64_dec((const char *) desc->superenc, desc->superenc_len, &b64))
            break;
        /* layer 1: SECRET_DATA = blinded-public-key,
         * STRING_CONSTANT = "hsdir-superencrypted-data"
         * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:29-32) */
        if (tm_hs_envelope_open(b64.bytes, b64.len, blinded, 32, subcred,
                                desc->revision_counter, TM_HS_L1_STRCONST,
                                &blob1))
            break;
        /* layer-1 plaintext padding: NUL bytes to the nearest multiple of 10k
         * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:41-42) */
        if (blob1.len == 0 || blob1.len % TM_HS_L1_PAD_MULTIPLE != 0)
            break; /* fail closed; no environment switches in the library
                    * (tools/diag README policy - diagnostics come via
                    * parameters, 2026-12-11 cleanup) */
        l1_content = blob1.len;
        while (l1_content && blob1.bytes[l1_content - 1] == 0)
            l1_content--;
        /* the layer-2 ciphertext sits in an "encrypted" MESSAGE Object inside
         * the layer-1 plaintext (hsdesc-encrypt.md:124-130); the fake
         * desc-auth / auth-client lines are ignored with restricted discovery
         * off (hsdesc-encrypt.md:60-61,163-182) */
        {
            const uint8_t * le = NULL;
            const uint8_t * el =
                find_line(blob1.bytes, l1_content, "encrypted", &le);
            if (!el)
                break;
            if (pem_block(blob1.bytes, l1_content, "MESSAGE", le, &raw,
                          &rawlen))
                break;
        }
        if (tm_b64_dec((const char *) raw, rawlen, &blob2))
            break;
        /* layer 2: SECRET_DATA = blinded-public-key | descriptor_cookie with
         * STRING_CONSTANT = "hsdir-encrypted-data"; the cookie is left blank
         * when restricted discovery is off (hsdesc-encrypt.md:205-209) */
        if (tm_hs_envelope_open(blob2.bytes, blob2.len, blinded, 32, subcred,
                                desc->revision_counter, TM_HS_L2_STRCONST, &p2))
            break;
        if (tm_hs_desc_parse_inner(p2.bytes, p2.len, out))
            break;
        if (!out->n_intro)
            break; /* a service reachable by nobody is a failure */
        out->plain     = p2.bytes; /* ownership moves to the service */
        out->plain_len = p2.len;
        tm_buf_init(&p2);
        rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&b64);
    tm_buf_free(&blob1);
    tm_buf_free(&blob2);
    tm_buf_free(&p2);
    if (rc != TM_HS_OK)
        tm_hs_service_free(out);
    return rc;
}

/* --- INTRODUCE1 plaintext ------------------------------------------------- */

int
tm_hs_introduce_plaintext (const uint8_t cookie[20], const uint8_t rp_onion[32],
                           const uint8_t * rp_link, size_t rp_link_len,
                           int body_total, tm_buf * out)
{
    /* [PROCESS_INTRO2] plaintext (docs/torspec/spec/rend-spec/
     * introduction-protocol.md:412-427): RENDEZVOUS_COOKIE(20) |
     * N_EXTENSIONS(1) | ONION_KEY_TYPE[01] | ONION_KEY_LEN(2) | ONION_KEY |
     * NSPEC link block | zero PAD; the PAD brings the whole INTRODUCE1 body
     * to body_total, 490 by spec preference (:462-472: SHOULD pad to 490,
     * MUST NOT exceed it). */
    size_t fixed_len, want = 0;
    if (!cookie || !rp_onion || !rp_link || !rp_link_len || !out)
        return TM_HS_ERR;
    if (rp_link_len > TM_HS_LINK_MAX || out->len != 0)
        return TM_HS_ERR;
    fixed_len = 20 + 1 + 1 + 2 + 32 + rp_link_len;
    if (body_total > 0)
    {
        want =
            (size_t) body_total - 120; /* 56 header + 32 CLIENT_PK + 32 MAC
                                        * (introduction-protocol.md:709-721) */
        if (want < fixed_len || want > 509 - 11)
            return TM_HS_ERR;
    }
    tm_buf_put(out, cookie, 20);
    tm_buf_putc(out, 0); /* N_EXTENSIONS = 0: no encrypted extensions
                          * (introduction-protocol.md:522-537) */
    tm_buf_putc(out, 1); /* ONION_KEY_TYPE [01] NTOR, key length 32
                          * (introduction-protocol.md:454-456) */
    tm_buf_put_be(out, 32, 2);
    tm_buf_put(out, rp_onion, 32);
    tm_buf_put(out, rp_link,
               rp_link_len); /* link specifiers of the RP: the
                              * service extends using them
                              * (introduction-protocol.md:432-448) */
    while (want && out->len < want)
    {
        if (tm_buf_putc(out, 0))
            return TM_HS_ERR; /* PAD of zeros (:462-464) */
    }
    return TM_HS_OK;
}

/* --- hs-ntor -------------------------------------------------------------- */

static void
tweak (tm_buf * scratch, const char * suffix)
{
    /* t_xxx = PROTOID | suffix
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:676-680).
     * scratch: the accumulator appended to; suffix: the tweak label. */
    tm_buf_put(scratch, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
    tm_buf_put(scratch, suffix, strlen(suffix));
}

int
tm_hs_ntor_client_create_x (tm_hs_ntor_client * st, const uint8_t xpriv[32],
                            const uint8_t B[32], const uint8_t auth_key[32],
                            const uint8_t subcred[32], const uint8_t * pt,
                            size_t ptlen, tm_buf * body_out)
{
    /* x,X = KEYGEN()
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:685-688) */
    uint8_t              basep[32];
    uint8_t              ss_bx[32], keys[HS_NTOR_HSKEYS_LEN], macv[32];
    tm_buf               isi;
    int                  rc = TM_HS_ERR, bail = 0;
    static const uint8_t zero_iv[16] = {0};
    memset(st, 0, sizeof *st);
    memset(basep, 0, sizeof basep);
    basep[0] = 9; /* the curve25519 base point
                     (tor-spec/create-created-cells.md#ntor:221) */
    if (xpriv)
    {
        memcpy(st->x, xpriv, 32);
        if (tm_x25519_scalarmult(st->X, st->x, basep))
            return TM_HS_ERR;
    }
    else
    {
        if (tm_x25519_keygen(st->x, st->X))
            return TM_HS_ERR;
    }
    memcpy(st->B, B, 32);
    memcpy(st->auth_key, auth_key, 32);
    memcpy(st->subcred, subcred, 32);
    if (ptlen && !pt)
        return TM_HS_ERR;
    /* intro_secret_hs_input = EXP(B,x) | AUTH_KEY | X | B | PROTOID
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:692) */
    if (tm_x25519_scalarmult(ss_bx, st->x, B))
        return TM_HS_ERR;
    { /* none of the EXP() results may be the point at infinity
       * (docs/torspec/spec/tor-spec/create-created-cells.md#ntor:283-287) */
        int zero = 1;
        for (int i = 0; i < 32; i++)
            if (ss_bx[i])
                zero = 0;
        if (zero)
            return TM_HS_ERR;
    }
    tm_buf_init(&isi);
    tm_buf_put(&isi, ss_bx, 32);
    tm_buf_put(&isi, st->auth_key, 32);
    tm_buf_put(&isi, st->X, 32);
    tm_buf_put(&isi, st->B, 32);
    tm_buf_put(&isi, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
    do
    {
        {
            tm_buf kpre;
            tm_buf_init(&kpre);
            tm_buf_put(&kpre, isi.bytes, isi.len);
            tweak(&kpre, ":hs_key_extract");    /* t_hsenc (:677) */
            tweak(&kpre, ":hs_key_expand");     /* info: m_hsexpand (:693) */
            tm_buf_put(&kpre, st->subcred, 32); /* info: N_hs_subcred (:693) */
            /* hs_keys = SHAKE256_KDF(..., S_KEY_LEN+MAC_LEN) (:694-696) */
            if (shake_kdf(kpre.bytes, kpre.len, keys, sizeof keys))
            {
                tm_buf_free(&kpre);
                break;
            }
            tm_buf_free(&kpre);
        }
        memcpy(st->enc_key, keys, 32);
        memcpy(st->mac_key, keys + 32, 32);
        /* body: LEGACY_KEY_ID 20 zeros | AUTH_KEY_TYPE [02] | AUTH_KEY_LEN
         * 0x0020 | AUTH_KEY | N_EXTENSIONS 0 | CLIENT_PK | ENCRYPTED_DATA
         * (docs/torspec/spec/rend-spec/introduction-protocol.md:
         * 319-330,705-722; 20 zero bytes mark the new-style message, :337-341;
         * Ed25519 is the only AUTH_KEY_TYPE here, :334-335) */
        for (int i = 0; i < 20 && !bail; i++)
        {
            if (tm_buf_putc(body_out, 0))
                bail = 1; /* LEGACY_KEY_ID fill failed: stop, cleanup below */
        }
        if (bail)
            break;
        if (tm_buf_putc(body_out, 2))
            break;
        if (tm_buf_put_be(body_out, 32, 2))
            break;
        if (tm_buf_put(body_out, st->auth_key, 32))
            break;
        if (tm_buf_putc(body_out, 0))
            break;
        if (tm_buf_put(body_out, st->X, 32))
            break; /* CLIENT_PK (:700,731) */
        /* ENCRYPTED_DATA = STREAM(ENC_KEY) XOR plaintext
         * (docs/torspec/spec/rend-spec/introduction-protocol.md:729-730; STREAM
         * is AES-256-CTR, overview.md:117; the G.1 vector pins the initial
         * counter to zero: test-vectors.md:60-74) */
        {
            size_t before = body_out->len;
            if (tm_buf_reserve(body_out, ptlen ? ptlen : 1))
                break;
            if (tm_aes256_ctr_iv(st->enc_key, zero_iv, body_out->bytes + before,
                                 pt, ptlen))
            {
                body_out->len = before;
                break;
            }
            body_out->len = before + ptlen;
        }
        /* MAC of all of the message from AUTH_KEY through the end of
         * ENCRYPTED_DATA with MAC_KEY (docs/torspec/spec/rend-spec/
         * introduction-protocol.md:731-732); the vector computes it over
         * H | X | C (test-vectors.md:61), i.e. everything the body holds so far
         */
        if (hs_h3(st->mac_key, 32, body_out->bytes, body_out->len, macv))
            break;
        if (tm_buf_put(body_out, macv, 32))
            break;
        rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&isi);
    return rc;
}

int
tm_hs_ntor_client_create (tm_hs_ntor_client * st, const uint8_t B[32],
                          const uint8_t auth_key[32], const uint8_t subcred[32],
                          const uint8_t * pt, size_t ptlen, tm_buf * body_out)
{
    return tm_hs_ntor_client_create_x(st, NULL, B, auth_key, subcred, pt, ptlen,
                                      body_out);
}

int
tm_hs_ntor_client_finish (tm_hs_ntor_client * st, const uint8_t * hs_info,
                          size_t hs_len)
{
    /* HANDSHAKE_INFO = SERVER_PK | AUTH
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:765-772); the
     * client reverses the service side at [JOIN_REND]
     * (rendezvous-protocol.md:73-88). */
    uint8_t        ss_yx[32], ss_bx[32], verify[32], auth[32];
    const uint8_t *Y, *AUTH;
    tm_buf         rsi;
    if (!st || !hs_info || hs_len < 64)
        return TM_HS_ERR;
    Y    = hs_info;
    AUTH = hs_info + 32;
    if (tm_x25519_scalarmult(ss_yx, st->x, Y))
        return TM_HS_ERR;
    if (tm_x25519_scalarmult(ss_bx, st->x, st->B))
        return TM_HS_ERR;
    { /* point-at-infinity guards
         (tor-spec/create-created-cells.md#ntor:283-287) */
        int z1 = 1, z2 = 1;
        for (int i = 0; i < 32; i++)
        {
            if (ss_yx[i])
                z1 = 0;
            if (ss_bx[i])
                z2 = 0;
        }
        if (z1 || z2)
            return TM_HS_ERR;
    }
    tm_buf_init(&rsi);
    /* rend_secret_hs_input = EXP(Y,x) | EXP(B,x) | AUTH_KEY | B | X | Y |
     * PROTOID (docs/torspec/spec/rend-spec/rendezvous-protocol.md:79) */
    tm_buf_put(&rsi, ss_yx, 32);
    tm_buf_put(&rsi, ss_bx, 32);
    tm_buf_put(&rsi, st->auth_key, 32);
    tm_buf_put(&rsi, st->B, 32);
    tm_buf_put(&rsi, st->X, 32);
    tm_buf_put(&rsi, Y, 32);
    tm_buf_put(&rsi, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
    /* NTOR_KEY_SEED = MAC(rend_secret_hs_input, t_hsenc)
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:80; the argument
     * order is MAC(k=...,m=...) per overview.md:131-132 and matches the
     * G.1 value: test-vectors.md:92-93) */
    {
        tm_buf tg;
        tm_buf_init(&tg);
        tweak(&tg, ":hs_key_extract");
        if (hs_h3(rsi.bytes, rsi.len, tg.bytes, tg.len, st->seed))
        {
            tm_buf_free(&tg);
            tm_buf_free(&rsi);
            return TM_HS_ERR;
        }
        tm_buf_free(&tg);
    }
    {
        tm_buf tg;
        tm_buf_init(&tg);
        tweak(&tg, ":hs_verify"); /* verify (:678, :81) */
        if (hs_h3(rsi.bytes, rsi.len, tg.bytes, tg.len, verify))
        {
            tm_buf_free(&tg);
            tm_buf_free(&rsi);
            return TM_HS_ERR;
        }
        tm_buf_free(&tg);
    }
    tm_buf_free(&rsi);
    /* auth_input = verify | AUTH_KEY | B | Y | X | PROTOID | "Server"
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:82) */
    {
        tm_buf ai, tg;
        tm_buf_init(&ai);
        tm_buf_put(&ai, verify, 32);
        tm_buf_put(&ai, st->auth_key, 32);
        tm_buf_put(&ai, st->B, 32);
        tm_buf_put(&ai, Y, 32);
        tm_buf_put(&ai, st->X, 32);
        tm_buf_put(&ai, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
        tm_buf_put(&ai, "Server", 6);
        tm_buf_init(&tg);
        tweak(&tg, ":hs_mac"); /* AUTH_INPUT_MAC (:83, :86-87) */
        if (hs_h3(ai.bytes, ai.len, tg.bytes, tg.len, auth))
        {
            tm_buf_free(&tg);
            tm_buf_free(&ai);
            return TM_HS_ERR;
        }
        tm_buf_free(&tg);
        tm_buf_free(&ai);
    }
    if (!tm_memeq(auth, AUTH, 32))
        return TM_HS_ERR; /* (:86-87) */
    return TM_HS_OK;
}

int
tm_hs_ntor_client_expand (const tm_hs_ntor_client * st, uint8_t out128[128])
{
    /* K = KDF(NTOR_KEY_SEED | m_hsexpand, SHA3_256_LEN*2 + S_KEY_LEN*2) and
     * Df|Db|Kf|Kb in order (docs/torspec/spec/rend-spec/
     * rendezvous-protocol.md:100-108) */
    tm_buf scratch;
    int    rc;
    tm_buf_init(&scratch);
    tm_buf_put(&scratch, st->seed, 32);
    tweak(&scratch, ":hs_key_expand"); /* m_hsexpand
                                        * (introduction-protocol.md:680) */
    rc = shake_kdf(scratch.bytes, scratch.len, out128, 128);
    tm_buf_free(&scratch);
    return rc ? TM_HS_ERR : TM_HS_OK;
}

/* --- per-cell end-to-end layer ------------------------------------------- */

int
tm_hs_e2e_new (tm_hs_e2e * e2e, const uint8_t k128[128])
{
    memset(e2e, 0, sizeof *e2e);
    /* Df/Db are SHA3-256 rolling digests, Kf/Kb AES-256-CTR streams
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:100-117) */
    e2e->df = tm_md_new_sha3_256();
    e2e->db = tm_md_new_sha3_256();
    e2e->kf = tm_aes256_ctr_new(k128 + 64);
    e2e->kb = tm_aes256_ctr_new(k128 + 96);
    if (!e2e->df || !e2e->db || !e2e->kf || !e2e->kb)
    {
        tm_hs_e2e_free(e2e);
        return TM_HS_ERR;
    }
    tm_md_update(e2e->df, k128, 32);
    tm_md_update(e2e->db, k128 + 32, 32);
    return TM_HS_OK;
}

void
tm_hs_e2e_free (tm_hs_e2e * e2e)
{
    if (!e2e)
        return;
    tm_md_free(e2e->df);
    tm_md_free(e2e->db);
    tm_aes_ctr_free(e2e->kf);
    tm_aes_ctr_free(e2e->kb);
    memset(e2e, 0, sizeof *e2e);
}

int
tm_hs_e2e_seal (tm_hs_e2e * e2e, uint8_t * body509)
{
    /* "it authenticates with Df, and encrypts them with the Kf"
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:112-113); the
     * 4-octet Digest field carries the truncated SHA3-256 rolling value
     * (docs/torspec/spec/tor-spec/relay-cells.md#digest-field) */
    uint8_t dig[32];
    memset(body509 + TOR_RELAY_DIG_OFF, 0, 4);
    if (tm_md_update(e2e->df, body509, TOR_CELL_BODY_LEN))
        return -1;
    if (tm_md_digest_now(e2e->df, dig, sizeof dig))
        return -1;
    memcpy(body509 + TOR_RELAY_DIG_OFF, dig, 4);
    return tm_aes_ctr_crypt(e2e->kf, body509, TOR_CELL_BODY_LEN, body509);
}

int
tm_hs_e2e_digrecv (const tm_hs_e2e * e2e, uint8_t out32[32])
{
    return tm_md_digest_now(e2e->db, out32, 32);
}

int
tm_hs_e2e_open (tm_hs_e2e * e2e, uint8_t * body509)
{
    /* "it decrypts them with Kb, and checks integrity with Db"
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:114-117); the
     * rolling state advances only on an authenticating cell, mirroring the
     * circuit-side rule in circuit.c (tor-spec/relay-cells.md#digest-field) */
    tm_md * clone = tm_md_clone(e2e->db);
    uint8_t tmp[TOR_CELL_BODY_LEN], dig[32];
    int     ok;
    if (!clone)
        return -1;
    if (tm_aes_ctr_crypt(e2e->kb, body509, TOR_CELL_BODY_LEN, body509))
    {
        tm_md_free(clone);
        return -1;
    }
    memcpy(tmp, body509, TOR_CELL_BODY_LEN);
    memset(tmp + TOR_RELAY_DIG_OFF, 0, 4);
    ok = tm_md_update(clone, tmp, TOR_CELL_BODY_LEN) == 0 &&
         tm_md_digest_now(clone, dig, sizeof dig) == 0 &&
         !memcmp(dig, body509 + TOR_RELAY_DIG_OFF, 4);
    if (ok)
    {
        tm_md_free(e2e->db);
        e2e->db = clone;
    }
    else
    {
        tm_md_free(clone);
    }
    return ok ? 1 : 0;
}
