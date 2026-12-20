/**
 * @file
 * @brief Implementation of the v3 onion service PHASE B crypto: descriptor
 * envelope crypto, the two-layer plaintext parse, the hs-ntor introduction
 * handshake and the rendezvous end-to-end cipher.
 * Normative home (read-only vendored torspec clone; citations are file:line
 * into docs/torspec/): rend-spec/hsdesc-encrypt.md [HS-DESC-ENC] layers
 * (:5-24), first layer (:15-182: SECRET_DATA and STRING_CONSTANT :29-32, NUL
 * padding to 10k :41-42, fake restricted-discovery lines :60-122, the
 * "encrypted" MESSAGE block :124-137), second layer (:186-524: SECRET_DATA
 * :205-209, second-layer plaintext items :216-524, [NUM_INTRO_POINT] :571-576),
 * [HS-DESC-ENCRYPTION-KEYS] (:528-567); rend-spec/overview.md primitives
 * (:81-139), link-specifier block (:152-176), HS relay commands (:188-245);
 * rend-spec/introduction-protocol.md [SEND_INTRO1] (:278-310), [FMT_INTRO1]
 * (:314-357), [INTRO_ACK] (:361-384), [PROCESS_INTRO2] (:388-472),
 * [NTOR-WITH-EXTRA-DATA] (:651-781); rend-spec/rendezvous-protocol.md
 * [JOIN_REND] (:53-108), key expansion and cell layering (:94-117);
 * rend-spec/test-vectors.md G.1 vectors for hs-ntor (:5-98);
 * tor-spec/relay-cells.md relay envelope (:16-27).
 * MAC(k,m) is SHA3_256(htonll(len k)|k|m)
 * (docs/torspec/spec/rend-spec/overview.md:131-132), STREAM is AES-256-CTR
 * (docs/torspec/spec/rend-spec/overview.md:117) and KDF is SHAKE256_KDF
 * (docs/torspec/spec/rend-spec/overview.md:127); the shared tm_mac_sha3,
 * tm_aes256_ctr_iv and tm_shake256 are the same primitives, and every
 * function here reports TM_HS_OK or TM_HS_ERR. */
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

/** @brief Width of the one hs-ntor KDF call: S_KEY_LEN then MAC_LEN, so
 * ENC_KEY and MAC_KEY come out of a single SHAKE256
 * (docs/torspec/spec/rend-spec/introduction-protocol.md:694). */
#define HS_NTOR_HSKEYS_LEN                                                     \
    64 /* S_KEY_LEN + MAC_LEN                                                  \
        * (docs/torspec/spec/rend-spec/introduction-protocol.md:694) */

/** @brief Write an integer the way the wire wants it: INT_8, most significant
 * octet first.
 * @param out8 Destination (out: exactly 8 octets).
 * @param value The integer (in; only its low 64 bits travel). */
static void
put_int8 (uint8_t out8[8], uint64_t value)
{
    /* INT_8: multi-byte integers are big-endian
     * (docs/torspec/spec/intro/conventions.md:48-57) */
    for (int i = 0; i < 8; i++)
        out8[i] = (uint8_t) (value >> (8 * (7 - i)));
}

/** @brief The spec MAC of a key over a message: SHA3-256 with the key length
 * prefixed, which is exactly the shared tm_mac_sha3.
 * @param key The MAC key (in: key_len bytes).
 * @param key_len Its size (in; the htonll-prefixed length the construction
 *                hashes first).
 * @param m The message (in: ml bytes).
 * @param ml Its size (in).
 * @param out The tag (out: 32 bytes).
 * @return 0 on success; -1 when the digest backend failed. */
static int
hs_mac (const void * key, size_t key_len, const void * m, size_t ml,
        uint8_t out[32])
{
    /* MAC(k, m) = SHA3_256(htonll(len k) | k | m)
     * (docs/torspec/spec/rend-spec/overview.md:131-132) == tm_mac_sha3. */
    return tm_mac_sha3((const uint8_t *) key, key_len, m, ml, out);
}

/** @brief The spec KDF: SHAKE256 asked for a number of bytes where the page
 * counts bits.
 * @param m The preimage (in: ml bytes).
 * @param ml Its size (in).
 * @param out Destination (out: outlen bytes of key material).
 * @param outlen How much to stretch (in).
 * @return 0 on success; -1 when the digest backend failed. */
static int
shake_kdf (const uint8_t * m, size_t ml, uint8_t * out, size_t outlen)
{
    /* SHAKE256_KDF(message, n) = SHAKE256(message, n*8)
     * (docs/torspec/spec/rend-spec/overview.md:113-129) */
    return tm_shake256(m, ml, out, outlen);
}

/* --- [HS-DESC-ENCRYPTION-KEYS] ------------------------------------------- */

/** @brief Derive one envelope layer key block: SECRET_DATA, the credential, the
 * revision, the SALT and the layer constant through a single SHAKE256, exactly
 * as the format prescribes.
 * @param secret_data SECRET_DATA of the layer (in: sd_len bytes).
 * @param sd_len Its size (in).
 * @param subcred N_hs_subcred (in: 32 bytes).
 * @param revision Descriptor revision counter, hashed as INT_8 (in).
 * @param salt The envelope SALT (in: 16 bytes, the same octets that ship on the
 *             wire).
 * @param strconst STRING_CONSTANT selecting the layer (in; NUL-terminated, its
 *                 NUL is not hashed).
 * @param keys The key block (out: TM_HS_ENV_KEYS_LEN bytes - SECRET_KEY,
 *             SECRET_IV, MAC_KEY in that order).
 * @return 0 on success; -1 when the KDF failed. */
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
    uint8_t rev_be[8];
    tm_buf_init(&scratch);
    put_int8(rev_be, revision);
    tm_buf_put(&scratch, secret_data, sd_len);
    tm_buf_put(&scratch, subcred, 32);
    tm_buf_put(&scratch, rev_be, 8);
    tm_buf_put(&scratch, salt, 16);
    tm_buf_put(&scratch, strconst, strlen(strconst));
    rc = shake_kdf(scratch.bytes, scratch.len, keys, TM_HS_ENV_KEYS_LEN);
    tm_buf_free(&scratch);
    return rc;
}

/** @brief D_MAC of an envelope: the tag that authenticates the SALT and the
 * ciphertext together.
 * @param mac_key MAC_KEY from env_derive() (in: 32 bytes).
 * @param salt The envelope SALT (in: 16 bytes; its length is hashed with it,
 *             htonll-prefixed).
 * @param enc The ciphertext (in: enc_len bytes).
 * @param enc_len Its size (in).
 * @param out The tag (out: 32 bytes).
 * @return 0 on success; -1 when the MAC failed. */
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
    uint8_t salt_len_be[8];
    put_int8(salt_len_be, 16);
    tm_buf_init(&scratch);
    tm_buf_put(&scratch, salt_len_be, 8);
    tm_buf_put(&scratch, salt, 16);
    tm_buf_put(&scratch, enc, enc_len);
    rc = hs_mac(mac_key, 32, scratch.bytes, scratch.len, out);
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

/** @brief Peel one armored netdoc Object out of a document: the base64 payload
 * between matching BEGIN and END armor lines, still undecoded.
 * @param doc The document (in: len bytes).
 * @param len Its size (in).
 * @param label The armor keyword to look for, such as MESSAGE or ED25519 CERT
 *              (in; NUL-terminated).
 * @param from Where to start looking (in: a pointer into doc, so successive
 *             objects can be walked).
 * @param raw First payload byte (out: aliases doc; the base64 between the armor
 *            lines).
 * @param rawlen Its size (out).
 * @return TM_HS_OK when the BEGIN armor is found and its END line closes the
 * block; TM_HS_ERR when from is past the document, the armor is absent or
 * the block is never closed. */
static int
pem_block (const uint8_t * doc, size_t len, const char * label,
           const uint8_t * from, const uint8_t ** raw, size_t * rawlen)
{
    return tm_pem_block(doc, len, from, label, raw, rawlen) ? TM_HS_ERR
                                                            : TM_HS_OK;
}

/** @brief First line of a document that opens with a keyword, matched as a
 * whole word.
 * @param doc The document (in: len bytes).
 * @param len Its size (in).
 * @param keyword The word to match at the line start (in; NUL-terminated; only
 *                a following space, tab, CR or end of line counts as a match).
 * @param lineend End of the matched line (out: one past its last byte, the
 *                newline excluded).
 * @return The line start inside doc, or NULL when no line opens with
 * keyword. */
static const uint8_t *
find_line (const uint8_t * doc, size_t len, const char * keyword,
           const uint8_t ** lineend)
{
    size_t keyword_len = strlen(keyword), offset = 0;
    while (offset < len)
    {
        const uint8_t * nl =
            (const uint8_t *) memchr(doc + offset, '\n', len - offset);
        size_t line_len = nl ? (size_t) (nl - (doc + offset)) : (len - offset);
        if (line_len >= keyword_len &&
            !memcmp(doc + offset, keyword, keyword_len) &&
            (line_len == keyword_len || doc[offset + keyword_len] == ' ' ||
             doc[offset + keyword_len] == '\r' ||
             doc[offset + keyword_len] == '\t'))
        {
            *lineend = doc + offset + line_len;
            return doc + offset;
        }
        offset += line_len + (nl ? 1 : 0);
    }
    return NULL;
}

/** @brief Next whitespace-delimited token of a line, taken from the offset the
 * caller has already consumed.
 * @param end One past the last byte of the line (in).
 * @param skip Bytes already consumed at the line start, the keyword and its
 *             spacing (in; measured from line).
 * @param tok_len Token size (out: 0 when no token follows skip).
 * @return The token start inside the line, or NULL when nothing but spacing
 * follows skip. */
static const uint8_t *
line_tok (const uint8_t * line, const uint8_t * end, size_t skip,
          size_t * tok_len)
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
    *tok_len = i;
    return i ? pos : NULL;
}

/** @brief Move the walker past an armored netdoc Object, to the first line
 * after its END armor.
 * @param doc The document (in: len bytes).
 * @param len Its size (in).
 * @param raw First payload byte of the object (in: a pointer into doc, as
 *            pem_block returned it).
 * @param rawlen Payload size (in: where the END armor begins).
 * @param fallback Offset to return when the payload runs to the end of the
 *                 document with no newline (in).
 * @return Offset in doc of the line to parse next. */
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
        size_t line_len =
            nl ? (size_t) (nl - (plain + offset)) : (len - offset);
        const uint8_t * line = plain + offset;
        offset += line_len + (nl ? 1 : 0);
        while (line_len &&
               (line[line_len - 1] == '\r' || line[line_len - 1] == '\n'))
            line_len--;
        if (line_len >= 10 && !memcmp(line, "-----BEGIN", 10))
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
        if (line_len >= 18 && !memcmp(line, "introduction-point", 18) &&
            (line_len == 18 || line[18] == ' '))
        {
            /* "introduction-point" SP link-specifiers NL, one per intro point
             * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:357-364) */
            size_t          tok_len = 0;
            tm_buf          ls;
            const uint8_t * tok = line_tok(line, line + line_len, 18, &tok_len);
            if (cur + 1 >= TM_HS_MAX_INTROS)
                return TM_HS_ERR; /* [NUM_INTRO_POINT] maximum 20
                                   * (hsdesc-encrypt.md:571-576) */
            if (!tok)
                return TM_HS_ERR;
            cur++;
            memset(&out->intro[cur], 0, sizeof out->intro[cur]);
            out->n_intro = cur + 1;
            tm_buf_init(&ls);
            if (tm_b64_dec((const char *) tok, tok_len, &ls) || ls.len < 1 ||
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
        if (line_len >= 10 && !memcmp(line, "onion-key ", 10))
        {
            /* "onion-key" SP "ntor" SP key NL (hsdesc-encrypt.md:391-397);
             * other KeyTypes are accepted and ignored (:401-408) */
            size_t          tok1 = 0, tok2 = 0;
            const uint8_t * type = line_tok(line, line + line_len, 10, &tok1);
            const uint8_t * arg;
            tm_buf          kb;
            if (cur < 0 || !type || tok1 != 4 || memcmp(type, "ntor", 4))
                continue;
            arg = line_tok(line, line + line_len, 10 + tok1 + 1, &tok2);
            if (!arg)
                return TM_HS_ERR;
            tm_buf_init(&kb);
            if (tm_b64_dec((const char *) arg, tok2, &kb) || kb.len != 32)
            {
                tm_buf_free(&kb);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].onion_key, kb.bytes, 32);
            out->intro[cur].has_onion_key = 1;
            tm_buf_free(&kb);
            continue;
        }
        if (line_len == 8 && !memcmp(line, "auth-key", 8))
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
            tm_torcert      cert;
            if (cur < 0)
                return TM_HS_ERR;
            if (pem_block(plain, len, "ED25519 CERT", plain + offset, &raw,
                          &rawlen))
                return TM_HS_ERR;
            tm_buf_init(&der);
            if (tm_b64_dec((const char *) raw, rawlen, &der) ||
                der.len < TOR_CERT_MIN_DER ||
                tm_torcert_parse(der.bytes, der.len, &cert))
            {
                tm_buf_free(&der);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].auth_key, cert.certified, 32);
            out->intro[cur].has_auth_key = 1;
            tm_buf_free(&der);
            offset = skip_object(plain, len, raw, rawlen, offset);
            continue;
        }
        if (line_len >= 8 && !memcmp(line, "enc-key ", 8))
        {
            /* "enc-key" SP "ntor" SP key NL = KP_hss_ntor
             * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:434-440) */
            size_t          tok1 = 0, tok2 = 0;
            const uint8_t * type = line_tok(line, line + line_len, 8, &tok1);
            const uint8_t * arg;
            tm_buf          kb;
            if (cur < 0 || !type || tok1 != 4 || memcmp(type, "ntor", 4))
                continue;
            arg = line_tok(line, line + line_len, 8 + tok1 + 1, &tok2);
            if (!arg)
                return TM_HS_ERR;
            tm_buf_init(&kb);
            if (tm_b64_dec((const char *) arg, tok2, &kb) || kb.len != 32)
            {
                tm_buf_free(&kb);
                return TM_HS_ERR;
            }
            memcpy(out->intro[cur].enc_key, kb.bytes, 32);
            out->intro[cur].has_enc_key = 1;
            tm_buf_free(&kb);
            continue;
        }
        if (line_len >= 12 && !memcmp(line, "enc-key-cert", 12))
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
        if (line_len >= 5 && !memcmp(line, "ports", 5) &&
            (line_len == 5 || line[5] == ' '))
        {
            /* The vendored second-layer section (hsdesc-encrypt.md:216-524)
             * lists no "ports" item, but live descriptors carry
             * "ports" SP PortList NL; parsed leniently (flagged as a spec gap
             * in the report). Unknown content drops the list. */
            size_t          tok_len = 0;
            const uint8_t * tok = line_tok(line, line + line_len, 5, &tok_len);
            if (tok && !out->has_ports)
            {
                char * xor_scratch = tm_malloc(tok_len + 1);
                if (xor_scratch)
                {
                    memcpy(xor_scratch, tok, tok_len);
                    xor_scratch[tok_len] = 0;
                    if (!tm_parse_portlist(xor_scratch, &out->ports,
                                           &out->n_ports))
                        out->has_ports = 1;
                    free(xor_scratch);
                }
            }
            continue;
        }
        if (line_len >= 17 && !memcmp(line, "intro-auth-required", 17))
        {
            /* "intro-auth-required" SP types NL (hsdesc-encrypt.md:289-297):
             * ed25519 introduction authentication is not implemented here
             * (introduction-protocol.md:796-801: the page says so); a client
             * that lacks it cannot contact the host (:295-297) */
            size_t          tok_len = 0;
            const uint8_t * tok = line_tok(line, line + line_len, 18, &tok_len);
            if (cur >= 0 && tok && tok_len >= 7 && !memcmp(tok, "ed25519", 7))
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

/** @brief Split the two link specifiers a client needs out of a decoded link
 * block: the [00] IPv4 with its port and the [03] ed25519 identity.
 * @param intro The introduction point (in/out: link and link_len are read;
 *              ipv4_be, ipv4_port and has_ipv4, or ed and has_ed, are set
 *              only when the block carries that specifier). */
static void
link_scan (tm_hs_intro * intro)
{
    const uint8_t * ipv4_val =
        tm_ls_find(intro->link, intro->link_len, TOR_LS_IPV4, 6);
    const uint8_t * ed =
        tm_ls_find(intro->link, intro->link_len, TOR_LS_ED25519, 32);
    if (ipv4_val)
    {
        memcpy(&intro->ipv4_be, ipv4_val, 4);
        intro->ipv4_port = (uint16_t) ((ipv4_val[4] << 8) | ipv4_val[5]);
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
    tm_buf          b64, l1_cipher, l2_cipher, l2_plain;
    const uint8_t * raw    = NULL;
    size_t          rawlen = 0, l1_content = 0;
    int             rc = TM_HS_ERR;
    if (!desc || !blinded || !subcred || !out)
        return TM_HS_ERR;
    memset(out, 0, sizeof *out);
    tm_buf_init(&b64);
    tm_buf_init(&l1_cipher);
    tm_buf_init(&l2_cipher);
    tm_buf_init(&l2_plain);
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
                                &l1_cipher))
            break;
        /* layer-1 plaintext padding: NUL bytes to the nearest multiple of 10k
         * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:41-42) */
        if (l1_cipher.len == 0 || l1_cipher.len % TM_HS_L1_PAD_MULTIPLE != 0)
            break; /* fail closed; no environment switches in the library
                    * (tools/diag README policy - diagnostics come via
                    * parameters, 2026-12-11 cleanup) */
        l1_content = l1_cipher.len;
        while (l1_content && l1_cipher.bytes[l1_content - 1] == 0)
            l1_content--;
        /* the layer-2 ciphertext sits in an "encrypted" MESSAGE Object inside
         * the layer-1 plaintext (hsdesc-encrypt.md:124-130); the fake
         * desc-auth / auth-client lines are ignored with restricted discovery
         * off (hsdesc-encrypt.md:60-61,163-182) */
        {
            const uint8_t * line_end = NULL;
            const uint8_t * enc_line =
                find_line(l1_cipher.bytes, l1_content, "encrypted", &line_end);
            if (!enc_line)
                break;
            if (pem_block(l1_cipher.bytes, l1_content, "MESSAGE", line_end,
                          &raw, &rawlen))
                break;
        }
        if (tm_b64_dec((const char *) raw, rawlen, &l2_cipher))
            break;
        /* layer 2: SECRET_DATA = blinded-public-key | descriptor_cookie with
         * STRING_CONSTANT = "hsdir-encrypted-data"; the cookie is left blank
         * when restricted discovery is off (hsdesc-encrypt.md:205-209) */
        if (tm_hs_envelope_open(l2_cipher.bytes, l2_cipher.len, blinded, 32,
                                subcred, desc->revision_counter,
                                TM_HS_L2_STRCONST, &l2_plain))
            break;
        if (tm_hs_desc_parse_inner(l2_plain.bytes, l2_plain.len, out))
            break;
        if (!out->n_intro)
            break; /* a service reachable by nobody is a failure */
        out->plain     = l2_plain.bytes; /* ownership moves to the service */
        out->plain_len = l2_plain.len;
        tm_buf_init(&l2_plain);
        rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&b64);
    tm_buf_free(&l1_cipher);
    tm_buf_free(&l2_cipher);
    tm_buf_free(&l2_plain);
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

/** @brief Append one hs-ntor tweak to a preimage under construction: the
 * PROTOID followed by the tweak suffix.
 * @param scratch The preimage (in/out: PROTOID and suffix are appended).
 * @param suffix The tweak label, such as :hs_key_extract (in;
 *               NUL-terminated, its NUL is not appended). */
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
tm_hs_ntor_client_create_x (tm_hs_ntor_client * ncstate,
                            const uint8_t xpriv[32], const uint8_t B[32],
                            const uint8_t   auth_key[32],
                            const uint8_t   subcred[32],
                            const uint8_t * plain_text, size_t plain_text_len,
                            tm_buf * body_out)
{
    /* x,X = KEYGEN()
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:685-688) */
    uint8_t              basep[32];
    uint8_t              ss_bx[32], keys[HS_NTOR_HSKEYS_LEN], mac_value[32];
    tm_buf               isi;
    int                  rc = TM_HS_ERR, bail = 0;
    static const uint8_t zero_iv[16] = {0};
    memset(ncstate, 0, sizeof *ncstate);
    memset(basep, 0, sizeof basep);
    basep[0] = 9; /* the curve25519 base point
                     (tor-spec/create-created-cells.md#ntor:221) */
    if (xpriv)
    {
        memcpy(ncstate->x, xpriv, 32);
        if (tm_x25519_scalarmult(ncstate->X, ncstate->x, basep))
            return TM_HS_ERR;
    }
    else
    {
        if (tm_x25519_keygen(ncstate->x, ncstate->X))
            return TM_HS_ERR;
    }
    memcpy(ncstate->B, B, 32);
    memcpy(ncstate->auth_key, auth_key, 32);
    memcpy(ncstate->subcred, subcred, 32);
    if (plain_text_len && !plain_text)
        return TM_HS_ERR;
    /* intro_secret_hs_input = EXP(B,x) | AUTH_KEY | X | B | PROTOID
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:692) */
    if (tm_x25519_scalarmult(ss_bx, ncstate->x, B))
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
    tm_buf_put(&isi, ncstate->auth_key, 32);
    tm_buf_put(&isi, ncstate->X, 32);
    tm_buf_put(&isi, ncstate->B, 32);
    tm_buf_put(&isi, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
    do
    {
        {
            tm_buf kdf_preimage;
            tm_buf_init(&kdf_preimage);
            tm_buf_put(&kdf_preimage, isi.bytes, isi.len);
            tweak(&kdf_preimage, ":hs_key_extract"); /* t_hsenc (:677) */
            tweak(&kdf_preimage,
                  ":hs_key_expand"); /* info: m_hsexpand (:693) */
            tm_buf_put(&kdf_preimage, ncstate->subcred,
                       32); /* info: N_hs_subcred (:693) */
            /* hs_keys = SHAKE256_KDF(..., S_KEY_LEN+MAC_LEN) (:694-696) */
            if (shake_kdf(kdf_preimage.bytes, kdf_preimage.len, keys,
                          sizeof keys))
            {
                tm_buf_free(&kdf_preimage);
                break;
            }
            tm_buf_free(&kdf_preimage);
        }
        memcpy(ncstate->enc_key, keys, 32);
        memcpy(ncstate->mac_key, keys + 32, 32);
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
        if (tm_buf_put(body_out, ncstate->auth_key, 32))
            break;
        if (tm_buf_putc(body_out, 0))
            break;
        if (tm_buf_put(body_out, ncstate->X, 32))
            break; /* CLIENT_PK (:700,731) */
        /* ENCRYPTED_DATA = STREAM(ENC_KEY) XOR plaintext
         * (docs/torspec/spec/rend-spec/introduction-protocol.md:729-730; STREAM
         * is AES-256-CTR, overview.md:117; the G.1 vector pins the initial
         * counter to zero: test-vectors.md:60-74) */
        {
            size_t before = body_out->len;
            if (tm_buf_reserve(body_out, plain_text_len ? plain_text_len : 1))
                break;
            if (tm_aes256_ctr_iv(ncstate->enc_key, zero_iv,
                                 body_out->bytes + before, plain_text,
                                 plain_text_len))
            {
                body_out->len = before;
                break;
            }
            body_out->len = before + plain_text_len;
        }
        /* MAC of all of the message from AUTH_KEY through the end of
         * ENCRYPTED_DATA with MAC_KEY (docs/torspec/spec/rend-spec/
         * introduction-protocol.md:731-732); the vector computes it over
         * H | X | C (test-vectors.md:61), i.e. everything the body holds so far
         */
        if (hs_mac(ncstate->mac_key, 32, body_out->bytes, body_out->len,
                   mac_value))
            break;
        if (tm_buf_put(body_out, mac_value, 32))
            break;
        rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&isi);
    return rc;
}

int
tm_hs_ntor_client_create (tm_hs_ntor_client * ncstate, const uint8_t B[32],
                          const uint8_t auth_key[32], const uint8_t subcred[32],
                          const uint8_t * plain_text, size_t plain_text_len,
                          tm_buf * body_out)
{
    return tm_hs_ntor_client_create_x(ncstate, NULL, B, auth_key, subcred,
                                      plain_text, plain_text_len, body_out);
}

int
tm_hs_ntor_client_finish (tm_hs_ntor_client * ncstate, const uint8_t * hs_info,
                          size_t hs_len)
{
    /* HANDSHAKE_INFO = SERVER_PK | AUTH
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:765-772); the
     * client reverses the service side at [JOIN_REND]
     * (rendezvous-protocol.md:73-88). */
    uint8_t        ss_yx[32], ss_bx[32], verify[32], auth[32];
    const uint8_t *Y, *AUTH;
    tm_buf         rsi;
    if (!ncstate || !hs_info || hs_len < 64)
        return TM_HS_ERR;
    Y    = hs_info;
    AUTH = hs_info + 32;
    if (tm_x25519_scalarmult(ss_yx, ncstate->x, Y))
        return TM_HS_ERR;
    if (tm_x25519_scalarmult(ss_bx, ncstate->x, ncstate->B))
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
    tm_buf_put(&rsi, ncstate->auth_key, 32);
    tm_buf_put(&rsi, ncstate->B, 32);
    tm_buf_put(&rsi, ncstate->X, 32);
    tm_buf_put(&rsi, Y, 32);
    tm_buf_put(&rsi, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
    /* NTOR_KEY_SEED = MAC(rend_secret_hs_input, t_hsenc)
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:80; the argument
     * order is MAC(k=...,m=...) per overview.md:131-132 and matches the
     * G.1 value: test-vectors.md:92-93) */
    {
        tm_buf tweak_data;
        tm_buf_init(&tweak_data);
        tweak(&tweak_data, ":hs_key_extract");
        if (hs_mac(rsi.bytes, rsi.len, tweak_data.bytes, tweak_data.len,
                   ncstate->seed))
        {
            tm_buf_free(&tweak_data);
            tm_buf_free(&rsi);
            return TM_HS_ERR;
        }
        tm_buf_free(&tweak_data);
    }
    {
        tm_buf tweak_data;
        tm_buf_init(&tweak_data);
        tweak(&tweak_data, ":hs_verify"); /* verify (:678, :81) */
        if (hs_mac(rsi.bytes, rsi.len, tweak_data.bytes, tweak_data.len,
                   verify))
        {
            tm_buf_free(&tweak_data);
            tm_buf_free(&rsi);
            return TM_HS_ERR;
        }
        tm_buf_free(&tweak_data);
    }
    tm_buf_free(&rsi);
    /* auth_input = verify | AUTH_KEY | B | Y | X | PROTOID | "Server"
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:82) */
    {
        tm_buf ai, tweak_data;
        tm_buf_init(&ai);
        tm_buf_put(&ai, verify, 32);
        tm_buf_put(&ai, ncstate->auth_key, 32);
        tm_buf_put(&ai, ncstate->B, 32);
        tm_buf_put(&ai, Y, 32);
        tm_buf_put(&ai, ncstate->X, 32);
        tm_buf_put(&ai, TM_HS_NTOR_PROTOID, sizeof TM_HS_NTOR_PROTOID - 1);
        tm_buf_put(&ai, "Server", 6);
        tm_buf_init(&tweak_data);
        tweak(&tweak_data, ":hs_mac"); /* AUTH_INPUT_MAC (:83, :86-87) */
        if (hs_mac(ai.bytes, ai.len, tweak_data.bytes, tweak_data.len, auth))
        {
            tm_buf_free(&tweak_data);
            tm_buf_free(&ai);
            return TM_HS_ERR;
        }
        tm_buf_free(&tweak_data);
        tm_buf_free(&ai);
    }
    if (!tm_memeq(auth, AUTH, 32))
        return TM_HS_ERR; /* (:86-87) */
    return TM_HS_OK;
}

int
tm_hs_ntor_client_expand (const tm_hs_ntor_client * ncstate,
                          uint8_t                   out128[128])
{
    /* K = KDF(NTOR_KEY_SEED | m_hsexpand, SHA3_256_LEN*2 + S_KEY_LEN*2) and
     * Df|Db|Kf|Kb in order (docs/torspec/spec/rend-spec/
     * rendezvous-protocol.md:100-108) */
    tm_buf scratch;
    int    rc;
    tm_buf_init(&scratch);
    tm_buf_put(&scratch, ncstate->seed, 32);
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
    uint8_t xor_scratch[TOR_CELL_BODY_LEN], dig[32];
    int     ok;
    if (!clone)
        return -1;
    if (tm_aes_ctr_crypt(e2e->kb, body509, TOR_CELL_BODY_LEN, body509))
    {
        tm_md_free(clone);
        return -1;
    }
    memcpy(xor_scratch, body509, TOR_CELL_BODY_LEN);
    memset(xor_scratch + TOR_RELAY_DIG_OFF, 0, 4);
    ok = tm_md_update(clone, xor_scratch, TOR_CELL_BODY_LEN) == 0 &&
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
