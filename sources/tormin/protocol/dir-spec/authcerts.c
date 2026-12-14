/* tormin - authority key certificates: the directory-authority table and
 * fetch/merge of /tor/keys/all across partial authority views into the
 * quorum key set used by consensus verification.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/dir-spec/creating-key-certificates.md
 *   docs/torspec/spec/dir-spec/general-use-http-urls.md
 * Decision: docs/decisions/ADR-005-keys-all-union.md.
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "authcerts.h"
#include "bootstrap.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"
#include "dirhttp.h"

/* Directory authority list V3 (source: tor 0.4.9.17 auth_dirs.inc,
 * generated 2026-11-13). Refresh alongside tor releases.
 * Same-list rule: docs/torspec/spec/dir-spec/client-operation.md */
const tm_authority tm_authorities[] = {
    {"tor26", "217.196.147.77", 80, {0x2F, 0x3D, 0xF9, 0xCA, 0x0E, 0x5D, 0x36,
                                     0xF2, 0x68, 0x5A, 0x2D, 0xA6, 0x71, 0x84,
                                     0xEB, 0x8D, 0xCB, 0x8C, 0xBA, 0x8C}},
    {"dizum", "45.66.35.11", 80, {0xE8, 0xA9, 0xC4, 0x5E, 0xDE, 0x6D, 0x71,
                                  0x12, 0x94, 0xFA, 0xDF, 0x8E, 0x79, 0x51,
                                  0xF4, 0xDE, 0x6C, 0xA5, 0x6B, 0x58}},
    {"gabelmoo", "131.188.40.189", 80, {0xED, 0x03, 0xBB, 0x61, 0x6E,
                                        0xB2, 0xF6, 0x0B, 0xEC, 0x80,
                                        0x15, 0x11, 0x14, 0xBB, 0x25,
                                        0xCE, 0xF5, 0x15, 0xB2, 0x26}},
    {"dannenberg", "193.23.244.244", 80, {0x02, 0x32, 0xAF, 0x90, 0x1C,
                                          0x31, 0xA0, 0x4E, 0xE9, 0x84,
                                          0x85, 0x95, 0xAF, 0x9B, 0xB7,
                                          0x62, 0x0D, 0x4C, 0x5B, 0x2E}},
    {"maatuska", "91.223.231.13", 443, {0x49, 0x01, 0x5F, 0x78, 0x74,
                                        0x33, 0x10, 0x35, 0x80, 0xE3,
                                        0xB6, 0x6A, 0x17, 0x07, 0xA0,
                                        0x0E, 0x60, 0xF2, 0xD1, 0x5B}},
    {"longclaw", "199.58.81.140", 80, {0x23, 0xD1, 0x5D, 0x96, 0x5B, 0xC3, 0x51,
                                       0x14, 0x46, 0x73, 0x63, 0xC1, 0x65, 0xC4,
                                       0xF7, 0x24, 0xB6, 0x4B, 0x4F, 0x66}},
    {"faravahar", "216.218.219.41", 80, {0x70, 0x84, 0x9B, 0x86, 0x8D,
                                         0x60, 0x6B, 0xAE, 0xCF, 0xB6,
                                         0x12, 0x8C, 0x5E, 0x3D, 0x78,
                                         0x20, 0x29, 0xAA, 0x39, 0x4F}},
    {"moria1", "128.31.0.39", 9231, {0xF5, 0x33, 0xC8, 0x1C, 0xEF, 0x0B, 0xC0,
                                     0x26, 0x78, 0x57, 0xC9, 0x9B, 0x2F, 0x47,
                                     0x1A, 0xDF, 0x24, 0x9F, 0xA2, 0x32}},
};
const int tm_n_authorities =
    (int) (sizeof tm_authorities / sizeof tm_authorities[0]);

void
tm_authkeys_init (tm_authkeys * auth)
{
    memset(auth, 0, sizeof *auth);
}
void
tm_authkeys_free (tm_authkeys * auth)
{
    for (int i = 0; i < auth->n; i++)
    {
        tm_buf_free(&auth->keys[i].id_der);
        tm_buf_free(&auth->keys[i].sign_der);
    }
    memset(auth, 0, sizeof *auth);
}

/* extract a PEM-like object: base64-decode from pos (after the BEGIN
 * header) until the END line. pos in/out walk, end in: buffer bound,
 * end_marker unused, out out: appended bytes. Returns the position
 * after the block.
 * netdoc Objects: docs/torspec/spec/dir-spec/netdoc.md */
static const char *
get_object (const char * pos, const char * end, const char * end_marker,
            tm_buf * out)
{
    (void) end_marker;
    while (pos < end)
    {
        size_t llen = tm_line_len(pos, end);
        if (llen >= 8 && !strncmp(pos, TOR_PEM_END, 8))
        {
            pos += llen + 1;
            break;
        }
        tm_b64_dec(pos, llen, out);
        pos += llen + 1;
    }
    return pos;
}

/* parse a /tor/keys/all document; full contract in authcerts.h */
int
tm_authkeys_parse (tm_authkeys * auth, const char * doc, size_t len)
{
    const char *pos = doc, *end = doc + len;
    while (pos < end)
    {
        size_t llen = tm_line_len(pos, end);
        if (!strncmp(pos, TOR_ND_KEY_CERT_VERSION, 24))
        {
            if (auth->n >= 24)
                return -1;
            tm_authkey * k = &auth->keys[auth->n];
            tm_buf_init(&k->id_der);
            tm_buf_init(&k->sign_der);
            const char * cert_start = pos;
            /* fields up to dir-key-certification */
            const char * cp   = pos;
            int          done = 0;
            while (cp < end && !done)
            {
                size_t cl = tm_line_len(cp, end);
                if (cl >= 11 && !strncmp(cp, "fingerprint", 11))
                {
                    char         hx[48] = {0};
                    const char * sp     = cp + 11;
                    while (sp < cp + cl && (*sp == ' ' || *sp == '\t'))
                        sp++;
                    size_t hl = 0;
                    while (sp < cp + cl && hl < 46 && *sp != '\r' &&
                           *sp != '\n' && *sp != ' ')
                        hx[hl++] = *sp++;
                    if (tm_hex_dec(hx, hl, k->fingerprint, 20) != 20)
                    {
                        tm_buf_free(&k->id_der);
                        tm_buf_free(&k->sign_der);
                        return -1;
                    }
                }
                else if (cl >= 14 && !strncmp(cp, "dir-identity-key", 14))
                {
                    cp += cl + 1;
                    cp = get_object(cp, end, 0, &k->id_der);
                    continue;
                }
                else if (cl >= 13 && !strncmp(cp, "dir-signing-key", 13))
                {
                    cp += cl + 1;
                    cp = get_object(cp, end, 0, &k->sign_der);
                    continue;
                }
                else if (cl >= 21 && !strncmp(cp, TOR_ND_KEY_CERTIFICATION, 21))
                {
                    /* signature by the identity key over the document from its
                       start through the NL after "dir-key-certification"
                       (docs/torspec/spec/dir-spec/netdoc.md#signing) */
                    size_t prefix =
                        (size_t) ((cp + 21) - cert_start) + 1; /* +NL */
                    const char * op = cp + cl + 1;
                    tm_buf       sig;
                    tm_buf_init(&sig);
                    op = get_object(op, end, 0, &sig);
                    if (!sig.len || !k->id_der.len)
                    {
                        tm_buf_free(&sig);
                        tm_buf_free(&k->id_der);
                        tm_buf_free(&k->sign_der);
                        return -1;
                    }
                    int rc = tm_rsa_p1_sha1_verify(k->id_der.bytes,
                                                   k->id_der.len, cert_start,
                                                   prefix, sig.bytes, sig.len);
                    tm_buf_free(&sig);
                    if (rc)
                    {
                        tm_buf_free(&k->id_der);
                        tm_buf_free(&k->sign_der);
                        return -1;
                    }
                    done = 1;
                    cp   = op;
                    break;
                }
                cp += cl + 1;
            }
            if (!done)
            {
                /* the certificate ran out before dir-key-certification:
                 * an UNcertified key document must fail the whole parse,
                 * never be counted (netdoc.md#signing; ADR-015 fail-closed
                 * family; bug hunt of the 2026-12-11 params pass) */
                tm_buf_free(&k->id_der);
                tm_buf_free(&k->sign_der);
                return -1;
            }
            tm_sha1(k->id_der.bytes, k->id_der.len, k->id_digest);
            tm_sha1(k->sign_der.bytes, k->sign_der.len, k->sign_digest);
            /* expires */
            auth->n++;
            pos = cp;
            continue;
        }
        pos += llen + 1;
    }
    return 0;
}

int
tm_authkeys_find (const tm_authkeys * auth, const uint8_t fp[20])
{
    for (int i = 0; i < auth->n; i++)
        if (!memcmp(auth->keys[i].fingerprint, fp, 20))
            return i;
    return -1;
}

int
tm_authkeys_merge (tm_authkeys * auth, const tm_authkeys * src)
{
    for (int i = 0; i < src->n && auth->n < 24; i++)
    {
        if (tm_authkeys_find(auth, src->keys[i].fingerprint) >= 0)
            continue;
        tm_authkey * k = &auth->keys[auth->n++];
        memcpy(k->fingerprint, src->keys[i].fingerprint, 20);
        memcpy(k->id_digest, src->keys[i].id_digest, 20);
        memcpy(k->sign_digest, src->keys[i].sign_digest, 20);
        k->published = src->keys[i].published;
        k->expires   = src->keys[i].expires;
        tm_buf_init(&k->id_der);
        tm_buf_init(&k->sign_der);
        tm_buf_put(&k->id_der, src->keys[i].id_der.bytes,
                   src->keys[i].id_der.len);
        tm_buf_put(&k->sign_der, src->keys[i].sign_der.bytes,
                   src->keys[i].sign_der.len);
    }
    return auth->n;
}

int
tm_authkeys_fetch (tm_authkeys * auth)
{
    int            novr;
    const tm_dir * ovr = tm_dir_get_overrides(&novr);
    if (novr)
    {
        for (int i = 0; i < novr; i++)
        {
            tm_buf body;
            tm_buf_init(&body);
            int status = 0;
            if (tm_http_get(ovr[i].ip, ovr[i].port, TOR_DIR_KEYS_ALL, &body,
                            &status, DIRECT_FETCH_MS) == 0)
            {
                tm_authkeys_free(auth);
                /* fresh state; frees any prior content */
                if (tm_authkeys_parse(auth, (char *) body.bytes, body.len) ==
                        0 &&
                    auth->n >= 1)
                {
                    tm_buf_free(&body);
                    return 0;
                }
            }
            tm_buf_free(&body);
        }
        return -1;
    }
    /* authorities serve partial views of the key cache: UNION until quorum
     * docs/torspec/spec/dir-spec/general-use-http-urls.md */
    tm_authkeys_free(auth);
    for (int ai = 0; ai < tm_n_authorities && auth->n < tm_n_authorities; ai++)
    {
        tm_buf body;
        tm_buf_init(&body);
        int  status = 0;
        char nm[32];
        snprintf(nm, sizeof nm, TOR_DOC_KEYSALL_FMT, ai);
        if (tm_http_get(tm_authorities[ai].ip, tm_authorities[ai].dirport,
                        TOR_DIR_KEYS_ALL, &body, &status, KEYS_FETCH_MS) == 0 &&
            status == 200)
        {
            tm_cache_put(nm, body.bytes, body.len);
            tm_authkeys fresh;
            tm_authkeys_init(&fresh);
            if (tm_authkeys_parse(&fresh, (char *) body.bytes, body.len) == 0)
                tm_authkeys_merge(auth, &fresh);
            tm_authkeys_free(&fresh);
        }
        tm_buf_free(&body);
    }
    int need = tm_n_authorities / 2 + 1; /* majority: more than half
                                          * (computing-consensus.md:7) */
    return auth->n >= need ? 0 : -1;
}
