/**
 * @file
 * @brief Authority key certificates: the built-in directory-authority table and
 * the union of the partial /tor/keys/all views that yields the quorum key set
 * consensus verification trusts.
 * Terminology: netdoc (Tor's line-oriented document format), V3 (directory
 * protocol version 3), RSA (Rivest-Shamir-Adleman), and SHA1 (Secure Hash
 * Algorithm 1) are used below. Key-union policy:
 * docs/decisions/ADR-005-keys-all-union.md.
 * @par Spec
 * - docs/torspec/spec/dir-spec/creating-key-certificates.md: certificate
 *   grammar and signing.
 * - docs/torspec/spec/dir-spec/general-use-http-urls.md: the /tor/keys/all
 *   form.
 * @par Invariants
 * The only file-scope state is the read-only table tm_authorities and its
 * count tm_n_authorities: both are initialisers, never written at run time,
 * so any thread may read them at any point. All mutable state in this file is
 * the caller-owned tm_authkeys set - tm_authkeys_init and tm_authkeys_free
 * clear it, tm_authkeys_parse and tm_authkeys_merge extend it, and
 * tm_authkeys_fetch clears it through tm_authkeys_free on the production
 * path and after a successful override HTTP request. The override pair read at
 * the head of tm_authkeys_fetch is not synchronized; with no override
 * installed, the built-in table is used.
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "authcerts.h"
#include "cache.h"
#include "dirhttp.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"

/**
 * @brief The eight built-in V3 directory-authority endpoints and identity
 * fingerprints.
 * Source: Tor 0.4.9.17 auth_dirs.inc. The list follows
 * docs/torspec/spec/dir-spec/client-operation.md#download-ns.
 */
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

/**
 * @brief Row count of tm_authorities; also the basis of the majority a
 * fetched key set must reach to be usable.
 */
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

/**
 * @brief Decode one netdoc Object: base64-decode each line from pos and append
 * the bytes to out until an END armor prefix is reached.
 * @param pos First line after the BEGIN armor (in; the updated position is
 *            returned, not written through pos).
 * @param end End of the document buffer (in).
 * @param end_marker Reserved and unused: the END line is recognised by the
 *                   armor prefix instead (in; never read).
 * @param out Buffer the decoded bytes are appended to (in/out; caller owns
 *            init and free).
 * @return Pointer just past the END line, or past the last line when no END
 *         was found. A final line without LF advances to end + 1. Missing END
 *         and base64 decode errors are not reported by this function; callers
 *         must validate the decoded bytes before trusting them.
 */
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
            pos = tm_line_next(pos, end, &llen);
            break;
        }
        tm_b64_dec(pos, llen, out);
        pos = tm_line_next(pos, end, &llen);
    }
    return pos;
}

static void
authkeys_key_free (tm_authkey * key)
{
    tm_buf_free(&key->id_der);
    tm_buf_free(&key->sign_der);
    tm_secure_zero(key, sizeof *key);
}

static int
parse_cert_datetime (const char * text, size_t len)
{
    uint64_t year, month, day, hour, minute, sec;
    if (len < 19 || text[4] != '-' || text[7] != '-' || text[10] != ' ' ||
        text[13] != ':' || text[16] != ':')
        return -1;
    if (tm_parse_num(text, 4, 0, 9999, &year) ||
        tm_parse_num(text + 5, 2, 1, 12, &month) ||
        tm_parse_num(text + 8, 2, 1, 31, &day) ||
        tm_parse_num(text + 11, 2, 0, 23, &hour) ||
        tm_parse_num(text + 14, 2, 0, 59, &minute) ||
        tm_parse_num(text + 17, 2, 0, 60, &sec))
        return -1;
    return 0;
}

int
tm_authkeys_parse (tm_authkeys * auth, const char * doc, size_t len)
{
    const char *pos = doc, *end = doc + len;
    int         saw_version = 0;
    while (pos < end)
    {
        size_t llen = tm_line_len(pos, end);
        if (llen >= sizeof TOR_ND_KEY_CERT_VERSION &&
            !strncmp(pos, TOR_ND_KEY_CERT_VERSION,
                     sizeof TOR_ND_KEY_CERT_VERSION - 1) &&
            pos[sizeof TOR_ND_KEY_CERT_VERSION - 1] == ' ')
        {
            uint64_t version;
            size_t   prefix_len = sizeof TOR_ND_KEY_CERT_VERSION - 1;
            if (saw_version ||
                tm_parse_num(pos + prefix_len + 1, llen - prefix_len - 1, 3, 3,
                             &version))
                return -1;
            saw_version = 1;
            if (auth->n >= 24)
                return -1;
            tm_authkey * key = &auth->keys[auth->n];
            tm_buf_init(&key->id_der);
            tm_buf_init(&key->sign_der);
            const char * cert_start = pos;
            /* fields up to dir-key-certification */
            const char * cursor  = pos;
            int          done    = 0;
            int have_fingerprint = 0, have_published = 0, have_expires = 0;
            int have_id = 0, have_sign = 0, have_cross = 0;
            while (cursor < end && !done)
            {
                size_t line_len = tm_line_len(cursor, end);
                if (line_len >= 11 && !strncmp(cursor, "fingerprint", 11))
                {
                    if (have_fingerprint)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    char         hex[48] = {0};
                    const char * scan    = cursor + 11;
                    while (scan < cursor + line_len &&
                           (*scan == ' ' || *scan == '\t'))
                        scan++;
                    size_t hex_len = 0;
                    while (scan < cursor + line_len && hex_len < 46 &&
                           *scan != '\r' && *scan != '\n' && *scan != ' ')
                        hex[hex_len++] = *scan++;
                    if (tm_hex_dec(hex, hex_len, key->fingerprint, 20) != 20)
                    {
                        tm_buf_free(&key->id_der);
                        tm_buf_free(&key->sign_der);
                        return -1;
                    }
                    have_fingerprint = 1;
                }
                else if (line_len >= sizeof "dir-key-published" &&
                         !strncmp(cursor, "dir-key-published",
                                  sizeof "dir-key-published" - 1) &&
                         cursor[sizeof "dir-key-published" - 1] == ' ')
                {
                    if (have_published)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    if (parse_cert_datetime(cursor + sizeof "dir-key-published",
                                            line_len -
                                                sizeof "dir-key-published"))
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    have_published = 1;
                }
                else if (line_len >= sizeof "dir-key-expires" &&
                         !strncmp(cursor, "dir-key-expires",
                                  sizeof "dir-key-expires" - 1) &&
                         cursor[sizeof "dir-key-expires" - 1] == ' ')
                {
                    if (have_expires)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    if (parse_cert_datetime(cursor + sizeof "dir-key-expires",
                                            line_len -
                                                sizeof "dir-key-expires"))
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    have_expires = 1;
                }
                else if (line_len >= 14 &&
                         !strncmp(cursor, "dir-identity-key", 14))
                {
                    if (have_id)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    cursor = tm_line_next(cursor, end, &line_len);
                    cursor = get_object(cursor, end, 0, &key->id_der);
                    if (!key->id_der.len)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    have_id = 1;
                    continue;
                }
                else if (line_len >= 13 &&
                         !strncmp(cursor, "dir-signing-key", 13))
                {
                    if (have_sign)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    cursor = tm_line_next(cursor, end, &line_len);
                    cursor = get_object(cursor, end, 0, &key->sign_der);
                    if (!key->sign_der.len)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    have_sign = 1;
                    continue;
                }
                else if (line_len >= sizeof "dir-key-crosscert" - 1 &&
                         !strncmp(cursor, "dir-key-crosscert",
                                  sizeof "dir-key-crosscert" - 1) &&
                         (line_len == sizeof "dir-key-crosscert" - 1 ||
                          cursor[sizeof "dir-key-crosscert" - 1] == ' '))
                {
                    if (have_cross)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    const char * obj_pos = tm_line_next(cursor, end, &line_len);
                    tm_buf       sig;
                    tm_buf_init(&sig);
                    obj_pos = get_object(obj_pos, end, 0, &sig);
                    if (!sig.len || !key->id_der.len || !key->sign_der.len)
                    {
                        tm_buf_free(&sig);
                        authkeys_key_free(key);
                        return -1;
                    }
                    int rc = tm_rsa_p1_sha1_verify(
                        key->sign_der.bytes, key->sign_der.len,
                        key->id_der.bytes, key->id_der.len, sig.bytes, sig.len);
                    tm_buf_free(&sig);
                    if (rc)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    have_cross = 1;
                    cursor     = obj_pos;
                    continue;
                }
                else if (line_len >= 21 &&
                         !strncmp(cursor, TOR_ND_KEY_CERTIFICATION, 21))
                {
                    if (done)
                    {
                        authkeys_key_free(key);
                        return -1;
                    }
                    /* The prefix ends one byte after the keyword; nonempty
                     * arguments are excluded (see tm_authkeys_parse()). */
                    size_t prefix =
                        (size_t) ((cursor + 21) - cert_start) + 1; /* +NL */
                    const char * obj_pos = tm_line_next(cursor, end, &line_len);
                    tm_buf       sig;
                    tm_buf_init(&sig);
                    obj_pos = get_object(obj_pos, end, 0, &sig);
                    if (!sig.len || !key->id_der.len || !key->sign_der.len)
                    {
                        tm_buf_free(&sig);
                        tm_buf_free(&key->id_der);
                        tm_buf_free(&key->sign_der);
                        return -1;
                    }
                    int rc = tm_rsa_p1_sha1_verify(key->id_der.bytes,
                                                   key->id_der.len, cert_start,
                                                   prefix, sig.bytes, sig.len);
                    tm_buf_free(&sig);
                    if (rc)
                    {
                        tm_buf_free(&key->id_der);
                        tm_buf_free(&key->sign_der);
                        return -1;
                    }
                    done   = 1;
                    cursor = obj_pos;
                    break;
                }
                cursor = tm_line_next(cursor, end, &line_len);
            }
            if (!done || !have_fingerprint || !have_published ||
                !have_expires || !have_id || !have_sign || !have_cross)
            {
                /* No certification: reject the parse rather than count an
                 * uncertified key (ADR-015). */
                authkeys_key_free(key);
                return -1;
            }
            uint8_t id_digest[TM_SHA1_LEN];
            if (tm_sha1(key->id_der.bytes, key->id_der.len, id_digest) ||
                !tm_memeq(id_digest, key->fingerprint, TM_SHA1_LEN))
            {
                authkeys_key_free(key);
                return -1;
            }
            memcpy(key->id_digest, id_digest, TM_SHA1_LEN);
            if (tm_sha1(key->sign_der.bytes, key->sign_der.len,
                        key->sign_digest))
            {
                authkeys_key_free(key);
                return -1;
            }
            /* published and expires were validated above */
            auth->n++;
            saw_version = 0;
            pos         = cursor;
            continue;
        }
        pos = tm_line_next(pos, end, &llen);
    }
    return 0;
}

int
tm_authkeys_find (const tm_authkeys * auth, const uint8_t identity[20])
{
    for (int i = 0; i < auth->n; i++)
        if (!memcmp(auth->keys[i].fingerprint, identity, 20))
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
        tm_authkey * key = &auth->keys[auth->n++];
        memcpy(key->fingerprint, src->keys[i].fingerprint, 20);
        memcpy(key->id_digest, src->keys[i].id_digest, 20);
        memcpy(key->sign_digest, src->keys[i].sign_digest, 20);
        key->published = src->keys[i].published;
        key->expires   = src->keys[i].expires;
        tm_buf_init(&key->id_der);
        tm_buf_init(&key->sign_der);
        tm_buf_put(&key->id_der, src->keys[i].id_der.bytes,
                   src->keys[i].id_der.len);
        tm_buf_put(&key->sign_der, src->keys[i].sign_der.bytes,
                   src->keys[i].sign_der.len);
    }
    return auth->n;
}

int
tm_authkeys_fetch (tm_authkeys * auth)
{
    int            n_overrides;
    const tm_dir * overrides = tm_dir_get_overrides(&n_overrides);
    if (n_overrides)
    {
        for (int i = 0; i < n_overrides; i++)
        {
            tm_buf body;
            tm_buf_init(&body);
            int status = 0;
            if (tm_http_get(overrides[i].ip, overrides[i].port,
                            TOR_DIR_KEYS_ALL, &body, &status,
                            DIRECT_FETCH_MS) == 0)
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
    /* authorities serve partial views of the key cache: UNION across the
     * authorities; the majority check is applied below
     * docs/torspec/spec/dir-spec/general-use-http-urls.md */
    tm_authkeys_free(auth);
    for (int auth_idx = 0;
         auth_idx < tm_n_authorities && auth->n < tm_n_authorities; auth_idx++)
    {
        tm_buf body;
        tm_buf_init(&body);
        int  status = 0;
        char name[32];
        snprintf(name, sizeof name, TOR_DOC_KEYSALL_FMT, auth_idx);
        if (tm_http_get(tm_authorities[auth_idx].ip,
                        tm_authorities[auth_idx].dirport, TOR_DIR_KEYS_ALL,
                        &body, &status, KEYS_FETCH_MS) == 0 &&
            status == 200)
        {
            tm_cache_put(name, body.bytes, body.len);
            tm_authkeys fresh;
            tm_authkeys_init(&fresh);
            if (tm_authkeys_parse(&fresh, (char *) body.bytes, body.len) == 0)
                tm_authkeys_merge(auth, &fresh);
            tm_authkeys_free(&fresh);
        }
        tm_buf_free(&body);
    }
    /* majority = more than half:
     * docs/torspec/spec/dir-spec/computing-consensus.md */
    int need = tm_n_authorities / 2 + 1;
    return auth->n >= need ? 0 : -1;
}
