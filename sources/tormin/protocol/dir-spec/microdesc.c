/* tormin - microdescriptors: parse of the md netdoc and batched
 * /tor/micro/d/ fetches - ascending digests, concatenated responses
 * split on the onion-key invariant, per-document SHA-256 check.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/dir-spec/computing-microdescriptors.md
 * Decision: docs/decisions/ADR-008-md-batching.md (amended 2026-12-09).
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "microdesc.h"
#include "dirhttp.h"
#include "authcerts.h"
#include "bootstrap.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"

void
tm_microdesc_free (tm_microdesc * md)
{
    tm_policy_free(&md->pol);
    free(md->accept);
    free(md->reject);
    free(md->raw); /* owned: allocated by the fetch paths */
    memset(md, 0, sizeof *md);
}

int
tm_microdesc_parse (tm_microdesc * md, const char * doc, size_t len)
{
    memset(md, 0, sizeof *md);
    md->raw         = (char *) doc;
    md->raw_len     = len;
    const char *pos = doc, *end = doc + len;
    while (pos < end)
    {
        size_t ll = tm_line_len(pos, end);
        if (ll >= 17 && !strncmp(pos, TOR_MD_NTOR_ONION_KEY, 15))
        {
            /* the ntor onion key: 32 bytes (computing-microdescriptors.md) */
            if (tm_b64_exact(pos + 15, ll - 15, md->ntor_onion, 32) == 0)
                md->has_ntor = 1;
        }
        else if (ll >= 13 && !strncmp(pos, TOR_MD_ID_ED25519, 11))
        {
            if (tm_b64_exact(pos + 11, ll - 11, md->ed_pub, 32) == 0)
                md->has_ed = 1;
        }
        else if (ll >= 12 && !strncmp(pos, TOR_MD_ID_RSA1024, 11))
        {
            if (tm_b64_exact(pos + 11, ll - 11, md->rsa_id_digest, 20) == 0)
                md->has_rsa_digest = 1;
        }
        else if (ll >= 9 && !strncmp(pos, TOR_MD_P_ACCEPT, 9))
        {
            tm_policy_add(&md->pol, 1, pos + 9); /* full-engine view
                                                  * (policy.h) */
            tm_port_range * prs;
            size_t          np;
            if (!tm_parse_portlist(pos + 9, &prs, &np))
            {
                if (np)
                {
                    tm_port_range * tmp = tm_realloc(
                        md->accept, (md->n_accept + np) * sizeof *md->accept);
                    if (!tmp)
                    {
                        free(prs);
                        return -1; /* OOM: dropping the policy line is fail-open
                                    */
                    }
                    md->accept = tmp;
                    memcpy(md->accept + md->n_accept, prs, np * sizeof *prs);
                    md->n_accept += np;
                }
                free(prs);
            }
        }
        else if (ll >= 9 && !strncmp(pos, TOR_MD_P_REJECT, 9))
        {
            if (tm_policy_add(&md->pol, 0, pos + 9))
                md->pol.n = 0, md->pol.saw_any = 1,
                md->pol.mode = 0; /* fail closed */
            tm_port_range * prs;
            size_t          np;
            if (!tm_parse_portlist(pos + 9, &prs, &np))
            {
                if (np)
                {
                    tm_port_range * tmp = tm_realloc(
                        md->reject, (md->n_reject + np) * sizeof *md->reject);
                    if (!tmp)
                    {
                        free(prs);
                        return -1; /* OOM: dropping the policy line is fail-open
                                    */
                    }
                    md->reject = tmp;
                    memcpy(md->reject + md->n_reject, prs, np * sizeof *prs);
                    md->n_reject += np;
                }
                free(prs);
            }
        }
        pos += ll + 1;
    }
    return 0;
}

/* URL for a digest list: /tor/micro/d/<B1>-<B2>... where Bn is the
   digest in unpadded base64
   (docs/torspec/spec/dir-spec/general-use-http-urls.md). digests in:
   n rows to encode; url out: NUL-terminated, at most cap bytes. */
static void
build_url (const uint8_t (*digests)[32], int n, char * url, size_t cap)
{
    size_t used = snprintf(url, cap, TOR_DIR_MICRO_PREFIX);
    for (int i = 0; i < n && used + 46 < cap; i++)
    {
        if (i)
            url[used++] = '-';
        char * b64 = tm_b64_enc(digests[i], 32);
        size_t bl  = strlen(b64);
        while (bl && b64[bl - 1] == '=')
            bl--; /* 43 chars per SHA-256 digest */
        memcpy(url + used, b64, bl);
        used += bl;
        free(b64);
    }
    url[used] = 0;
}

/* One microdescriptor out of the on-disk cache. md out: filled on a
 * verified hit; want in: the wanted 32-byte digest (caller keeps it).
 * ADR-008 cache rule
 * (docs/decisions/ADR-008-md-batching.md, amended 2026-12-09: per-document
 * digest rules): the cached document is trusted only when SHA-256 over its
 * bytes normalized to exactly one trailing '\n' equals the wanted digest -
 * the same normalization applied to fetched documents below. On a hit, dup
 * becomes md->raw (owned). Returns 1 on a verified hit, 0 on a miss. */
static int
md_from_cache (tm_microdesc * md, const uint8_t want[32])
{
    char * hx = tm_hex_enc(want, 32);
    char   nmf[80];
    snprintf(nmf, sizeof nmf, TOR_DOC_MD_FMT, hx);
    free(hx);
    tm_buf doc;
    tm_buf_init(&doc);
    int found = 0;
    if (tm_cache_get(nmf, &doc) == 0 && doc.len >= 9)
    {
        char * dup = tm_malloc(doc.len + 2);
        memcpy(dup, doc.bytes, doc.len);
        dup[doc.len] = 0;
        size_t dl    = doc.len;
        while (dl && dup[dl - 1] == '\n')
            dl--;
        dup[dl]     = '\n';
        dup[dl + 1] = 0;
        dl++;
        uint8_t dig[32];
        tm_sha256(dup, dl, dig);
        if (!memcmp(dig, want, 32))
        {
            tm_microdesc_parse(md, dup, dl); /* dup becomes md->raw */
            found = 1;
        }
        else
            free(dup);
    }
    tm_buf_free(&doc);
    return found;
}

/* ADR-008 (docs/decisions/ADR-008-md-batching.md, amended 2026-12-09):
 * digests go out sorted ascending by raw value. The microdesc URL section
 * (docs/torspec/spec/dir-spec/general-use-http-urls.md) constrains no
 * order - servers accept any - and matching is by digest (see the
 * amendment): the fetch path matches every returned document by its own
 * digest, so the sort is for canonical, retry-stable URLs, not a server
 * requirement. */
static void
md_sort_digests (uint8_t (*bd)[32], int n)
{
    for (int a1 = 1; a1 < n; a1++)
    {
        uint8_t tmp[32];
        memcpy(tmp, bd[a1], 32);
        int b1 = a1 - 1;
        while (b1 >= 0 && memcmp(bd[b1], tmp, 32) > 0)
        {
            memcpy(bd[b1 + 1], bd[b1], 32);
            b1--;
        }
        memcpy(bd[b1 + 1], tmp, 32);
    }
}

/* One split document of a batch response: dup holds dl bytes + '\n' + NUL.
 * Hash it, look for that digest among the docs this batch asked for
 * (digests[miss[done + k2]] - request order, not the sorted URL order:
 * servers accept any response order, matching is by digest); adopt on a
 * match we still need, free the copy when we do not (ADR-008: discard
 * mismatches). */
static int
md_match_adopt (tm_microdesc * out, const uint8_t (*digests)[32],
                const int * miss, int done, int batch, char * dup, size_t dl,
                int use_cache)
{
    uint8_t dig[32];
    tm_sha256(dup, dl + 1, dig);
    int pos = -1;
    for (int k2 = 0; k2 < batch; k2++)
    {
        if (!memcmp(digests[miss[done + k2]], dig, 32))
        {
            pos = k2;
            break;
        }
    }
    if (pos < 0 || out[miss[done + pos]].raw)
    {
        free(dup);
        return 0;
    }
    tm_microdesc_parse(&out[miss[done + pos]], dup, dl + 1);
    if (use_cache)
    {
        char * hx = tm_hex_enc(dig, 32);
        char   nmf[80];
        snprintf(nmf, sizeof nmf, "md_%s.txt", hx);
        free(hx);
        tm_cache_put(nmf, dup, dl + 1);
    }
    return 1;
}

/* GET url once per directory until some dir fills at least one slot (exact
 * original dir-retry control flow: the loop stops at the first dir that
 * fills anything) and adopt every document its response carries. Returns
 * the number of out[] slots this pass filled; 0 means every dir was tried
 * and nothing matched. */
static int
md_take_batch (tm_microdesc * out, const uint8_t (*digests)[32],
               const int * miss, int done, int batch, const char * url,
               int use_cache)
{
    int            got = 0;
    int            novr;
    const tm_dir * ovr = tm_dir_get_overrides(&novr);
    int ndirs = novr ? novr : (tm_n_authorities < 4 ? tm_n_authorities : 4);
    for (int idx = 0; idx < ndirs && !got; idx++)
    {
        const char * ip   = novr ? ovr[idx].ip : tm_authorities[idx].ip;
        uint16_t     port = novr ? ovr[idx].port : tm_authorities[idx].dirport;
        tm_buf       body;
        tm_buf_init(&body);
        int status = 0;
        int hrc = tm_http_get(ip, port, url, &body, &status, DIR_MD_FETCH_MS);
        (void) hrc;
        if (hrc == 0)
        {
            /* the batch is concatenated docs with no separator
               (the server orders them by digest!); boundary =
               line-start "onion-key". See
               docs/torspec/spec/dir-spec/directory-cache-operation.md#download-md-from-auth
             */
            /* response bodies grow with the batch: each document is
             * found by its own digest in md_match_adopt, so URL order
             * and document count stay generic */
            const char * pos = (const char *) body.bytes;
            const char * end = pos + body.len;
            while (pos < end && (size_t) (end - pos) >= 9)
            {
                while (pos < end && (*pos == '\r' || *pos == '\n'))
                    pos++;
                if (end - pos < 9 || memcmp(pos, TOR_MD_FIRST_ITEM, 9))
                    break; /* not a doc start: give up the rest */
                const char * cur = pos + 9;
                while (cur + 9 < end &&
                       (cur[-1] != '\n' || memcmp(cur, TOR_MD_FIRST_ITEM, 9)))
                    cur++;
                const char * b2   = cur + 9 < end ? cur : NULL;
                const char * dend = b2 ? b2 : end;
                size_t       dl   = (size_t) (dend - pos);
                while (dl && pos[dl - 1] == '\n')
                    dl--; /* normaliza: exactly one trailing '\n' before
                           * hashing (ADR-008 per-document digest rule) */
                if (dl >= 9)
                {
                    char * dup = tm_malloc(dl + 2);
                    memcpy(dup, pos, dl);
                    dup[dl]     = '\n';
                    dup[dl + 1] = 0;
                    got += md_match_adopt(out, digests, miss, done, batch, dup,
                                          dl, use_cache);
                }
                if (!b2)
                    break;
                pos = b2;
            }
        }
        tm_buf_free(&body);
    }
    return got;
}

int
tm_microdesc_fetch (const uint8_t (*digests)[32], int n, tm_microdesc * out,
                    int use_cache)
{
    memset(out, 0, sizeof *out * (size_t) n);
    int * miss = tm_malloc(sizeof *miss * (size_t) n);
    int   nm   = 0;
    if (use_cache)
    {
        for (int k = 0; k < n; k++)
        {
            if (!md_from_cache(&out[k], digests[k]))
                miss[nm++] = k;
        }
    }
    else
    {
        for (int k = 0; k < n; k++)
            miss[nm++] = k;
    }
    if (!nm)
    {
        free(miss);
        return 0;
    }
    int done = 0;
    while (done < nm)
    {
        /* keep the URL short: the spec cap is 92 digests per URL
         * (docs/torspec/spec/dir-spec/directory-cache-operation.md:128-129,
         * the proxy-limitation NOTE); TOR_MD_BATCH_MAX balances server
         * URL limits against round trips */
        int batch = nm - done < TOR_MD_BATCH_MAX ? nm - done : TOR_MD_BATCH_MAX;
        /* Sizing follows TOR_MD_BATCH_MAX (C99: no static_assert, so this
         * is checked by construction): build_url writes at most
         * strlen(TOR_DIR_MICRO_PREFIX) + TOR_MD_BATCH_MAX * 44 + 1 bytes
         * (43 unpadded-b64 chars per digest plus a '-'), so
         * TOR_MD_BATCH_MAX * 44 + 32 is roomy; 64 keeps the URL inside
         * HTTP_REQ_BUF (see the TOR_MD_BATCH_MAX comment in proto.h). */
        char    url[TOR_MD_BATCH_MAX * 44 + 32];
        uint8_t bd[TOR_MD_BATCH_MAX][32];
        for (int i = 0; i < batch; i++)
            memcpy(bd[i], digests[miss[done + i]], 32);
        md_sort_digests(bd, batch);
        build_url(bd, batch, url, sizeof url);
        int got =
            md_take_batch(out, digests, miss, done, batch, url, use_cache);
        if (!got)
        {
            free(miss);
            return -1;
        }
        /* advance past any misses already filled in. Audit note: after a
         * partial batch the still-missing docs are re-fetched by the next
         * pass over [done, nm); this window behavior is preserved. */
        while (done < nm && out[miss[done]].raw)
            done++;
    }
    free(miss);
    return 0;
}
