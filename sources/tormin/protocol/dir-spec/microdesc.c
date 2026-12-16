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
        size_t line_len = tm_line_len(pos, end);
        if (line_len >= 17 && !strncmp(pos, TOR_MD_NTOR_ONION_KEY, 15))
        {
            /* the ntor onion key: 32 bytes (computing-microdescriptors.md) */
            if (tm_b64_exact(pos + 15, line_len - 15, md->ntor_onion, 32) == 0)
                md->has_ntor = 1;
        }
        else if (line_len >= 13 && !strncmp(pos, TOR_MD_ID_ED25519, 11))
        {
            if (tm_b64_exact(pos + 11, line_len - 11, md->ed_pub, 32) == 0)
                md->has_ed = 1;
        }
        else if (line_len >= 12 && !strncmp(pos, TOR_MD_ID_RSA1024, 11))
        {
            if (tm_b64_exact(pos + 11, line_len - 11, md->rsa_id_digest, 20) ==
                0)
                md->has_rsa_digest = 1;
        }
        else if (line_len >= 9 && !strncmp(pos, TOR_MD_P_ACCEPT, 9))
        {
            tm_policy_add(&md->pol, 1, pos + 9); /* full-engine view
                                                  * (policy.h) */
            tm_port_range * ranges;
            size_t          n_ranges;
            if (!tm_parse_portlist(pos + 9, &ranges, &n_ranges))
            {
                if (n_ranges)
                {
                    tm_port_range * tmp =
                        tm_realloc(md->accept, (md->n_accept + n_ranges) *
                                                   sizeof *md->accept);
                    if (!tmp)
                    {
                        free(ranges);
                        return -1; /* OOM: dropping the policy line is fail-open
                                    */
                    }
                    md->accept = tmp;
                    memcpy(md->accept + md->n_accept, ranges,
                           n_ranges * sizeof *ranges);
                    md->n_accept += n_ranges;
                }
                free(ranges);
            }
        }
        else if (line_len >= 9 && !strncmp(pos, TOR_MD_P_REJECT, 9))
        {
            if (tm_policy_add(&md->pol, 0, pos + 9))
                md->pol.n = 0, md->pol.saw_any = 1,
                md->pol.mode = 0; /* fail closed */
            tm_port_range * ranges;
            size_t          n_ranges;
            if (!tm_parse_portlist(pos + 9, &ranges, &n_ranges))
            {
                if (n_ranges)
                {
                    tm_port_range * tmp =
                        tm_realloc(md->reject, (md->n_reject + n_ranges) *
                                                   sizeof *md->reject);
                    if (!tmp)
                    {
                        free(ranges);
                        return -1; /* OOM: dropping the policy line is fail-open
                                    */
                    }
                    md->reject = tmp;
                    memcpy(md->reject + md->n_reject, ranges,
                           n_ranges * sizeof *ranges);
                    md->n_reject += n_ranges;
                }
                free(ranges);
            }
        }
        pos += line_len + 1;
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
        char * b64     = tm_b64_enc(digests[i], 32);
        size_t b64_len = strlen(b64);
        while (b64_len && b64[b64_len - 1] == '=')
            b64_len--; /* 43 chars per SHA-256 digest */
        memcpy(url + used, b64, b64_len);
        used += b64_len;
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
    char * hex = tm_hex_enc(want, 32);
    char   fname[80];
    snprintf(fname, sizeof fname, TOR_DOC_MD_FMT, hex);
    free(hex);
    tm_buf doc;
    tm_buf_init(&doc);
    int found = 0;
    if (tm_cache_get(fname, &doc) == 0 && doc.len >= 9)
    {
        char * dup = tm_malloc(doc.len + 2);
        memcpy(dup, doc.bytes, doc.len);
        dup[doc.len]   = 0;
        size_t doc_len = doc.len;
        while (doc_len && dup[doc_len - 1] == '\n')
            doc_len--;
        dup[doc_len]     = '\n';
        dup[doc_len + 1] = 0;
        doc_len++;
        uint8_t dig[32];
        tm_sha256(dup, doc_len, dig);
        if (!memcmp(dig, want, 32))
        {
            tm_microdesc_parse(md, dup, doc_len); /* dup becomes md->raw */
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
md_sort_digests (uint8_t (*batch_digests)[32], int n)
{
    for (int i = 1; i < n; i++)
    {
        uint8_t tmp[32];
        memcpy(tmp, batch_digests[i], 32);
        int j = i - 1;
        while (j >= 0 && memcmp(batch_digests[j], tmp, 32) > 0)
        {
            memcpy(batch_digests[j + 1], batch_digests[j], 32);
            j--;
        }
        memcpy(batch_digests[j + 1], tmp, 32);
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
                const int * miss, int done, int batch, char * dup,
                size_t doc_len, int use_cache)
{
    uint8_t dig[32];
    tm_sha256(dup, doc_len + 1, dig);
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
    tm_microdesc_parse(&out[miss[done + pos]], dup, doc_len + 1);
    if (use_cache)
    {
        char * hex = tm_hex_enc(dig, 32);
        char   fname[80];
        snprintf(fname, sizeof fname, "md_%s.txt", hex);
        free(hex);
        tm_cache_put(fname, dup, doc_len + 1);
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
    int            filled = 0;
    int            n_overrides;
    const tm_dir * overrides = tm_dir_get_overrides(&n_overrides);
    int            ndirs     = n_overrides ? n_overrides
                                           : (tm_n_authorities < 4 ? tm_n_authorities : 4);
    for (int idx = 0; idx < ndirs && !filled; idx++)
    {
        const char * ip =
            n_overrides ? overrides[idx].ip : tm_authorities[idx].ip;
        uint16_t port =
            n_overrides ? overrides[idx].port : tm_authorities[idx].dirport;
        tm_buf body;
        tm_buf_init(&body);
        int status = 0;
        int rc = tm_http_get(ip, port, url, &body, &status, DIR_MD_FETCH_MS);
        (void) rc;
        if (rc == 0)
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
                const char * next_doc = cur + 9 < end ? cur : NULL;
                const char * doc_end  = next_doc ? next_doc : end;
                size_t       doc_len  = (size_t) (doc_end - pos);
                while (doc_len && pos[doc_len - 1] == '\n')
                    doc_len--; /* normaliza: exactly one trailing '\n' before
                                * hashing (ADR-008 per-document digest rule) */
                if (doc_len >= 9)
                {
                    char * dup = tm_malloc(doc_len + 2);
                    memcpy(dup, pos, doc_len);
                    dup[doc_len]     = '\n';
                    dup[doc_len + 1] = 0;
                    filled += md_match_adopt(out, digests, miss, done, batch,
                                             dup, doc_len, use_cache);
                }
                if (!next_doc)
                    break;
                pos = next_doc;
            }
        }
        tm_buf_free(&body);
    }
    return filled;
}

int
tm_microdesc_fetch (const uint8_t (*digests)[32], int n, tm_microdesc * out,
                    int use_cache)
{
    memset(out, 0, sizeof *out * (size_t) n);
    int * miss   = tm_malloc(sizeof *miss * (size_t) n);
    int   n_miss = 0;
    if (use_cache)
    {
        for (int k = 0; k < n; k++)
        {
            if (!md_from_cache(&out[k], digests[k]))
                miss[n_miss++] = k;
        }
    }
    else
    {
        for (int k = 0; k < n; k++)
            miss[n_miss++] = k;
    }
    if (!n_miss)
    {
        free(miss);
        return 0;
    }
    int done = 0;
    while (done < n_miss)
    {
        /* keep the URL short: the spec cap is 92 digests per URL
         * (docs/torspec/spec/dir-spec/directory-cache-operation.md:128-129,
         * the proxy-limitation NOTE); TOR_MD_BATCH_MAX balances server
         * URL limits against round trips */
        int batch =
            n_miss - done < TOR_MD_BATCH_MAX ? n_miss - done : TOR_MD_BATCH_MAX;
        /* Sizing follows TOR_MD_BATCH_MAX (C99: no static_assert, so this
         * is checked by construction): build_url writes at most
         * strlen(TOR_DIR_MICRO_PREFIX) + TOR_MD_BATCH_MAX * 44 + 1 bytes
         * (43 unpadded-b64 chars per digest plus a '-'), so
         * TOR_MD_BATCH_MAX * 44 + 32 is roomy; 64 keeps the URL inside
         * HTTP_REQ_BUF (see the TOR_MD_BATCH_MAX comment in proto.h). */
        char    url[TOR_MD_BATCH_MAX * 44 + 32];
        uint8_t batch_digests[TOR_MD_BATCH_MAX][32];
        for (int i = 0; i < batch; i++)
            memcpy(batch_digests[i], digests[miss[done + i]], 32);
        md_sort_digests(batch_digests, batch);
        build_url(batch_digests, batch, url, sizeof url);
        int filled =
            md_take_batch(out, digests, miss, done, batch, url, use_cache);
        if (!filled)
        {
            free(miss);
            return -1;
        }
        /* advance past any misses already filled in. Audit note: after a
         * partial batch the still-missing docs are re-fetched by the next
         * pass over [done, nm); this window behavior is preserved. */
        while (done < n_miss && out[miss[done]].raw)
            done++;
    }
    free(miss);
    return 0;
}
