/**
 * @file
 * @brief Microdesc netdoc parsing and batched /tor/micro/d/ fetch with
 * per-document digest verification.
 *
 * Implements the microdescriptor items and the batch fetch: each batch is
 * copied and sorted ascending, one URL is built per batch, and concatenated
 * responses are split at the line-start onion-key invariant. Every candidate
 * is re-hashed with SHA-256 (Secure Hash Algorithm 256-bit) after trailing LF
 * (line feed) bytes are removed and one LF is added; matches are by digest
 * value. A document matching no requested digest is freed, never adopted.
 * Batch and LF rules: docs/decisions/ADR-008-md-batching.md.
 * @par Spec
 * - docs/torspec/spec/dir-spec/computing-microdescriptors.md:
 *   microdescriptor items.
 * - docs/torspec/spec/dir-spec/directory-cache-operation.md: batch download
 *   from authorities (#download-md-from-auth).
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "microdesc.h"
#include "dirhttp.h"
#include "authcerts.h"
#include "cache.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"

void
tm_microdesc_free (tm_microdesc * md)
{
    tm_policy_free(&md->pol);
    free(md->accept);
    free(md->reject);
    free(md->raw); /* owned: adopted by parse/fetch */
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
            /* ntor-onion-key: 32 bytes; see computing-microdescriptors.md. */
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
            /* Ordered policy view (md->pol), separately from the port list. */
            tm_policy_add(&md->pol, 1, pos + 9);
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
                        return -1; /* OOM: compact range not appended */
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
                        return -1; /* OOM: compact range not appended */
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

/**
 * @brief Build one batched microdesc GET path from an ascending digest batch.
 * @param digests Digest rows (in; n 32-byte SHA-256 rows; order preserved).
 * @param n Digest count (in; encoding stops early at the cap).
 * @param url Request path (out; NUL-terminated /tor/micro/d/ prefix joined by
 *            dashes over unpadded base64).
 * @param cap Url buffer size (in; bytes; must hold the prefix and terminating
 *            NUL; encoding stops before a digest that would not fit).
 */
static int
build_url (const uint8_t (*digests)[32], int n, char * url, size_t cap)
{
    int written = snprintf(url, cap, TOR_DIR_MICRO_PREFIX);
    if (written < 0 || (size_t) written >= cap)
        return -1;
    size_t used = (size_t) written;
    for (int i = 0; i < n && used + 46 < cap; i++)
    {
        if (i)
            url[used++] = '-';
        char * b64 = tm_b64_enc(digests[i], 32);
        if (!b64)
            return -1;
        size_t b64_len = strlen(b64);
        while (b64_len && b64[b64_len - 1] == '=')
            b64_len--; /* 43 chars per SHA-256 digest */
        memcpy(url + used, b64, b64_len);
        used += b64_len;
        free(b64);
    }
    url[used] = 0;
    return 0;
}

/**
 * @brief Load one microdescriptor from the registered cache and verify its
 * digest.
 * @param md Microdescriptor (out; on a verified hit, parse-filled and owns the
 *           normalized copy as raw; unchanged on a miss).
 * @param want Wanted digest (in; 32 bytes, compared after re-hashing the cached
 *             copy).
 * @return 1 on a verified hit (trailing LFs are normalized to one LF before
 *         re-hashing, docs/decisions/ADR-008-md-batching.md); 0 on cache
 *         miss/read failure, a short document, or digest mismatch - the caller
 *         must fetch. A verified hit returns 1 even if tm_microdesc_parse()
 *         returns -1.
 */
static int
md_from_cache (tm_microdesc * md, const uint8_t want[32])
{
    char * hex = tm_hex_enc(want, 32);
    if (!hex)
        return -1;
    char fname[80];
    snprintf(fname, sizeof fname, TOR_DOC_MD_FMT, hex);
    free(hex);
    tm_buf doc;
    tm_buf_init(&doc);
    int found = 0;
    if (tm_cache_get(fname, &doc) == 0 && doc.len >= 9)
    {
        char * dup = tm_malloc(doc.len + 2);
        if (!dup)
        {
            tm_buf_free(&doc);
            return -1;
        }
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

/**
 * @brief Sort one batch ascending by digest value for canonical, retry-stable
 * URLs.
 * @param batch_digests Batch rows (in/out; n 32-byte digests, insertion-sorted
 *                      in place).
 * @param n Row count (in).
 */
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

/**
 * @brief Hash one split document, match it by digest against open batch slots,
 * adopt or drop it.
 * @param out Result array (in/out; a matched slot is parse-filled and adopts
 *            the copy).
 * @param digests Requested digest rows (in; miss indexes this array; matching
 *                is by digest value, not URL order).
 * @param miss Open-slot map (in; slot indices into out).
 * @param done Index of the first slot in the current miss window (in).
 * @param batch Number of miss entries scanned from done (in; the window can
 *              include slots already filled by an earlier partial pass).
 * @param dup Split document copy (in/out; newline-normalized and
 *            NUL-terminated; adopted on a match, freed otherwise).
 * @param doc_len Bytes before dup's appended trailing LF (in; hashing and
 *                parsing use doc_len + 1 bytes).
 * @param use_cache Cache mode (in; nonzero stores adopted documents under their
 *                  hex digest).
 * @return 1 when dup was adopted into an out slot (the parse result is not
 *         propagated); 0 when it matched nothing or the slot was already filled
 *         - freed, never adopted (docs/decisions/ADR-008-md-batching.md).
 */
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
    char fname[80];
    if (use_cache)
    {
        char * hex = tm_hex_enc(dig, 32);
        if (!hex)
        {
            free(dup);
            return -1;
        }
        snprintf(fname, sizeof fname, "md_%s.txt", hex);
        free(hex);
    }
    tm_microdesc_parse(&out[miss[done + pos]], dup, doc_len + 1);
    if (use_cache)
        tm_cache_put(fname, dup, doc_len + 1);
    return 1;
}

/**
 * @brief GET one batched microdesc URL against each candidate directory until
 * one fills a slot.
 * @param out Result array (in/out; slots adopted by md_match_adopt).
 * @param digests Requested digest rows (in; miss indexes this array).
 * @param miss Open-slot map (in; slot indices into out).
 * @param done Index of the first slot in the current miss window (in).
 * @param batch Number of miss entries scanned from done (in; the window can
 *              include slots already filled by an earlier partial pass).
 * @param url Batched request path (in; built by build_url).
 * @param use_cache Cache mode (in; nonzero lets adopted documents be cached).
 * @return Count of out slots this pass filled; 0 means every candidate
 *         directory (overrides, else up to 4 authorities) was tried and nothing
 *         matched.
 */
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
            /*
             * The batch contains concatenated documents with no separator;
             * boundaries are line-start "onion-key". See
             * docs/torspec/spec/dir-spec/directory-cache-operation.md
             * (#download-md-from-auth).
             * Each document is found by its own digest in md_match_adopt(), so
             * URL order and document count stay generic.
             */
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
                /*
                 * Remove trailing LFs; one LF is added before hashing
                 * (docs/decisions/ADR-008-md-batching.md).
                 */
                while (doc_len && pos[doc_len - 1] == '\n')
                    doc_len--;
                if (doc_len >= 9)
                {
                    char * dup = tm_malloc(doc_len + 2);
                    if (!dup)
                    {
                        tm_buf_free(&body);
                        return -1;
                    }
                    memcpy(dup, pos, doc_len);
                    dup[doc_len]     = '\n';
                    dup[doc_len + 1] = 0;
                    int adopted =
                        md_match_adopt(out, digests, miss, done, batch, dup,
                                       doc_len, use_cache);
                    if (adopted < 0)
                    {
                        tm_buf_free(&body);
                        return -1;
                    }
                    filled += adopted;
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
    int * miss = tm_malloc(sizeof *miss * (size_t) n);
    if (!miss)
        return -1;
    int n_miss = 0;
    if (use_cache)
    {
        for (int k = 0; k < n; k++)
        {
            int rc = md_from_cache(&out[k], digests[k]);
            if (rc < 0)
            {
                free(miss);
                return -1;
            }
            if (!rc)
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
        /*
         * Keep the URL short: the specification cap is 92 digests per URL
         * (docs/torspec/spec/dir-spec/directory-cache-operation.md, the
         * proxy-limitation NOTE). TOR_MD_BATCH_MAX balances server URL limits
         * against round trips; see docs/decisions/ADR-008-md-batching.md.
         */
        int batch =
            n_miss - done < TOR_MD_BATCH_MAX ? n_miss - done : TOR_MD_BATCH_MAX;
        /*
         * Sizing follows TOR_MD_BATCH_MAX (C99: no static_assert, so this is
         * checked by construction): build_url writes at most
         * strlen(TOR_DIR_MICRO_PREFIX) + TOR_MD_BATCH_MAX * 44 + 1 bytes
         * (43 unpadded-base64 characters per digest plus a '-'), so
         * TOR_MD_BATCH_MAX * 44 + 32 is roomy. The batch of 64 keeps the URL
         * inside HTTP_REQ_BUF.
         */
        char    url[TOR_MD_BATCH_MAX * 44 + 32];
        uint8_t batch_digests[TOR_MD_BATCH_MAX][32];
        for (int i = 0; i < batch; i++)
            memcpy(batch_digests[i], digests[miss[done + i]], 32);
        md_sort_digests(batch_digests, batch);
        if (build_url(batch_digests, batch, url, sizeof url))
        {
            free(miss);
            return -1;
        }
        int filled =
            md_take_batch(out, digests, miss, done, batch, url, use_cache);
        if (filled <= 0)
        {
            free(miss);
            return -1;
        }
        /*
         * Advance past the filled prefix. If the first slot is still open, the
         * next pass retries the same window; a pass that fills no new slot
         * returns -1.
         */
        while (done < n_miss && out[miss[done]].raw)
            done++;
    }
    free(miss);
    return 0;
}
