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
    md->raw       = (char *) doc;
    md->raw_len   = len;
    const char *p = doc, *end = doc + len;
    while (p < end)
    {
        const char * nl = memchr(p, '\n', (size_t) (end - p));
        size_t       ll = nl ? (size_t) (nl - p) : (size_t) (end - p);
        if (ll >= 17 && !strncmp(p, TOR_MD_NTOR_ONION_KEY, 15))
        {
            tm_buf d;
            tm_buf_init(&d);
            tm_b64_dec(p + 15, ll - 15, &d);
            if (d.len == 32)
            {
                memcpy(md->ntor_onion, d.b, 32);
                md->has_ntor = 1;
            }
            tm_buf_free(&d);
        }
        else if (ll >= 13 && !strncmp(p, TOR_MD_ID_ED25519, 11))
        {
            tm_buf d;
            tm_buf_init(&d);
            tm_b64_dec(p + 11, ll - 11, &d);
            if (d.len == 32)
            {
                memcpy(md->ed_pub, d.b, 32);
                md->has_ed = 1;
            }
            tm_buf_free(&d);
        }
        else if (ll >= 12 && !strncmp(p, TOR_MD_ID_RSA1024, 11))
        {
            tm_buf d;
            tm_buf_init(&d);
            tm_b64_dec(p + 11, ll - 11, &d);
            if (d.len == 20)
            {
                memcpy(md->rsa_id_digest, d.b, 20);
                md->has_rsa_digest = 1;
            }
            tm_buf_free(&d);
        }
        else if (ll >= 9 && !strncmp(p, TOR_MD_P_ACCEPT, 9))
        {
            tm_policy_add(&md->pol, 1, p + 9); /* full-engine view (policy.h) */
            tm_port_range * prs;
            size_t          np;
            if (!tm_parse_portlist(p + 9, &prs, &np))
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
        else if (ll >= 9 && !strncmp(p, TOR_MD_P_REJECT, 9))
        {
            if (tm_policy_add(&md->pol, 0, p + 9))
                md->pol.n = 0, md->pol.saw_any = 1,
                md->pol.mode = 0; /* fail closed */
            tm_port_range * prs;
            size_t          np;
            if (!tm_parse_portlist(p + 9, &prs, &np))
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
        p += ll + 1;
    }
    return 0;
}

/* URL for a digest list: /tor/micro/d/<B1>-<B2>... where Bn is the
   digest in unpadded base64
   (docs/torspec/spec/dir-spec/general-use-http-urls.md) */
static void
build_url (const uint8_t (*d)[32], int n, char * url, size_t cap)
{
    size_t used = snprintf(url, cap, TOR_DIR_MICRO_PREFIX);
    for (int i = 0; i < n && used + 46 < cap; i++)
    {
        if (i)
            url[used++] = '-';
        char * b  = tm_b64_enc(d[i], 32);
        size_t bl = strlen(b);
        while (bl && b[bl - 1] == '=')
            bl--; /* 43 chars per SHA-256 digest */
        memcpy(url + used, b, bl);
        used += bl;
        free(b);
    }
    url[used] = 0;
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
            char * hx = tm_hex_enc(digests[k], 32);
            char   nmf[80];
            snprintf(nmf, sizeof nmf, TOR_DOC_MD_FMT, hx);
            free(hx);
            tm_buf doc;
            tm_buf_init(&doc);
            if (tm_cache_get(nmf, &doc) == 0 && doc.len >= 9)
            {
                char * dup = tm_malloc(doc.len + 2);
                memcpy(dup, doc.b, doc.len);
                dup[doc.len] = 0;
                size_t dl    = doc.len;
                while (dl && dup[dl - 1] == '\n')
                    dl--;
                dup[dl]     = '\n';
                dup[dl + 1] = 0;
                dl++;
                uint8_t h[32];
                tm_sha256(dup, dl, h);
                if (!memcmp(h, digests[k], 32))
                {
                    tm_microdesc_parse(&out[k], dup, dl);
                    tm_buf_free(&doc);
                    continue;
                }
                free(dup);
            }
            tm_buf_free(&doc);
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
         * the proxy-limitation NOTE); 64 balances server URL limits
         * against round trips */
        int     batch = nm - done < 64 ? nm - done : 64;
        char    url[64 * 44 + 32];
        uint8_t bd[64][32];
        for (int i = 0; i < batch; i++)
            memcpy(bd[i], digests[miss[done + i]], 32);
        /* response bodies grow with the batch: the parse loop below finds
         * each document by its own digest, so order and count stay generic */
        /* ADR-008: digests go out sorted ascending by value. The microdesc
         * URL section (docs/torspec/spec/dir-spec/general-use-http-urls.md)
         * constrains no order and the parse loop matches every returned
         * document by its own digest, so the sort is for canonical,
         * retry-stable URLs - not a server requirement. */
        for (int a1 = 1; a1 < batch; a1++)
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
        build_url(bd, batch, url, sizeof url);
        int            got = 0;
        int            novr;
        const tm_dir * ovr = tm_dir_get_overrides(&novr);
        int ndirs = novr ? novr : (tm_n_authorities < 4 ? tm_n_authorities : 4);
        for (int t = 0; t < ndirs && !got; t++)
        {
            const char * ip   = novr ? ovr[t].ip : tm_authorities[t].ip;
            uint16_t     port = novr ? ovr[t].port : tm_authorities[t].dirport;
            tm_buf       body;
            tm_buf_init(&body);
            int status = 0;
            int hrc =
                tm_http_get(ip, port, url, &body, &status, DIR_MD_FETCH_MS);
            (void) hrc;
            if (hrc == 0)
            {
                /* the batch is concatenated docs with no separator
                   (the server orders them by digest!); boundary =
                   line-start "onion-key". See
                   docs/torspec/spec/dir-spec/directory-cache-operation.md#download-md-from-auth
                 */
                const char *p = (const char *) body.b, *end = p + body.len;
                while (p < end && (size_t) (end - p) >= 9)
                {
                    while (p < end && (*p == '\r' || *p == '\n'))
                        p++;
                    if (end - p < 9 || memcmp(p, TOR_MD_FIRST_ITEM, 9))
                        break; /* not a doc start: give up the rest */
                    const char *q = p + 9, *b2 = NULL;
                    while (q + 9 < end)
                    {
                        if (q[-1] == '\n' && !memcmp(q, TOR_MD_FIRST_ITEM, 9))
                        {
                            b2 = q;
                            break;
                        }
                        q++;
                    }
                    const char * dend = b2 ? b2 : end;
                    size_t       dl   = (size_t) (dend - p);
                    while (dl && p[dl - 1] == '\n')
                        dl--; /* normaliza */
                    if (dl >= 9)
                    {
                        char * dup = tm_malloc(dl + 2);
                        memcpy(dup, p, dl);
                        dup[dl]     = '\n';
                        dup[dl + 1] = 0;
                        uint8_t h[32];
                        tm_sha256(dup, dl + 1, h);
                        int pos = -1;
                        for (int k2 = 0; k2 < batch; k2++)
                            if (!memcmp(digests[miss[done + k2]], h, 32))
                            {
                                pos = k2;
                                break;
                            }
                        if (pos >= 0 && !out[miss[done + pos]].raw)
                        {
                            tm_microdesc_parse(&out[miss[done + pos]], dup,
                                               dl + 1);
                            if (use_cache)
                            {
                                char * hx = tm_hex_enc(h, 32);
                                char   nmf[80];
                                snprintf(nmf, sizeof nmf, "md_%s.txt", hx);
                                free(hx);
                                tm_cache_put(nmf, dup, dl + 1);
                            }
                            got++;
                        }
                        else
                            free(dup);
                    }
                    if (!b2)
                        break;
                    p = b2;
                }
            }
            tm_buf_free(&body);
        }
        if (!got)
        {
            free(miss);
            return -1;
        }
        /* advance past any misses already filled in */
        while (done < nm && out[miss[done]].raw)
            done++;
    }
    free(miss);
    return 0;
}
