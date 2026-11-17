#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "tormin/microdesc.h"
#include "tormin/dirhttp.h"
#include "tormin/authcerts.h"
#include "tormin/bootstrap.h"
#include "tormin/crypto.h"

void tm_microdesc_free(tm_microdesc *md) {
    free(md->accept); free(md->reject);
    free(md->raw);            /* owned: allocated by the fetch paths */
    memset(md, 0, sizeof *md);
}

int tm_microdesc_parse(tm_microdesc *md, const char *doc, size_t len) {
    memset(md, 0, sizeof *md);
    md->raw = (char*)doc; md->raw_len = len;
    const char *p = doc, *end = doc + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (ll >= 17 && !strncmp(p, "ntor-onion-key ", 15)) {
            tm_buf d; tm_buf_init(&d);
            tm_b64_dec(p + 15, ll - 15, &d);
            if (d.len == 32) { memcpy(md->ntor_onion, d.b, 32); md->has_ntor = 1; }
            tm_buf_free(&d);
        } else if (ll >= 13 && !strncmp(p, "id ed25519 ", 11)) {
            tm_buf d; tm_buf_init(&d);
            tm_b64_dec(p + 11, ll - 11, &d);
            if (d.len == 32) { memcpy(md->ed_pub, d.b, 32); md->has_ed = 1; }
            tm_buf_free(&d);
        } else if (ll >= 12 && !strncmp(p, "id rsa1024 ", 11)) {
            tm_buf d; tm_buf_init(&d);
            tm_b64_dec(p + 11, ll - 11, &d);
            if (d.len == 20) { memcpy(md->rsa_id_digest, d.b, 20); md->has_rsa_digest = 1; }
            tm_buf_free(&d);
        } else if (ll >= 9 && !strncmp(p, "p accept ", 9)) {
            tm_port_range *prs; size_t np;
            if (!tm_parse_portlist(p + 9, &prs, &np)) {
                if (np) {
                    tm_port_range *tmp = realloc(md->accept, (md->n_accept + np) * sizeof *md->accept);
                    if (tmp) { md->accept = tmp; memcpy(md->accept + md->n_accept, prs, np * sizeof *prs); md->n_accept += np; }
                }
                free(prs);
            }
        } else if (ll >= 9 && !strncmp(p, "p reject ", 9)) {
            tm_port_range *prs; size_t np;
            if (!tm_parse_portlist(p + 9, &prs, &np)) {
                if (np) {
                    tm_port_range *tmp = realloc(md->reject, (md->n_reject + np) * sizeof *md->reject);
                    if (tmp) { md->reject = tmp; memcpy(md->reject + md->n_reject, prs, np * sizeof *prs); md->n_reject += np; }
                }
                free(prs);
            }
        }
        p += ll + 1;
    }
    return 0;
}

/* URL p/ lista de digestes: /tor/micro/d/<B1>-<B2>... onde Bn é o digesto
   em BASE64 sem '=' final (dir-spec general-use-http-urls) */
static void build_url(const uint8_t (*d)[32], int n, char *url, size_t cap) {
    size_t used = snprintf(url, cap, "/tor/micro/d/");
    for (int i = 0; i < n && used + 46 < cap; i++) {
        if (i) url[used++] = '-';
        char *b = tm_b64_enc(d[i], 32);
        size_t bl = strlen(b);
        while (bl && b[bl-1] == '=') bl--;      /* 43 chars p/ SHA256 */
        memcpy(url + used, b, bl); used += bl;
        free(b);
    }
    url[used] = 0;
}

int tm_microdesc_fetch(const uint8_t (*digests)[32], int n, tm_microdesc *out,
                       int use_cache) {
    memset(out, 0, sizeof *out * (size_t)n);
    int *miss = tm_malloc(sizeof *miss * (size_t)n);
    int nm = 0;
    if (use_cache) {
        for (int k = 0; k < n; k++) {
            char *hx = tm_hex_enc(digests[k], 32);
            char nmf[80]; snprintf(nmf, sizeof nmf, "md_%s.txt", hx);
            free(hx);
            tm_buf doc; tm_buf_init(&doc);
            if (tm_cache_get(nmf, &doc) == 0 && doc.len >= 9) {
                char *dup = tm_malloc(doc.len + 2);
                memcpy(dup, doc.b, doc.len); dup[doc.len] = 0;
                size_t dl = doc.len;
                while (dl && dup[dl-1] == '\n') dl--;
                dup[dl] = '\n'; dup[dl+1] = 0; dl++;
                uint8_t h[32]; tm_sha256(dup, dl, h);
                if (!memcmp(h, digests[k], 32)) { tm_microdesc_parse(&out[k], dup, dl); tm_buf_free(&doc); continue; }
                free(dup);
            }
            tm_buf_free(&doc);
            miss[nm++] = k;
        }
    } else {
        for (int k = 0; k < n; k++) miss[nm++] = k;
    }
    if (!nm) { free(miss); return 0; }
    int done = 0;
    while (done < nm) {
        /* URL máx ~1024 bytes no httpd do Tor → ≤20 digestos b64(43)+'-' por GET */
        int batch = nm - done < 20 ? nm - done : 20;
        char url[64 * 44 + 32];
        uint8_t bd[20][32];
        for (int i = 0; i < batch; i++) memcpy(bd[i], digests[miss[done + i]], 32);
        /* general-use-http-urls.md: digestos DEVEM vir ordenados ascending */
        for (int a1 = 1; a1 < batch; a1++) {
            uint8_t tmp[32]; memcpy(tmp, bd[a1], 32);
            int b1 = a1 - 1;
            while (b1 >= 0 && memcmp(bd[b1], tmp, 32) > 0) { memcpy(bd[b1 + 1], bd[b1], 32); b1--; }
            memcpy(bd[b1 + 1], tmp, 32);
        }
        build_url(bd, batch, url, sizeof url);
        int got = 0;
        int novr; const tm_dir *ovr = tm_dir_get_overrides(&novr);
        int ndirs = novr ? novr : (tm_n_authorities < 4 ? tm_n_authorities : 4);
        for (int t = 0; t < ndirs && !got; t++) {
            const char *ip = novr ? ovr[t].ip : tm_authorities[t].ip;
            uint16_t port = novr ? ovr[t].port : tm_authorities[t].dirport;
            tm_buf body; tm_buf_init(&body);
            int status = 0;
            int hrc = tm_http_get(ip, port, url, &body, &status, 12000);
            (void)hrc;
            if (hrc == 0) {
                /* batch = docs concatenados sem separador (servidor ordena por
                   digest!): fronteira = "onion-key" no início de linha */
                const char *p = (const char*)body.b, *end = p + body.len;
                while (p < end && (size_t)(end - p) >= 9) {
                    while (p < end && (*p == '\r' || *p == '\n')) p++;
                    if (end - p < 9 || memcmp(p, "onion-key", 9))
                        break;   /* não é início de doc aqui — abandona resto */
                    const char *q = p + 9, *b2 = NULL;
                    while (q + 9 < end) {
                        if (q[-1] == '\n' && !memcmp(q, "onion-key", 9)) { b2 = q; break; }
                        q++;
                    }
                    const char *dend = b2 ? b2 : end;
                    size_t dl = (size_t)(dend - p);
                    while (dl && p[dl-1] == '\n') dl--;      /* normaliza */
                    if (dl >= 9) {
                        char *dup = tm_malloc(dl + 2);
                        memcpy(dup, p, dl);
                        dup[dl] = '\n'; dup[dl+1] = 0;
                        uint8_t h[32];
                        tm_sha256(dup, dl + 1, h);
                        int pos = -1;
                        for (int k2 = 0; k2 < batch; k2++)
                            if (!memcmp(digests[miss[done + k2]], h, 32)) { pos = k2; break; }
                        if (pos >= 0 && !out[miss[done + pos]].raw) {
                            tm_microdesc_parse(&out[miss[done + pos]], dup, dl + 1);
                            if (use_cache) {
                                char *hx = tm_hex_enc(h, 32);
                                char nmf[80]; snprintf(nmf, sizeof nmf, "md_%s.txt", hx);
                                free(hx);
                                tm_cache_put(nmf, dup, dl + 1);
                            }
                            got++;
                        } else free(dup);
                    }
                    if (!b2) break;
                    p = b2;
                }
            }
            tm_buf_free(&body);
        }
        if (!got) { free(miss); return -1; }
        /* avança sobre misses preenchidos a partir da posição atual */
        while (done < nm && out[miss[done]].raw) done++;
    }
    free(miss);
    return 0;
}
