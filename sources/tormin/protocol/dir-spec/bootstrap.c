/* tormin - bootstrap: the cold-start fetch order - authority key
 * certificates (keys/all union, ADR-005), live consensus with
 * signature quorum, then microdescriptor batches; fallback dirs are
 * the last-resort transport.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/dir-spec/client-operation.md
 * Decisions: docs/decisions/ADR-005-keys-all-union.md; scope: ADR-010.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include "bootstrap.h"
#include "dirhttp.h"
#include "../common/proto.h"
#include "../common/util.h"

int
tm_boot_init (tm_bootstrap * boot)
{
    memset(boot, 0, sizeof *boot);
    int novr;
    (void) tm_dir_get_overrides(&novr);
    if (!novr)
    {
        tm_authkeys_init(&boot->keys);
        for (int t = 0; t < tm_n_authorities; t++)
        {
            char nm[32];
            snprintf(nm, sizeof nm, TOR_DOC_KEYSALL_FMT, t);
            tm_buf doc;
            tm_buf_init(&doc);
            if (tm_cache_get(nm, &doc) == 0)
            {
                tm_authkeys tmp;
                tm_authkeys_init(&tmp);
                if (tm_authkeys_parse(&tmp, (char *) doc.bytes, doc.len) == 0)
                    tm_authkeys_merge(&boot->keys, &tmp);
                tm_authkeys_free(&tmp);
            }
            tm_buf_free(&doc);
        }
        /* majority = MORE than half (computing-consensus.md:7) */
        int need = tm_n_authorities / 2 + 1;
        if (boot->keys.n >= need)
            return 0;
    }
    return tm_authkeys_fetch(&boot->keys);
}

/* sequential fetch with a global budget: rate-limited authorities often
   answer 0 bytes until timeout - round 1 over all of them, round 2 over
   the ones that failed, then fallback dirs over TLS. dst out: receives
   the first good 2xx body (untouched on failure); path in: request URL;
   budget_ms in: whole-fetch deadline; returns 0 on a body, -1 when the
   budget is spent.
   docs/torspec/spec/dir-spec/client-operation.md */
static int
fetch_parallel (tm_buf * dst, const char * path, int budget_ms)
{
    int64_t start    = tm_mono_ms();
    int64_t deadline = start + budget_ms;
    int     try_dirs = tm_n_authorities;
    for (int round = 0; round < 2; round++)
    {
        for (int i = 0; i < try_dirs; i++)
        {
            int64_t left = deadline - tm_mono_ms();
            if (left <= DIR_ATTEMPT_MIN_MS)
                break; /* no room for a new try */
            if (left > DIR_ATTEMPT_MAX_MS)
                left = DIR_ATTEMPT_MAX_MS;
            int    st = 0;
            tm_buf body;
            tm_buf_init(&body);
            int rc =
                tm_http_get(tm_authorities[i].ip, tm_authorities[i].dirport,
                            path, &body, &st, (int) left);
            if (rc == 0 && st == 200 && body.len > DIR_BODY_MIN_OK)
            {
                tm_buf_put(dst, body.bytes, body.len);
                tm_buf_free(&body);
                return 0;
            }
            tm_buf_free(&body);
        }
        if (round == 0)
        {
            int64_t nap = deadline - tm_mono_ms();
            if (nap <= 1000)
                return -1;
            if (nap > DIR_ROUND_NAP_MS)
                nap = DIR_ROUND_NAP_MS;
            tm_sleep_ms(nap);
        }
    }
    /* fallback dirs: try up to 24 entries from a random offset
     * (privacy: not always the same ones). The list format is
     * docs/torspec/spec/dir-list-spec.md and fetching guidance is
     * docs/torspec/spec/dir-spec/client-operation.md; serving plain HTTPS
     * on the ORPort is an implementation choice of the mirror, not a
     * spec requirement */
    {
        unsigned rot = 0;
        tm_rand(&rot, sizeof rot);
        for (int k = 0; k < 24 && k < tm_n_fallbacks && tm_mono_ms() < deadline;
             k++)
        {
            const tm_fallback * fb   = &tm_fallback_dirs[(
                int) ((rot + (unsigned) k) % (unsigned) tm_n_fallbacks)];
            int64_t             left = deadline - tm_mono_ms();
            if (left > DIR_ATTEMPT_MAX_MS)
                left = DIR_ATTEMPT_MAX_MS;
            if (left < DIR_ATTEMPT_FLOOR_MS)
                left = DIR_ATTEMPT_FLOOR_MS;
            int st = 0;
            if (tm_https_get(fb->ip, fb->orport, path, dst, &st, (int) left) ==
                    0 &&
                st == 200 && dst->len > DIR_BODY_MIN_OK)
                return 0;
            dst->len = 0;
        }
    }
    return -1;
}

/* consensus GET: with test overrides, any override answering 200 wins
 * (no validity-window retry); otherwise the authority/fallback schedule.
 * dst out: receives the document; budget_ms in: deadline, unused when
 * overridden. Returns 0 on a body, -1 on failure. */
static int
fetch_consensus (tm_buf * dst, int budget_ms)
{
    int            novr;
    const tm_dir * ovr  = tm_dir_get_overrides(&novr);
    const char *   path = TOR_DIR_CONSENSUS_MD;
    if (novr)
    {
        for (int i = 0; i < novr; i++)
        {
            int st = 0;
            if (tm_http_get(ovr[i].ip, ovr[i].port, path, dst, &st,
                            DIRECT_FETCH_MS) == 0 &&
                st == 200)
                return 0;
        }
        return -1;
    }
    return fetch_parallel(dst, path, budget_ms);
}

int
tm_boot_load_consensus (tm_bootstrap * boot, int timeout_ms, int * sigs_ok)
{
    int budget = timeout_ms > 0 ? timeout_ms : 240000;
    int novr;
    (void) tm_dir_get_overrides(&novr);

    /* 1) cached document still inside its validity window?
       (live consensus: docs/torspec/spec/dir-spec/client-operation.md) */
    int from_cache = 0;
    if (!novr)
    {
        tm_buf doc;
        tm_buf_init(&doc);
        if (tm_cache_get(TOR_DOC_CONSENSUS, &doc) == 0 && doc.len > 10000)
        {
            boot->doc     = (char *) doc.bytes;
            boot->doc_len = doc.len;
            if (tm_consensus_parse(&boot->cons, boot->doc, boot->doc_len) == 0)
            {
                int64_t now = tm_now_sec(); /* clock interface (ADR-013) */
                if (now >= boot->cons.valid_after &&
                    now < boot->cons.valid_until)
                    from_cache = 1;
            }
            if (!from_cache)
            {
                tm_consensus_free(&boot->cons);
                free(boot->doc);
                boot->doc     = NULL;
                boot->doc_len = 0;
            }
        }
        else
            tm_buf_free(&doc);
    }
    if (!from_cache)
    {
        /* 2) network */
        {
            tm_buf doc;
            tm_buf_init(&doc);
            if (fetch_consensus(&doc, budget))
            {
                tm_buf_free(&doc);
                return -1;
            }
            if (!novr)
                tm_cache_put(TOR_DOC_CONSENSUS, doc.bytes, doc.len);
            free(boot->doc);
            boot->doc     = (char *) doc.bytes;
            boot->doc_len = doc.len;
            if (tm_consensus_parse(&boot->cons, boot->doc, boot->doc_len))
                return -1;
            int64_t now = tm_now_sec(); /* clock interface (ADR-013) */
            if (now < boot->cons.valid_after || now >= boot->cons.valid_until)
            {
                tm_log(TM_LOG_W, "consensus outside its validity window");
                tm_consensus_free(&boot->cons);
                return -1;
            }
        }
    }
    { /* quorum of authority signatures over the document we settled on */
        int ok = tm_consensus_verify(&boot->cons, &boot->keys);
        if (sigs_ok)
            *sigs_ok = ok;
        int known =
            boot->keys.n < tm_n_authorities ? boot->keys.n : tm_n_authorities;
        if (!known)
            known = 1;
        if (ok * 2 <= known) /* majority = more than half
                              * (computing-consensus.md:7, netdoc.md) */
        {
            tm_consensus_free(&boot->cons);
            return -1;
        }
    }
    boot->loaded = 1;
    return 0;
}

int
tm_boot_fetch_mds (tm_bootstrap * boot, const int * idx, int n,
                   tm_microdesc * out)
{
    static uint8_t(*digs)[32];
    static int cap;
    if (n > cap)
    {
        uint8_t(*nd)[32] = tm_realloc(digs, (size_t) n * 32);
        if (!nd)
            return -1; /* keep old digs/cap consistent */
        digs = nd;
        cap  = n;
    }
    int nd = 0;
    for (int i = 0; i < n; i++)
    {
        tm_cons_relay * relay = &boot->cons.relays[idx[i]];
        memcpy(digs[nd], relay->mdigest, 32);
        nd++;
    }
    if (!nd)
        return -1;
    int novr;
    (void) tm_dir_get_overrides(&novr);
    return tm_microdesc_fetch((const uint8_t(*)[32]) digs, nd, out,
                              novr ? 0 : 1);
}

int
tm_boot_fetch_one_md (tm_consensus * cons, int idx, tm_microdesc * out)
{
    uint8_t dig[32];
    memcpy(dig, cons->relays[idx].mdigest, 32);
    int novr;
    (void) tm_dir_get_overrides(&novr);
    return tm_microdesc_fetch((const uint8_t(*)[32]) & dig, 1, out,
                              novr ? 0 : 1);
}

void
tm_boot_free (tm_bootstrap * boot)
{
    tm_consensus_free(&boot->cons);
    tm_authkeys_free(&boot->keys);
    free(boot->doc);
    memset(boot, 0, sizeof *boot);
}
