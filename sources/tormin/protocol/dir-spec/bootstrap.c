/**
 * @file
 * @brief Cold-start fetch order: authority key union, live consensus with
 * signature quorum, microdesc batches.
 * Terminology: HTTPS (HTTP Secure), ORPort (Onion Router Port), netdoc
 * (Tor's line-oriented document format), and ADR (architecture decision
 * record) are used below.
 * Implements the client download order: authority key certificates first
 * (union of every cached /tor/keys/all view,
 * docs/decisions/ADR-005-keys-all-union.md), then a live consensus gated on
 * the validity window and a signature-row majority, then microdescriptors on
 * demand. Fallback dirs (HTTPS on ORPorts)
 * are the last-resort transport. Installing an override set with
 * tm_dir_set_overrides() redirects every fetch to a mock directory and
 * bypasses the cache, the key union and the fallback sweep alike.
 * @par Spec
 * - docs/torspec/spec/dir-spec/client-operation.md#download-ns: client
 *   download order.
 * - docs/torspec/spec/dir-spec/computing-consensus.md: signature majority.
 * - docs/torspec/spec/dir-list-spec.md#dir-list-spec.txt-2.4.1: fallback
 *   directory list format.
 * @par Invariants
 * The only mutable static storage is the digest scratch in tm_boot_fetch_mds:
 * function-local static uint8_t (*digs)[32] and static int cap, holding rows
 * for the last fetch_mds call. Only tm_boot_fetch_mds writes them, growing
 * the array by tm_realloc and setting cap to n when n exceeds cap; no teardown
 * resets them and they are read only by that function, on the calling thread.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "bootstrap.h"
#include "dirhttp.h"
#include "../common/proto.h"
#include "../common/util.h"
#include "../tor-spec/crypto.h"

int
tm_boot_init (tm_bootstrap * boot)
{
    memset(boot, 0, sizeof *boot);
    int n_overrides;
    (void) tm_dir_get_overrides(&n_overrides);
    if (!n_overrides)
    {
        tm_authkeys_init(&boot->keys);
        for (int i = 0; i < tm_n_authorities; i++)
        {
            char name[32];
            snprintf(name, sizeof name, TOR_DOC_KEYSALL_FMT, i);
            tm_buf doc;
            tm_buf_init(&doc);
            if (tm_cache_get(name, &doc) == 0)
            {
                tm_authkeys fresh;
                tm_authkeys_init(&fresh);
                if (tm_authkeys_parse(&fresh, (char *) doc.bytes, doc.len) == 0)
                    tm_authkeys_merge(&boot->keys, &fresh);
                tm_authkeys_free(&fresh);
            }
            tm_buf_free(&doc);
        }
        /* majority = MORE than half
         * (docs/torspec/spec/dir-spec/computing-consensus.md) */
        int need = tm_n_authorities / 2 + 1;
        if (boot->keys.n >= need)
            return 0;
    }
    return tm_authkeys_fetch(&boot->keys);
}

/**
 * @brief Fetch a document from the authorities under one requested deadline,
 * then sweep fallback dirs over TLS.
 * @param dst Body buffer (in/out; expected empty; receives the selected body
 *            by append. Each failed fallback attempt sets dst->len to 0,
 *            discarding the readable length of earlier appended bytes without
 *            releasing storage. Authority and fallback append results are not
 *            propagated).
 * @param path Request URL (in; issued unchanged to every authority and
 *             fallback).
 * @param budget_ms Requested schedule budget (in; milliseconds; authority
 *                  attempt slices are capped at DIR_ATTEMPT_MAX_MS. Fallback
 *                  slices have DIR_ATTEMPT_FLOOR_MS and can extend past the
 *                  requested deadline).
 * @return 0 on the first qualifying 200: an authority body or the fallback
 *         accumulated buffer whose length is greater than DIR_BODY_MIN_OK.
 *         -1 when the authority rounds and fallback sweep come up empty,
 *         including an early return after the first round when at most 1000 ms
 *         remain before the deadline. The fallback sweep tries at most 24
 *         entries, capped by tm_n_fallbacks and by the deadline.
 */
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
            int    status = 0;
            tm_buf body;
            tm_buf_init(&body);
            int rc =
                tm_http_get(tm_authorities[i].ip, tm_authorities[i].dirport,
                            path, &body, &status, (int) left);
            if (rc == 0 && status == 200 && body.len > DIR_BODY_MIN_OK)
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
            tm_sleep_ms((int) nap);
        }
    }
    /* fallback dirs: try up to 24 entries from a random offset
     * (privacy: not always the same ones). The list format is
     * docs/torspec/spec/dir-list-spec.md#dir-list-spec.txt-2.4.1 and fetching
     * guidance is docs/torspec/spec/dir-spec/client-operation.md#download-ns;
     * serving HTTPS on the ORPort is an implementation choice of the mirror,
     * not a spec requirement
     */
    {
        unsigned rand_offset = 0;
        tm_rand(&rand_offset, sizeof rand_offset);
        for (int k = 0; k < 24 && k < tm_n_fallbacks && tm_mono_ms() < deadline;
             k++)
        {
            const tm_fallback * fallback =
                &tm_fallback_dirs[(int) ((rand_offset + (unsigned) k) %
                                         (unsigned) tm_n_fallbacks)];
            int64_t left = deadline - tm_mono_ms();
            if (left > DIR_ATTEMPT_MAX_MS)
                left = DIR_ATTEMPT_MAX_MS;
            if (left < DIR_ATTEMPT_FLOOR_MS)
                left = DIR_ATTEMPT_FLOOR_MS;
            int status = 0;
            if (tm_https_get(fallback->ip, fallback->orport, path, dst, &status,
                             (int) left) == 0 &&
                status == 200 && dst->len > DIR_BODY_MIN_OK)
                return 0;
            dst->len = 0;
        }
    }
    return -1;
}

/**
 * @brief GET the live consensus: test overrides when installed, else the
 * authority/fallback schedule.
 * @param dst Document buffer (in/out; the first override response with
 *            tm_http_get == 0 and status == 200 wins. Any failed override
 *            attempt can leave appended response bytes in dst; they are not
 *            reset).
 * @param budget_ms Schedule deadline (in; milliseconds; unused on the override
 *                  path, which budgets each try with DIRECT_FETCH_MS).
 * @return 0 when an override attempt has tm_http_get == 0 and status == 200,
 *         or when the production schedule returns a qualifying body; -1 when
 *         every try failed (window and signature gates live in
 *         tm_boot_load_consensus). Override acceptance does not require
 *         DIR_BODY_MIN_OK.
 */
static int
fetch_consensus (tm_buf * dst, int budget_ms)
{
    int            n_overrides;
    const tm_dir * overrides = tm_dir_get_overrides(&n_overrides);
    const char *   path      = TOR_DIR_CONSENSUS_MD;
    if (n_overrides)
    {
        for (int i = 0; i < n_overrides; i++)
        {
            int status = 0;
            if (tm_http_get(overrides[i].ip, overrides[i].port, path, dst,
                            &status, DIRECT_FETCH_MS) == 0 &&
                status == 200)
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
    int n_overrides;
    (void) tm_dir_get_overrides(&n_overrides);

    /* 1) cached document still inside its validity window?
     * (live consensus:
     * docs/torspec/spec/dir-spec/client-operation.md#download-ns)
     */
    int from_cache = 0;
    if (!n_overrides)
    {
        tm_buf doc;
        tm_buf_init(&doc);
        if (tm_cache_get(TOR_DOC_CONSENSUS, &doc) == 0 && doc.len > 10000)
        {
            boot->doc     = (char *) doc.bytes;
            boot->doc_len = doc.len;
            if (tm_consensus_parse(&boot->cons, boot->doc, boot->doc_len) == 0)
            {
                /* clock interface:
                 * docs/decisions/ADR-013-backend-interfaces.md */
                int64_t now = tm_now_sec();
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
            if (!n_overrides)
                tm_cache_put(TOR_DOC_CONSENSUS, doc.bytes, doc.len);
            free(boot->doc);
            boot->doc     = (char *) doc.bytes;
            boot->doc_len = doc.len;
            if (tm_consensus_parse(&boot->cons, boot->doc, boot->doc_len))
                return -1;
            /* clock interface:
             * docs/decisions/ADR-013-backend-interfaces.md */
            int64_t now = tm_now_sec();
            if (now < boot->cons.valid_after || now >= boot->cons.valid_until)
            {
                tm_log(TM_LOG_W, "consensus outside its validity window");
                tm_consensus_free(&boot->cons);
                return -1;
            }
        }
    }
    { /* verified signature rows over the document we settled on */
        int valid_sigs = tm_consensus_verify(&boot->cons, &boot->keys);
        if (sigs_ok)
            *sigs_ok = valid_sigs;
        int known =
            boot->keys.n < tm_n_authorities ? boot->keys.n : tm_n_authorities;
        if (!known)
            known = 1;
        /* strict majority of the known-row count:
         * docs/torspec/spec/dir-spec/computing-consensus.md and
         * docs/torspec/spec/dir-spec/netdoc.md#signing */
        if (valid_sigs * 2 <= known)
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
    static uint8_t (*digs)[32];
    static int cap;
    if (n > cap)
    {
        uint8_t (*new_digs)[32] = tm_realloc(digs, (size_t) n * 32);
        if (!new_digs)
            return -1; /* keep old digs/cap consistent */
        digs = new_digs;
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
    int n_overrides;
    (void) tm_dir_get_overrides(&n_overrides);
    return tm_microdesc_fetch((const uint8_t (*)[32]) digs, nd, out,
                              n_overrides ? 0 : 1);
}

int
tm_boot_fetch_one_md (tm_consensus * cons, int idx, tm_microdesc * out)
{
    uint8_t dig[32];
    memcpy(dig, cons->relays[idx].mdigest, 32);
    int n_overrides;
    (void) tm_dir_get_overrides(&n_overrides);
    return tm_microdesc_fetch((const uint8_t (*)[32]) & dig, 1, out,
                              n_overrides ? 0 : 1);
}

void
tm_boot_free (tm_bootstrap * boot)
{
    tm_consensus_free(&boot->cons);
    tm_authkeys_free(&boot->keys);
    free(boot->doc);
    memset(boot, 0, sizeof *boot);
}
