/* tormin — circuit construction.
 * Path selection drive + channel setup + CREATE2/EXTEND2 state machine with
 * a synchronous retry loop (docs/torspec/spec/tor-spec/creating-circuits.md).
 * Session/stream machinery lives in client.c. */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "client.h"
#include "../path-spec/pathsel.h"
#include "ntor.h"
#include "relaymsg.h"
#include "crypto.h"
#include "../common/util.h"
#include "tls.h"
#include "../common/proto.h"
#include "client_internal.h"

static int
open_channel (tm_client * c, const char * ip, uint16_t port,
              const uint8_t ed[32])
{
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0)
        return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&cn) == 0)
    {
        if (tm_mono_ms() - t0 > CH_CONNECT_TIMEOUT_MS)
        {
            tm_sock_close(cn.fd);
            return -1;
        }
        tm_sock_pending_data(cn.fd, POLL_STEP_MS);
    }
    if (tm_conn_connect_poll(&cn) < 0)
    {
        tm_sock_close(cn.fd);
        return -1;
    }
    tm_tls * tls = tm_tls_new(c->tlsctx, cn.fd, 0, NULL);
    if (!tls)
    {
        tm_sock_close(cn.fd);
        return -1;
    }
    tm_chan * ch = tm_chan_new_client(tls, ed);
    if (!ch)
    {
        tm_tls_free(tls);
        tm_sock_close(cn.fd);
        return -1;
    }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe))
        tm_chan_set_peer_ipv4(ch, ipbe);
    while (tm_mono_ms() - t0 < CH_SETUP_TIMEOUT_MS)
    {
        int st = tm_chan_pump(ch);
        if (st == TM_CH_OPEN)
        {
            c->chan = ch;
            return 0;
        }
        if (st == TM_CH_ERR)
        {
            tm_chan_free(ch);
            return -1;
        }
        tm_sock_pending_data(tm_chan_fd(ch), 10);
    }
    tm_chan_free(ch);
    return -1;
}

static int
extend_hop (tm_client * c, int hop /*1-based*/, tm_cons_relay * target,
            tm_microdesc * tmd)
{
    tm_ntor_cstate  cs;
    tm_ntor3_cstate cs3;
    int    use3 = tmd->has_ed && !tmd->has_rsa_digest; /* method>=37: ed only */
    tm_buf hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cs3, tmd->ntor_onion, tmd->ed_pub, &hd)
             : tm_ntor_client_create(&cs, tmd->rsa_id_digest, tmd->ntor_onion,
                                     &hd))
    {
        tm_buf_free(&hd);
        return -1;
    }
    tm_buf body;
    tm_buf_init(&body);
    /* link specifiers in spec-preferred order [00],[02],[03] —
     * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND */
    tm_buf_putc(&body, 3); /* N_LINK_SPECIFIERS */
    tm_buf_putc(&body, TOR_LS_IPV4);
    tm_buf_putc(&body, 6);
    uint32_t ipbe = 0;
    tm_ip4_parse(target->address, &ipbe);
    tm_buf_put(&body, &ipbe, 4); /* raw octets: already network order */
    tm_buf_put_be(&body, target->orport, 2);
    tm_buf_putc(&body, TOR_LS_DIGEST);
    tm_buf_putc(&body, 20);
    tm_buf_put(&body, target->digest,
               20); /* r-line identity = SHA1(DER(rsa)) */
    tm_buf_putc(&body, TOR_LS_ED25519);
    tm_buf_putc(&body, 32);
    tm_buf_put(&body, tmd->ed_pub, 32);
    tm_buf_put_be(&body, use3 ? TOR_HTYPE_NTOR_V3 : TOR_HTYPE_NTOR, 2);
    tm_buf_put_be(&body, hd.len, 2);
    tm_buf_put(&body, hd.b, hd.len);
    size_t hlen_saved = hd.len;
    tm_buf_free(&hd);

    c->ext2_done = 0;
    int     dest = hop - 1; /* current last hop (1-based for wrap) */
    int64_t ts0  = tm_mono_ms();
    tm_log(TM_LOG_D, "EXTEND2->%s %s:%u htype=%d hlen=%zu (dest=%d)",
           target->nick, target->address, target->orport, use3 ? 3 : 2,
           hlen_saved, dest);
    /* docs/torspec/spec/tor-spec/relay-early.md: a client MUST use
     * RELAY_EARLY for the first cells of a circuit under construction;
     * EXTEND2 is only ever meaningful inside RELAY_EARLY */
    int early = 1;
    if (send_relay(c, TM_RELAY_EXTEND2, dest, 0, body.b, body.len, early))
    {
        tm_buf_free(&body);
        return -1;
    }
    tm_buf_free(&body);
    int wr = wait_pred(c, &c->ext2_done, EXTEND_WAIT_MS);
    if (wr)
    {
        tm_log(TM_LOG_D, "ext dest=%d wait=%d in %lldms", dest, wr,
               (long long) (tm_mono_ms() - ts0));
        return -1;
    }
    /* EXTENDED2 body = HLEN(2)|HDATA */
    if (c->ext2_len < 2)
        return -1;
    size_t hl = (size_t) ((c->ext2[0] << 8) | c->ext2[1]);
    if (c->ext2_len < 2 + hl)
        return -1;
    uint8_t keys[TM_NTOR_KEYS_LEN];
    int     frc = use3 ? tm_ntor3_client_finish(&cs3, c->ext2 + 2, hl, keys)
                       : tm_ntor_client_finish(&cs, c->ext2 + 2, hl, keys);
    tm_log(TM_LOG_D, "EXTENDED2 dest=%d hl=%zu finish_rc=%d in %lldms", dest,
           hl, frc, (long long) (tm_mono_ms() - ts0));
    if (frc)
        return -1;
    return tm_circuit_append_hop(c->circ, keys, tmd->rsa_id_digest);
}

int
tm_client_build (tm_client * c, uint16_t want_port, int timeout_ms)
{
    int64_t deadline = tm_mono_ms() + timeout_ms;
    for (int attempt = 0; attempt < BUILD_MAX_ATTEMPTS; attempt++)
    {
        tm_cons_relay * sel[3] = {0, 0, 0};
        tm_microdesc    md[3];
        memset(md, 0, sizeof md);
        int fail = 0;
        for (int role = 0; role < 3 && !fail; role++)
        {
            /* 64 weighted candidates per role (no mds) and ONE batched search
               per URL of b64 digests - avoids one connection per candidate
               under directory rate limiting */
            int cand[CANDIDATE_POOL];
            int nc = 0;
            int banacc[3], nb2 = 0;
            for (int k = 0; k < 3; k++)
                if (sel[k])
                    banacc[nb2++] = (int) (sel[k] - c->boot->cons.r);
            for (int g = 0; g < CANDIDATE_PICK_TRIALS && nc < CANDIDATE_POOL;
                 g++)
            {
                int all[CANDIDATE_POOL + 3];
                int nall = 0; /* bans + already sampled */
                for (int k = 0; k < nb2 && nall < CANDIDATE_POOL + 3; k++)
                    all[nall++] = banacc[k];
                for (int k = 0; k < nc && nall < CANDIDATE_POOL + 3; k++)
                    all[nall++] = cand[k];
                int p = tm_path_pick_one(&c->boot->cons, role, want_port, all,
                                         nall);
                if (p < 0)
                    break;
                int dup = 0;
                for (int k = 0; k < nc; k++)
                    if (cand[k] == p)
                        dup = 1;
                if (dup)
                    continue;
                cand[nc++] = p;
            }
            if (!nc)
            {
                fail = 1;
                break;
            }
            tm_microdesc * ms = tm_calloc(sizeof *ms * (size_t) nc);
            tm_boot_fetch_mds(c->boot, cand, nc, ms);
            int tc = -1;
            for (int t = 0; t < nc && tc < 0; t++)
            {
                if (!ms[t].has_ntor || !ms[t].has_ed)
                    continue;
                /* exit eligibility via the full policy engine (policy.h):
                 * ADR-011 - eligible ONLY if the summary lists the wanted
                 * port; an md with no p-line fails closed inside the engine
                 * ("no policy lines: not an exit"). With want_port 0
                 * (--build-only) there is no port to guess: no filter. */
                if (role == 2 && want_port &&
                    !tm_policy_allows_public_port(&ms[t].pol, want_port))
                    continue;
                tc = t;
            }
            if (tc < 0)
            {
                tm_log(TM_LOG_D, "role %d: %d candidates, no valid md", role,
                       nc);
                for (int t = 0; t < nc; t++)
                    tm_microdesc_free(&ms[t]);
                free(ms);
                fail = 1;
                break;
            }
            tm_log(TM_LOG_D, "role %d: %d candidates, tc=%d ok", role, nc, tc);
            sel[role] = &c->boot->cons.r[cand[tc]];
            md[role]  = ms[tc];
            for (int t = 0; t < nc; t++)
                if (t != tc)
                    tm_microdesc_free(&ms[t]);
            free(ms);
        }
        if (fail)
        {
            tm_log(TM_LOG_D, "path selection failed (attempt)");
            for (int i = 0; i < 3; i++)
                tm_microdesc_free(&md[i]); /* not yet owned */
            if (tm_mono_ms() > deadline)
                return -1;
            continue;
        }
        /* housekeeping: mds transfer to the client */
        c->hops[0] = sel[0];
        c->hops[1] = sel[1];
        c->hops[2] = sel[2];
        for (int i = 0; i < 3; i++)
        {
            tm_microdesc_free(&c->md[i]);
            c->md[i] = md[i];
        }

        if (open_channel(c, sel[0]->address, sel[0]->orport, c->md[0].ed_pub))
        {
            tm_log(TM_LOG_D, "channel failed to %s %s:%u", sel[0]->nick,
                   sel[0]->address, sel[0]->orport);
            continue;
        }
        c->circ   = tm_circuit_new_client();
        c->circid = tm_chan_new_circid(c->chan);

        /* CREATE2 hop1 - ntor-v3 whenever only ed25519 exists (method 38):
         * docs/torspec/spec/tor-spec/create-created-cells.md */
        tm_ntor_cstate  cs;
        tm_ntor3_cstate cs3;
        int             use3 = 0;
        tm_buf          hd;
        tm_buf_init(&hd);
        use3 = c->md[0].has_ed && !c->md[0].has_rsa_digest;
        if (use3 ? tm_ntor3_client_create(&cs3, c->md[0].ntor_onion,
                                          c->md[0].ed_pub, &hd)
                 : tm_ntor_client_create(&cs, c->md[0].rsa_id_digest,
                                         c->md[0].ntor_onion, &hd))
        {
            tm_buf_free(&hd);
            tm_client_destroy_circuit(c);
            return -1;
        }
        tm_buf cb;
        tm_buf_init(&cb);
        tm_buf_put_be(&cb, use3 ? TOR_HTYPE_NTOR_V3 : TOR_HTYPE_NTOR, 2);
        tm_buf_put_be(&cb, hd.len, 2);
        tm_buf_put(&cb, hd.b, hd.len);
        tm_buf_free(&hd); /* skin copied into cb; hd no longer needed */
        if (tm_chan_send_cell(c->chan, c->circid, TM_CMD_CREATE2, cb.b, cb.len))
        {
            tm_buf_free(&cb);
            tm_client_destroy_circuit(c);
            return -1;
        }
        tm_buf_free(&cb);

        /* wait for CREATED2 */
        uint8_t keys[TM_NTOR_KEYS_LEN];
        int     got = 0, bad = 0;
        int64_t t0 = tm_mono_ms();
        while (!got && !bad && tm_mono_ms() - t0 < CREATED2_WAIT_MS)
        {
            tm_chan_pump(c->chan);
            tm_cell cell;
            int     r = tm_chan_next_cell(c->chan, &cell);
            if (r == 1)
            {
                if ((cell.cmd == TM_CMD_RELAY ||
                     cell.cmd == TM_CMD_RELAY_EARLY) &&
                    !got)
                {
                    uint8_t pl[TM_RELAY_BODY_LEN];
                    int     fh = 0;
                    if (tm_circuit_unwrap_back(c->circ, cell.body.b,
                                               TM_RELAY_BODY_LEN, &fh, pl) == 1)
                    {
                        uint8_t         rc2;
                        uint16_t        s2;
                        const uint8_t * dd;
                        size_t          dl2;
                        int             rec2;
                        /* first-hop create failure: an unrecognized relay cell
                           (circuit construction:
                           docs/torspec/spec/tor-spec/creating-circuits.md;
                             * a DESTROY seen here means some hop refused to
                           extend) */
                        if (tm_relay_decode(pl, sizeof pl, &rc2, &s2, &dd, &dl2,
                                            &rec2) == 0 &&
                            rc2 == TM_RELAY_DATA && !rec2)
                        {
                            tm_log(TM_LOG_D, "CREATE_FAILED hop1 reason=%d",
                                   dd[0]);
                            bad = 1;
                            break;
                        }
                    }
                }
                if (cell.cmd == TM_CMD_CREATED2 && cell.circid == c->circid &&
                    cell.body.len >= 2)
                {
                    size_t hl =
                        (size_t) ((cell.body.b[0] << 8) | cell.body.b[1]);
                    int frc = -99;
                    if (cell.body.len >= 2 + hl)
                        frc = use3 ? tm_ntor3_client_finish(
                                         &cs3, cell.body.b + 2, hl, keys)
                                   : tm_ntor_client_finish(&cs, cell.body.b + 2,
                                                           hl, keys);
                    tm_log(TM_LOG_D,
                           "CREATED2 from %s: hl=%zu bodylen=%zu finish_rc=%d",
                           sel[0]->nick, hl, cell.body.len, frc);
                    if (frc == 0)
                        got = 1;
                    else
                        bad = 1;
                }
                else if (cell.cmd == TM_CMD_DESTROY)
                {
                    tm_log(TM_LOG_D, "DESTROY from %s cid=%08x", sel[0]->nick,
                           cell.circid);
                    bad = 1;
                }
                else
                    tm_log(TM_LOG_D,
                           "cell cmd=%d cid=%08x while awaiting CREATED2",
                           cell.cmd, cell.circid);
                tm_cell_free(&cell);
            }
            else
            {
                if (tm_chan_pump(c->chan) == TM_CH_ERR)
                    bad = 1;
                tm_sock_pending_data(tm_chan_fd(c->chan), 10);
            }
        }
        if (!got)
        {
            tm_log(TM_LOG_D, "CREATED2 missing from %s", sel[0]->nick);
            tm_client_destroy_circuit(c);
            continue;
        }
        if (tm_circuit_append_hop(c->circ, keys, c->md[0].rsa_id_digest))
        {
            tm_client_destroy_circuit(c);
            continue;
        }
        c->up = 1;
        /* docs/torspec/spec/tor-spec/flow-control.md */
        c->pack_window = c->deliv_window =
            TM_CIRC_WINDOW; /* flow-control default */
        c->out_data = c->in_data = 0;
        memset(c->trig_fwd, 0, TM_SHA1_LEN);
        memset(c->trig_bwd, 0, TM_SHA1_LEN);
        if (extend_hop(c, 2, c->hops[1], &c->md[1]))
        {
            tm_log(TM_LOG_D, "extend to middle failed (%s)", c->hops[1]->nick);
            tm_client_destroy_circuit(c);
            continue;
        }
        if (extend_hop(c, 3, c->hops[2], &c->md[2]))
        {
            tm_log(TM_LOG_D, "extend to exit failed (%s)", c->hops[2]->nick);
            tm_client_destroy_circuit(c);
            continue;
        }
        tm_log(TM_LOG_N, "circuit: %s -> %s -> %s", c->hops[0]->nick,
               c->hops[1]->nick, c->hops[2]->nick);
        return 0;
    }
    return -1;
}
