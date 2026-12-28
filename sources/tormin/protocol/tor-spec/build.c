/**
 * @file
 * @brief Circuit construction: relay selection, guard channel setup and the
 * CREATE2/EXTEND2 state machine with a synchronous retry loop.
 *
 * Picks three weighted consensus relays (guard, middle, exit), opens a channel
 * to the guard, CREATE2s the guard, then EXTEND2s through the middle and the
 * exit. The loop retries path-selection, channel, CREATED2, hop-append and
 * extension failures up to BUILD_MAX_ATTEMPTS; first-hop CREATE2 creation/send
 * failures return immediately. The deadline is checked only after
 * path-selection failures; individual channel and handshake waits use their
 * own fixed budgets. Every call runs on the caller thread and pumps the
 * channel while waiting. Exit selection applies the full exit-policy engine
 * when want_port is nonzero (docs/decisions/ADR-011-exit-policy.md).
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/creating-circuits.md#creating-circuits
 * - docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND
 * - docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3
 * - docs/torspec/spec/tor-spec/relay-early.md#handling-relay-early-cells
 * - docs/torspec/spec/tor-spec/flow-control.md#flow-control
 * @note Handshake and link-specifier tm_buf append results are ignored; growth
 * failure is not reported and can produce partial CREATE2/EXTEND2 payloads.
 */
#include <stdlib.h>
#include <string.h>
#include "client.h"
#include "client_internal.h"
#include "crypto.h"
#include "ntor.h"
#include "relaymsg.h"
#include "tls.h"
#include "../path-spec/pathsel.h"
#include "../common/util.h"
#include "../common/proto.h"

/* ---------- guard channel ---------- */

/**
 * @brief Connect the guard ORPort (onion router port) and bring up one
 * channel.
 * Performs a non-blocking connect, TLS attach and channel handshake. The
 * connect loop uses CH_CONNECT_TIMEOUT_MS; the setup loop uses
 * CH_SETUP_TIMEOUT_MS as a total elapsed-time budget from the same t0, not a
 * fresh timeout.
 * @param cli Owns the published channel slot (in/out; cli->chan set only once
 *            the channel reaches TM_CH_OPEN).
 * @param ip Guard address from the consensus (in; dotted IPv4 string).
 * @param port Guard ORPort (in; host order).
 * @param ed Guard Ed25519 identity key (in; 32 bytes, bound to the new
 *           channel).
 * @return 0 once the channel reaches TM_CH_OPEN; -1 on connect failure, connect
 * or setup timeout, allocation failure, or handshake abort. A channel created
 * for the attempt is freed on failure and cli->chan is left untouched.
 * @note Timeout checks are between polls; a connect or TM_CH_OPEN result that
 * arrives after the budget can still be accepted.
 * @note Once tm_tls_new() stores cn.fd, this function never closes it again.
 * Failures after channel creation and normal channel teardown both leave the
 * socket open; only failures before or at tm_chan_new_client() close it.
 */
static int
open_channel (tm_client * cli, const char * ip, uint16_t port,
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
    tm_tls * tls = tm_tls_new(cli->tlsctx, cn.fd, 0, NULL);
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
            cli->chan = ch;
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

/* ---------- EXTEND2 ---------- */

/**
 * @brief EXTEND2 the circuit by one hop: pack the link specifiers and ntor
 * handshake payload, send RELAY_EARLY to the current last hop, wait for
 * EXTENDED2 and append the derived hop keys.
 * The handshake envelope contains HTYPE (handshake type), HLEN (handshake
 * data length) and HDATA (handshake data). The EXTEND2 body starts with NSPEC
 * (number of link specifiers); each entry contains LSTYPE (link specifier
 * type), LSLEN (link specifier length) and LSPEC (link specifier value).
 * @param cli Circuit extended on success (in/out; gains the hop via
 *            tm_circuit_append_hop). ext2_done is reset before sending;
 *            wrapping, sending and waiting can advance circuit/channel state
 *            even when this function returns -1.
 * @param hop Final 1-based position of the new hop (in; cells are wrapped
 *            toward hop minus 1).
 * @param target Consensus relay to extend to (in; address, ORPort, identity
 *               digest and nick; borrowed from the consensus).
 * @param tmd Its microdescriptor (in; ntor onion key, Ed25519/RSA identity
 *            fields and presence flags; Ed25519 present without an RSA digest
 *            selects ntor-v3).
 * @return 0 once the hop keys are appended; -1 on ntor-create or send failure,
 * a wait/timeout/pump error, malformed or missing EXTENDED2, ntor-finish
 * failure, or hop-append failure. wait_pred() timeout and pump errors are
 * mapped to -1.
 * @note Handshake selection follows
 * docs/decisions/ADR-003-ntor-v3-mandatory.md.
 * Version selection uses presence flags alone, not the consensus method.
 */
static int
extend_hop (tm_client * cli, int hop /*1-based*/, tm_cons_relay * target,
            tm_microdesc * tmd)
{
    tm_ntor_cstate  cs;
    tm_ntor3_cstate cs3;
    /* Ed25519 without an RSA digest selects ntor-v3 (ADR-003). */
    int    use3 = tmd->has_ed && !tmd->has_rsa_digest;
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
    /* Included link specifiers in spec-preferred order [00], [02], [03]:
     * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND */
    tm_buf_putc(&body, 3); /* NSPEC: number of link specifiers. */
    tm_buf_putc(&body, TOR_LS_IPV4);
    tm_buf_putc(&body, 6);
    uint32_t ipbe = 0;
    tm_ip4_parse(target->address, &ipbe);
    /* The IPv4 octets are already in network byte order. */
    tm_buf_put(&body, &ipbe, 4);
    tm_buf_put_be(&body, target->orport, 2);
    tm_buf_putc(&body, TOR_LS_DIGEST);
    tm_buf_putc(&body, 20);
    /* Consensus r-line identity = SHA-1 of the RSA identity key's
       Distinguished Encoding Rules (DER) encoding. */
    tm_buf_put(&body, target->digest, 20);
    tm_buf_putc(&body, TOR_LS_ED25519);
    tm_buf_putc(&body, 32);
    tm_buf_put(&body, tmd->ed_pub, 32);
    tm_ntor_pack_hdata(&body, use3, &hd);
    size_t hlen_saved = hd.len;
    tm_buf_free(&hd);

    cli->ext2_done = 0;
    int     dest   = hop - 1; /* current last hop (1-based for wrap) */
    int64_t ts0    = tm_mono_ms();
    tm_log(TM_LOG_D, "EXTEND2->%s %s:%u htype=%d hlen=%zu (dest=%d)",
           target->nick, target->address, target->orport, use3 ? 3 : 2,
           hlen_saved, dest);
    /* clients MUST use RELAY_EARLY for EXTEND/EXTEND2 while a circuit is
       under construction:
       docs/torspec/spec/tor-spec/relay-early.md#handling-relay-early-cells */
    int early = 1;
    if (send_relay(cli, TM_RELAY_EXTEND2, dest, 0, body.bytes, body.len, early))
    {
        tm_buf_free(&body);
        return -1;
    }
    tm_buf_free(&body);
    int wr = wait_pred(cli, &cli->ext2_done, EXTEND_WAIT_MS);
    if (wr)
    {
        tm_log(TM_LOG_D, "ext dest=%d wait=%d in %lldms", dest, wr,
               (long long) (tm_mono_ms() - ts0));
        return -1;
    }
    /* EXTENDED2 body = HLEN (2 octets) | HDATA. */
    if (cli->ext2_len < 2)
        return -1;
    size_t hl = (size_t) ((cli->ext2[0] << 8) | cli->ext2[1]);
    if (cli->ext2_len < 2 + hl)
        return -1;
    uint8_t keys[TM_NTOR_KEYS_LEN];
    int     frc = use3 ? tm_ntor3_client_finish(&cs3, cli->ext2 + 2, hl, keys)
                       : tm_ntor_client_finish(&cs, cli->ext2 + 2, hl, keys);
    tm_log(TM_LOG_D, "EXTENDED2 dest=%d hl=%zu finish_rc=%d in %lldms", dest,
           hl, frc, (long long) (tm_mono_ms() - ts0));
    if (frc)
        return -1;
    return tm_circuit_append_hop(cli->circ, keys, tmd->rsa_id_digest);
}

/* ---------- circuit build ---------- */

int
tm_client_build (tm_client * cli, uint16_t want_port, int timeout_ms)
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
                    banacc[nb2++] = (int) (sel[k] - cli->boot->cons.relays);
            for (int trial = 0;
                 trial < CANDIDATE_PICK_TRIALS && nc < CANDIDATE_POOL; trial++)
            {
                int all[CANDIDATE_POOL + 3];
                int nall = 0; /* bans + already sampled */
                for (int k = 0; k < nb2 && nall < CANDIDATE_POOL + 3; k++)
                    all[nall++] = banacc[k];
                for (int k = 0; k < nc && nall < CANDIDATE_POOL + 3; k++)
                    all[nall++] = cand[k];
                int pick = tm_path_pick_one(&cli->boot->cons, role, want_port,
                                            all, nall);
                if (pick < 0)
                    break;
                int dup = 0;
                for (int k = 0; k < nc; k++)
                    if (cand[k] == pick)
                        dup = 1;
                if (dup)
                    continue;
                cand[nc++] = pick;
            }
            if (!nc)
            {
                fail = 1;
                break;
            }
            tm_microdesc * ms = tm_calloc(sizeof *ms * (size_t) nc);
            if (!ms)
            {
                fail = 1;
                break;
            }
            tm_boot_fetch_mds(cli->boot, cand, nc, ms);
            int tc = -1;
            for (int idx = 0; idx < nc && tc < 0; idx++)
            {
                if (!ms[idx].has_ntor || !ms[idx].has_ed)
                    continue;
                /* exit eligibility via the full policy engine
                   (../dir-spec/policy.h); ADR-011: eligible ONLY if the
                   summary lists the wanted port; a microdescriptor with no
                   p-line (policy line) fails closed inside the engine ("no
                   policy lines: not an exit"). With want_port 0 (--build-only)
                   there is no port to guess: no filter. */
                if (role == 2 && want_port &&
                    !tm_policy_allows_public_port(&ms[idx].pol, want_port))
                    continue;
                tc = idx;
            }
            if (tc < 0)
            {
                tm_log(TM_LOG_D, "role %d: %d candidates, no valid md", role,
                       nc);
                for (int idx = 0; idx < nc; idx++)
                    tm_microdesc_free(&ms[idx]);
                free(ms);
                fail = 1;
                break;
            }
            tm_log(TM_LOG_D, "role %d: %d candidates, tc=%d ok", role, nc, tc);
            sel[role] = &cli->boot->cons.relays[cand[tc]];
            md[role]  = ms[tc];
            for (int idx = 0; idx < nc; idx++)
                if (idx != tc)
                    tm_microdesc_free(&ms[idx]);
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
        /* housekeeping: microdescriptors transfer to the client */
        cli->hops[0] = sel[0];
        cli->hops[1] = sel[1];
        cli->hops[2] = sel[2];
        for (int i = 0; i < 3; i++)
        {
            tm_microdesc_free(&cli->md[i]);
            cli->md[i] = md[i];
        }

        if (open_channel(cli, sel[0]->address, sel[0]->orport,
                         cli->md[0].ed_pub))
        {
            tm_log(TM_LOG_D, "channel failed to %s %s:%u", sel[0]->nick,
                   sel[0]->address, sel[0]->orport);
            continue;
        }
        cli->circ   = tm_circuit_new_client();
        cli->circid = tm_chan_new_circid(cli->chan);

        /* CREATE2 hop 1: ntor-v3 for an Ed25519-only identity (ADR-003):
         * docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3 */
        tm_ntor_cstate  cs;
        tm_ntor3_cstate cs3;
        int             use3 = 0;
        tm_buf          hd;
        tm_buf_init(&hd);
        use3 = cli->md[0].has_ed && !cli->md[0].has_rsa_digest;
        if (use3 ? tm_ntor3_client_create(&cs3, cli->md[0].ntor_onion,
                                          cli->md[0].ed_pub, &hd)
                 : tm_ntor_client_create(&cs, cli->md[0].rsa_id_digest,
                                         cli->md[0].ntor_onion, &hd))
        {
            tm_buf_free(&hd);
            tm_client_destroy_circuit(cli);
            return -1;
        }
        tm_buf cb;
        tm_buf_init(&cb);
        tm_ntor_pack_hdata(&cb, use3, &hd);
        tm_buf_free(&hd); /* skin copied into cb; hd no longer needed */
        if (tm_chan_send_cell(cli->chan, cli->circid, TM_CMD_CREATE2, cb.bytes,
                              cb.len))
        {
            tm_buf_free(&cb);
            tm_client_destroy_circuit(cli);
            return -1;
        }
        tm_buf_free(&cb);

        /* wait for CREATED2 */
        uint8_t keys[TM_NTOR_KEYS_LEN];
        int     got = 0, bad = 0;
        int64_t t0 = tm_mono_ms();
        while (!got && !bad && tm_mono_ms() - t0 < CREATED2_WAIT_MS)
        {
            tm_chan_pump(cli->chan);
            tm_cell cell;
            int     rc = tm_chan_next_cell(cli->chan, &cell);
            if (rc == 1)
            {
                if ((cell.cmd == TM_CMD_RELAY ||
                     cell.cmd == TM_CMD_RELAY_EARLY) &&
                    !got)
                {
                    uint8_t pl[TM_RELAY_BODY_LEN];
                    int     fh = 0;
                    if (tm_circuit_unwrap_back(cli->circ, cell.body.bytes,
                                               TM_RELAY_BODY_LEN, &fh, pl) == 1)
                    {
                        uint8_t         rc2;
                        uint16_t        s2;
                        const uint8_t * dd;
                        size_t          dl2;
                        int             rec2;
                        /* Inspect a relay payload while awaiting CREATED2.
                           A DESTROY cell is handled by the branch below. */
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
                if (cell.cmd == TM_CMD_CREATED2 && cell.circid == cli->circid &&
                    cell.body.len >= 2)
                {
                    size_t hl  = (size_t) ((cell.body.bytes[0] << 8) |
                                           cell.body.bytes[1]);
                    int    frc = -99;
                    if (cell.body.len >= 2 + hl)
                        frc = use3 ? tm_ntor3_client_finish(
                                         &cs3, cell.body.bytes + 2, hl, keys)
                                   : tm_ntor_client_finish(
                                         &cs, cell.body.bytes + 2, hl, keys);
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
                if (tm_chan_pump(cli->chan) == TM_CH_ERR)
                    bad = 1;
                tm_sock_pending_data(tm_chan_fd(cli->chan), 10);
            }
        }
        if (!got)
        {
            tm_log(TM_LOG_D, "CREATED2 missing from %s", sel[0]->nick);
            tm_client_destroy_circuit(cli);
            continue;
        }
        if (tm_circuit_append_hop(cli->circ, keys, cli->md[0].rsa_id_digest))
        {
            tm_client_destroy_circuit(cli);
            continue;
        }
        cli->up = 1;
        /* docs/torspec/spec/tor-spec/flow-control.md#flow-control */
        cli->pack_window = cli->deliv_window =
            TM_CIRC_WINDOW; /* flow-control default */
        cli->out_data = cli->in_data = 0;
        memset(cli->trig_fwd, 0, TM_SHA1_LEN);
        memset(cli->trig_bwd, 0, TM_SHA1_LEN);
        if (extend_hop(cli, 2, cli->hops[1], &cli->md[1]))
        {
            tm_log(TM_LOG_D, "extend to middle failed (%s)",
                   cli->hops[1]->nick);
            tm_client_destroy_circuit(cli);
            continue;
        }
        if (extend_hop(cli, 3, cli->hops[2], &cli->md[2]))
        {
            tm_log(TM_LOG_D, "extend to exit failed (%s)", cli->hops[2]->nick);
            tm_client_destroy_circuit(cli);
            continue;
        }
        tm_log(TM_LOG_N, "circuit: %s -> %s -> %s", cli->hops[0]->nick,
               cli->hops[1]->nick, cli->hops[2]->nick);
        return 0;
    }
    return -1;
}
