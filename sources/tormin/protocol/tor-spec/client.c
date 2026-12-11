/* tormin - client session core: stream open/data/close (BEGIN,
 * CONNECTED, DATA, END), window flow control with SENDMEs, RESOLVE
 * hostname lookup and circuit teardown.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/tor-spec/opening-streams.md, closing-streams.md,
 *   flow-control.md, remote-hostname-lookup.md, tearing-down-circuits.md
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "client.h"
#include "channel.h"
#include "circuit.h"
#include "relaymsg.h"
#include "ntor.h"
#include "../path-spec/pathsel.h"
#include "crypto.h"
#include "../common/util.h"
#include "../common/proto.h"
#include "tls.h"

#include "client_internal.h"

tm_client *
tm_client_new (tm_bootstrap * boot)
{
    tm_client * c = tm_calloc(sizeof *c);
    if (!c)
        return NULL;
    c->boot     = boot;
    c->next_sid = 1;
    c->tlsctx   = tm_tls_client_ctx();
    return c;
}

void
tm_client_free (tm_client * cli)
{
    if (!cli)
        return;
    tm_client_destroy_circuit(cli);
    while (cli->streams)
    { /* circuits are gone: no END cells */
        tm_stream * nx = cli->streams->next;
        tm_buf_free(&cli->streams->rx);
        free(cli->streams);
        cli->streams = nx;
    }
    for (int i = 0; i < 3; i++)
        tm_microdesc_free(&cli->md[i]);
    if (cli->tlsctx)
        tm_tlsctx_free(cli->tlsctx);
    free(cli);
}

/* ---------- receive / dispatch ---------- */

static void flow_sendme_v1 (tm_client * cli);

static tm_stream *
find_stream (tm_client * cli, uint16_t sid)
{
    for (tm_stream * s = cli->streams; s; s = s->next)
        if (s->sid == sid)
            return s;
    return NULL;
}

static int
handle_relay_cell (tm_client * cli, const uint8_t * plain, int from_hop)
{
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * d;
    size_t          dl;
    int             rec;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec))
        return -1;
    switch (cmd)
    {
        case TM_RELAY_DATA:
        {
            tm_stream * s = find_stream(cli, sid);
            if (!s)
            {
                /* docs/torspec/spec/tor-spec/opening-streams.md: DATA for an
                 * unknown stream is a protocol error -> the circuit must be
                 * closed */
                tm_log(TM_LOG_W,
                       "DATA on unknown stream %u: tearing down circuit",
                       (unsigned) sid);
                cli->up = 0;
                return -1;
            }
            /* DATA before CONNECTED is queued:
               docs/torspec/spec/tor-spec/opening-streams.md#transmitting */
            if (dl && s->state < 2)
                tm_buf_put(&s->rx, d, dl); /* DATA before CONNECTED is queued */
            if (s->state < 2)
            {
                cli->in_data++;
                if (cli->in_data % TM_SENDME_INCR == 0)
                    tm_circuit_digest_at(cli->circ, from_hop, 1, cli->trig_bwd);
                if (cli->deliv_window)
                    cli->deliv_window--;
                if (cli->deliv_window == 0 && cli->up)
                {
                    /* docs/torspec/spec/tor-spec/flow-control.md: window credit
                     */
                    cli->deliv_window =
                        TM_SENDME_INCR; /* re-arm per increment */
                    flow_sendme_v1(cli);
                }
            }
            cli->recv_cells++;
            return 1;
        }
        case TM_RELAY_CONNECTED:
        {
            tm_stream * s = find_stream(cli, sid);
            if (s)
                s->state = 1;
            return 1;
        }
        case TM_RELAY_END:
        {
            tm_stream * s = find_stream(cli, sid);
            /* docs/torspec/spec/tor-spec/closing-streams.md: body = 1 reason
             * byte
             * (+extras for some reasons); empty END == REASON_MISC;
             * unknown values MUST be accepted */
            int reason = dl >= 1 ? (int) d[0] : TM_END_REASON_MISC;
            if (s)
            {
                s->state      = 2;
                s->end_reason = reason;
            }
            tm_log(TM_LOG_D, "END sid=%u reason=%d", (unsigned) sid, reason);
            return 1;
        }
        case TM_RELAY_TRUNCATED:
            /* docs/torspec/spec/tor-spec/tearing-down-circuits.md: a client
             * told the circuit was truncated answers DESTROY (teardown path
             * marks it down) */
            tm_log(TM_LOG_D, "TRUNCATED (hop %d): tearing down circuit",
                   from_hop);
            cli->up = 0;
            return 1;
        case TM_RELAY_EXTENDED2:
            if (!cli->ext2_done && dl <= sizeof cli->ext2)
            {
                memcpy(cli->ext2, d, dl);
                cli->ext2_len  = dl;
                cli->ext2_done = 1;
            }
            return 1;
        case TM_RELAY_RESOLVED:
            /* docs/torspec/spec/tor-spec/remote-hostname-lookup.md: RESOLVED
             * carries the RESOLVE's StreamID */
            if (sid != cli->res_sid)
                return 1;
            /* docs/torspec/spec/tor-spec/remote-hostname-lookup.md: answers are
               Type(1)|Len(1)|Value|TTL(4), back to back */
            if (!cli->res_done)
            {
                size_t o      = 0;
                cli->res_type = -2; /* -2 = no answer seen */
                while (o + 2 <= dl && cli->res_type == -2)
                {
                    uint8_t t = d[o];
                    size_t  l = d[o + 1];
                    if (o + 2 + l + 4 > dl)
                        break;
                    if (t == TM_RES_TYPE_IPV4 && l == 4)
                    {
                        memcpy(cli->res_ip, d + o + 2, 4);
                        cli->res_type = 4;
                    }
                    else if (t == TM_RES_TYPE_HOSTNAME && l &&
                             l < sizeof cli->res_name)
                    {
                        memcpy(cli->res_name, d + o + 2, l);
                        cli->res_name_len = l;
                        cli->res_type     = 0;
                    }
                    else if (t == TM_RES_TYPE_ERROR ||
                             t == TM_RES_TYPE_ERROR_INV)
                    {
                        cli->res_type = -1;
                    }
                    o += 2 + l + 4;
                }
                if (cli->res_type == -2)
                    cli->res_type = -1;
                cli->res_done = 1;
            }
            return 1;
        case TM_RELAY_SENDME:
        {
            /* docs/torspec/spec/tor-spec/flow-control.md: circuit-level SENDME
             * has StreamID 0; body = VERSION(1)|DATA_LEN(2)|DATA. v1 carries
             * the trigger digest (prop289) which MUST match, else tear down the
             * circuit. */
            if (sid != 0)
                return 1; /* stream-level: not used */
            if (dl >= 3)
            {
                uint8_t ver  = d[0];
                size_t  dlen = ((size_t) d[1] << 8) | d[2];
                if (ver == TM_SENDME_VER0)
                { /* empty/no-op */
                }
                else if (ver == TM_SENDME_VER1)
                {
                    if (dlen < TM_SHA1_LEN || dl < 3 + TM_SHA1_LEN ||
                        !tm_memeq(d + 3, cli->trig_fwd, TM_SHA1_LEN))
                    {
                        tm_log(
                            TM_LOG_W,
                            "SENDME v1 trigger mismatch: tearing down circuit");
                        cli->up = 0;
                        return -1;
                    }
                }
                else
                {
                    tm_log(TM_LOG_W,
                           "SENDME unknown version %u: tearing circuit down",
                           ver);
                    cli->up = 0;
                    return -1;
                }
            }
            cli->pack_window += TM_SENDME_INCR; /* credit for our sends */
            cli->sent_cells = 0;
            return 1;
        }
        default:
            tm_log(TM_LOG_D, "relay cmd=%d hop=%d len=%zu %.40s", cmd, from_hop,
                   dl, dl ? (const char *) d : "");
            return 1;
    }
}

/* run the channel machine; drain cells; return -1 on hard errors */
int
pump_once (tm_client * cli, int wait_ms)
{
    if (!cli->chan)
        return -1;
    tm_chan_pump(cli->chan);
    for (int guard = 0; guard < 100000; guard++)
    {
        tm_cell cell;
        int     r = tm_chan_next_cell(cli->chan, &cell);
        if (r == 0)
            break;
        if (r < 0)
            return -1;
        if (cell.cmd == TM_CMD_RELAY_EARLY)
        {
            /* docs/torspec/spec/tor-spec/relay-early.md: RELAY_EARLY inbound is
             * a protocol violation — close the circuit immediately */
            tm_log(TM_LOG_W, "RELAY_EARLY received (protocol violation)");
            if (cell.circid == cli->circid)
                cli->up = 0;
        }
        else if (cell.cmd == TM_CMD_RELAY)
        {
            if (cell.circid != cli->circid)
            { /* docs/torspec/spec/tor-spec/routing-relay-cells.md: drop */
                tm_cell_free(&cell);
                continue;
            }
            int     from = 0;
            uint8_t plain[TM_RELAY_BODY_LEN];
            int     ok = tm_circuit_unwrap_back(cli->circ, cell.body.b,
                                                TM_RELAY_BODY_LEN, &from, plain);
            if (ok == 1)
                handle_relay_cell(cli, plain, from);
        }
        else if (cell.cmd == TM_CMD_DESTROY)
        {
            tm_log(TM_LOG_D, "DESTROY on channel cid=%08x reason=%d",
                   cell.circid, cell.body.len ? cell.body.b[0] : -1);
            if (cell.circid == cli->circid)
                cli->up = 0;
        }
        else if (cell.cmd == TM_CMD_VERSIONS || cell.cmd == TM_CMD_NETINFO ||
                 cell.cmd == TM_CMD_CERTS || cell.cmd == TM_CMD_AUTH_CHALLENGE)
        {
            /* late handshake cells: ignorable (already consumed) */
        }
        tm_cell_free(&cell);
    }
    if (wait_ms > 0)
        tm_sock_pending_data(tm_chan_fd(cli->chan), wait_ms);
    return cli->up ? 0 : -1;
}

int
wait_pred (tm_client * cli, int * flag, int timeout_ms)
{
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        if (*flag)
            return 0;
        if (pump_once(cli, POLL_STEP_MS) < 0)
            return -2;
        if (tm_mono_ms() - t0 > timeout_ms)
        {
            tm_log(TM_LOG_D, "wait_pred TIMEOUT %dms", timeout_ms);
            return -1;
        }
    }
}

/* ---------- sending relay cells ---------- */

uint16_t
next_stream_id (tm_client * cli)
{
    uint16_t id = cli->next_sid++;
    /* no stream may have StreamID 0:
       docs/torspec/spec/tor-spec/relay-cells.md */
    if (cli->next_sid == 0)
        cli->next_sid = 1; /* StreamID 0 = circuit-level only */
    return id;
}

/* one outgoing DATA cell accounted: cli (inout: package window and
 * trigger digest updated). */
static void
flow_note_sent_data (tm_client * cli)
{
    if (cli->pack_window)
        cli->pack_window--;
    cli->out_data++;
    if (cli->out_data % TM_SENDME_INCR == 0) /* remember trigger digest */
        tm_circuit_digest_at(cli->circ, tm_circuit_nops(cli->circ), 0,
                             cli->trig_fwd);
}

/* credit our side: cli (inout) sends a v1 SENDME carrying the backward
 * trigger digest to the last hop. */
static void
flow_sendme_v1 (tm_client * cli)
{
    uint8_t b[3 + TM_SHA1_LEN];
    b[0] = TM_SENDME_VER1;
    b[1] = 0;
    b[2] = (uint8_t) TM_SHA1_LEN;
    memcpy(b + 3, cli->trig_bwd, TM_SHA1_LEN);
    tm_buf sb;
    tm_buf_init(&sb);
    tm_circuit_wrap(cli->circ, tm_circuit_nops(cli->circ), TM_RELAY_SENDME, 0,
                    b, sizeof b, &sb);
    tm_chan_send_cell(cli->chan, cli->circid, TM_CMD_RELAY, sb.b, sb.len);
    tm_buf_free(&sb);
}

int
send_relay (tm_client * cli, int cmd, int dest_hop, uint16_t sid,
            const void * data, size_t dl, int early)
{
    if (!cli->up)
        return -1;
    tm_buf b;
    tm_buf_init(&b);
    if (tm_circuit_wrap(cli->circ, dest_hop, (uint8_t) cmd, sid, data, dl, &b))
    {
        tm_buf_free(&b);
        return -1;
    }
    if (tm_trace & TM_TRACE_CELLS)
        tm_log(TM_LOG_D, "cell out: cmd=%d dest=%d cid=%08x dl=%zu", cmd,
               dest_hop, cli->circid, dl);
    int rc = tm_chan_send_cell(cli->chan, cli->circid,
                               early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, b.b,
                               b.len);
    tm_buf_free(&b);
    cli->sent_cells++;
    if (!rc && cmd == TM_RELAY_DATA)
        flow_note_sent_data(cli); /* windows: DATA only */
    return rc;
}

/* ---------- stream API ---------- */

void
tm_client_destroy_circuit (tm_client * cli)
{
    if (cli->chan && cli->circid)
    {
        /* DESTROY reason 0 = NONE:
           docs/torspec/spec/tor-spec/tearing-down-circuits.md */
        uint8_t b[1] = {0}; /* DESTROY reason 0 = NONE */
        tm_chan_send_cell(cli->chan, cli->circid, TM_CMD_DESTROY, b, 1);
    }
    if (cli->circ)
    {
        tm_circuit_free(cli->circ);
        cli->circ = NULL;
    }
    if (cli->chan)
    {
        tm_chan_free(cli->chan);
        cli->chan = NULL;
    }
    cli->circid = 0;
    cli->up     = 0;
}

int
tm_client_up (tm_client * cli)
{
    return cli->up && pump_once(cli, 0) == 0;
}

/* ---------- streams ---------- */

tm_stream *
tm_stream_open (tm_client * cli, const char * host, uint16_t port,
                int timeout_ms)
{
    if (!cli->up)
        return NULL;
    tm_stream * s = tm_calloc(sizeof *s);
    if (!s)
        return NULL;
    s->cl = cli;
    tm_buf_init(&s->rx);
    s->sid       = next_stream_id(cli);
    s->next      = cli->streams;
    cli->streams = s;

    tm_buf b;
    tm_buf_init(&b); /* BEGIN body: "ADDR:PORT", NUL-terminated
                      * docs/torspec/spec/tor-spec/opening-streams.md#opening */
    char ap[300];
    int  al = snprintf(ap, sizeof ap, "%s:%u", host, (unsigned) port);
    if (al < 0 || al >= (int) sizeof ap)
    {
        tm_buf_free(&b);
        tm_stream_close(s);
        return NULL;
    }
    tm_buf_put(&b, ap, (size_t) al);
    tm_buf_putc(&b, 0); /* FLAGS absent (== 0) -> omitted */
    /* Client-side guess from the exit's port SUMMARY only: the spec says
     * clients "can only guess whether a relay accepts their request, try
     * the BEGIN, and might get end-reason-exit-policy" (item:p:approximate
     * in docs/torspec/spec/dir-spec/computing-microdescriptors.md). If the
     * wanted port is not summarized as open, skip the round-trip. */
    int nops = tm_circuit_nops(cli->circ);
    {
        int ex = nops - 1;
        if (ex >= 0 && ex < 3 &&
            !tm_policy_allows_public_port(&cli->md[ex].pol, port))
        {
            s->end_reason = TM_END_REASON_EXITPOLICY;
            tm_log(TM_LOG_D, "exit %s summary does not list port %u",
                   cli->hops[ex] ? cli->hops[ex]->nick : "?", (unsigned) port);
            tm_buf_free(&b);
            tm_stream_close(s);
            return NULL;
        }
    }
    if (send_relay(cli, TM_RELAY_BEGIN, nops, s->sid, b.b, b.len, 0))
    {
        tm_buf_free(&b);
        tm_stream_close(s);
        return NULL;
    }
    tm_buf_free(&b);

    int64_t t0 = tm_mono_ms();
    while (s->state == 0 && tm_mono_ms() - t0 < timeout_ms)
    {
        if (pump_once(cli, POLL_STEP_MS) < 0)
            break;
    }
    if (s->state != 1)
    { /* no CONNECTED (END/timeout/down) */
        tm_log(TM_LOG_D, "stream_open failed: state=%d sid=%u", s->state,
               (unsigned) s->sid);
        tm_stream_close(s);
        return NULL;
    }
    return s;
}

int
tm_stream_read (tm_stream * stream, void * buf, size_t cap, size_t * n,
                int timeout_ms)
{
    *n         = 0;
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        if (stream->rx.len > stream->rx.off)
        {
            size_t avail = stream->rx.len - stream->rx.off;
            size_t take  = avail < cap ? avail : cap;
            memcpy(buf, stream->rx.b + stream->rx.off, take);
            tm_buf_consume(&stream->rx, take);
            *n = take;
            return 0;
        }
        if (stream->state >= 2)
            return 0; /* EOF */
        if (pump_once(stream->cl, POLL_STEP_MS) < 0)
            return -1;
        if (tm_mono_ms() - t0 > timeout_ms)
        {
            tm_log(TM_LOG_D, "wait_pred TIMEOUT %dms", timeout_ms);
            return -1;
        }
    }
}

int
tm_stream_write (tm_stream * stream, const void * buf, size_t len, size_t * n,
                 int timeout_ms)
{
    size_t off = 0;
    *n         = 0;
    int64_t t0 = tm_mono_ms();
    while (off < len)
    {
        /* 11 hdr + 1 reason + 495 data stays under the 509 relay body;
           docs/torspec/spec/tor-spec/relay-cells.md#relay-cells */
        size_t chunk = (size_t) (len - off) > TOR_STREAM_DATA_CHUNK
                           ? TOR_STREAM_DATA_CHUNK
                           : len - off;
        if (stream->state >= 2)
            return -1;
        /* docs/torspec/spec/tor-spec/flow-control.md: with a zero package
         * window we MUST stop sending DATA cells until a SENDME credits the
         * circuit */
        while (stream->cl->up && stream->cl->pack_window == 0)
        {
            if (pump_once(stream->cl, 50) < 0)
                return -1; /* slower poll while stalled */
            if (tm_mono_ms() - t0 > timeout_ms)
                return -1;
        }
        if (!stream->cl->up)
            return -1;
        if (send_relay(stream->cl, TM_RELAY_DATA,
                       tm_circuit_nops(stream->cl->circ), stream->sid,
                       (const uint8_t *) buf + off, chunk, 0))
            return -1;
        off += chunk;
        *n = off;
        if (tm_mono_ms() - t0 > timeout_ms)
            break;
    }
    return 0;
}

int
tm_stream_eof (tm_stream * stream)
{
    return stream->state >= 2 && stream->rx.len == stream->rx.off;
}

void
tm_stream_close (tm_stream * stream)
{
    if (!stream)
        return;
    tm_client * c = stream->cl;
    if (c->up && stream->state < 2)
    {
        /* docs/torspec/spec/tor-spec/closing-streams.md: originators SHOULD
         * send REASON_MISC */
        uint8_t reason = TM_END_REASON_MISC;
        send_relay(c, TM_RELAY_END, tm_circuit_nops(c->circ), stream->sid,
                   &reason, 1, 0);
    }
    tm_stream ** pp = &c->streams;
    while (*pp)
    {
        if (*pp == stream)
        {
            *pp = stream->next;
            break;
        }
        pp = &(*pp)->next;
    }
    tm_buf_free(&stream->rx);
    free(stream);
}

/* shared RESOLVE driver: cli (inout), name (in: query string), wants_type
 * in (4 = A, 0 = PTR hostname), timeout_ms (in). 0 match, -1 fail.
   (answer types: docs/torspec/spec/tor-spec/remote-hostname-lookup.md) */
static int
resolve_want (tm_client * cli, const char * name, int wants_type,
              int timeout_ms)
{
    if (!cli->up)
        return -1;
    tm_buf b;
    tm_buf_init(&b);
    tm_buf_put(&b, name, strlen(name));
    /* hostname NUL: docs/torspec/spec/tor-spec/remote-hostname-lookup.md */
    tm_buf_putc(&b, 0); /* remote-hostname-lookup: hostname NUL; FLAGS absent */
    int      dest = tm_circuit_nops(cli->circ);
    uint16_t rsid = next_stream_id(cli);
    cli->res_sid  = rsid;
    if (send_relay(cli, TM_RELAY_RESOLVE, dest, rsid, b.b, b.len, 0))
    {
        tm_buf_free(&b);
        return -1;
    }
    tm_buf_free(&b);
    cli->res_done     = 0;
    cli->res_type     = 0;
    cli->res_name_len = 0;
    if (wait_pred(cli, &cli->res_done, timeout_ms))
        return -1;
    return cli->res_type == wants_type ? 0 : -1;
}

int
tm_client_resolve (tm_client * cli, const char * hostname, uint8_t ip4[4],
                   int timeout_ms)
{
    int rc = resolve_want(cli, hostname, 4, timeout_ms);
    if (!rc)
        memcpy(ip4, cli->res_ip, 4);
    return rc;
}

int
tm_client_resolve_ptr (tm_client * cli, const char * arpa, char * out,
                       size_t cap, int timeout_ms)
{
    int rc = resolve_want(cli, arpa, 0, timeout_ms);
    if (rc)
        return rc;
    if (cli->res_name_len >= cap)
        return -1;
    memcpy(out, cli->res_name, cli->res_name_len);
    out[cli->res_name_len] = 0;
    return 0;
}
