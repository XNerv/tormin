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
tm_client_free (tm_client * c)
{
    if (!c)
        return;
    tm_client_destroy_circuit(c);
    while (c->streams)
    { /* circuits are gone: no END cells */
        tm_stream * nx = c->streams->next;
        tm_buf_free(&c->streams->rx);
        free(c->streams);
        c->streams = nx;
    }
    for (int i = 0; i < 3; i++)
        tm_microdesc_free(&c->md[i]);
    if (c->tlsctx)
        tm_tlsctx_free(c->tlsctx);
    free(c);
}

/* ---------- receive / dispatch ---------- */

static void flow_sendme_v1 (tm_client * c);

static tm_stream *
find_stream (tm_client * c, uint16_t sid)
{
    for (tm_stream * s = c->streams; s; s = s->next)
        if (s->sid == sid)
            return s;
    return NULL;
}

static int
handle_relay_cell (tm_client * c, const uint8_t * plain, int from_hop)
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
            tm_stream * s = find_stream(c, sid);
            if (!s)
            {
                /* docs/torspec/spec/tor-spec/opening-streams.md: DATA for an
                 * unknown stream is a protocol error -> the circuit must be
                 * closed */
                tm_log(TM_LOG_W,
                       "DATA on unknown stream %u: tearing down circuit",
                       (unsigned) sid);
                c->up = 0;
                return -1;
            }
            /* DATA before CONNECTED is queued:
               docs/torspec/spec/tor-spec/opening-streams.md#transmitting */
            if (dl && s->state < 2)
                tm_buf_put(&s->rx, d, dl); /* DATA before CONNECTED is queued */
            if (s->state < 2)
            {
                c->in_data++;
                if (c->in_data % TM_SENDME_INCR == 0)
                    tm_circuit_digest_at(c->circ, from_hop, 1, c->trig_bwd);
                if (c->deliv_window)
                    c->deliv_window--;
                if (c->deliv_window == 0 && c->up)
                {
                    /* docs/torspec/spec/tor-spec/flow-control.md: window credit
                     */
                    c->deliv_window = TM_SENDME_INCR; /* re-arm per increment */
                    flow_sendme_v1(c);
                }
            }
            c->recv_cells++;
            return 1;
        }
        case TM_RELAY_CONNECTED:
        {
            tm_stream * s = find_stream(c, sid);
            if (s)
                s->state = 1;
            return 1;
        }
        case TM_RELAY_END:
        {
            tm_stream * s = find_stream(c, sid);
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
            c->up = 0;
            return 1;
        case TM_RELAY_EXTENDED2:
            if (!c->ext2_done && dl <= sizeof c->ext2)
            {
                memcpy(c->ext2, d, dl);
                c->ext2_len  = dl;
                c->ext2_done = 1;
            }
            return 1;
        case TM_RELAY_RESOLVED:
            /* docs/torspec/spec/tor-spec/remote-hostname-lookup.md: RESOLVED
             * carries the RESOLVE's StreamID */
            if (sid != c->res_sid)
                return 1;
            /* docs/torspec/spec/tor-spec/remote-hostname-lookup.md: answers are
               Type(1)|Len(1)|Value|TTL(4), back to back */
            if (!c->res_done)
            {
                size_t o    = 0;
                c->res_type = -2; /* -2 = no answer seen */
                while (o + 2 <= dl && c->res_type == -2)
                {
                    uint8_t t = d[o];
                    size_t  l = d[o + 1];
                    if (o + 2 + l + 4 > dl)
                        break;
                    if (t == TM_RES_TYPE_IPV4 && l == 4)
                    {
                        memcpy(c->res_ip, d + o + 2, 4);
                        c->res_type = 4;
                    }
                    else if (t == TM_RES_TYPE_HOSTNAME && l &&
                             l < sizeof c->res_name)
                    {
                        memcpy(c->res_name, d + o + 2, l);
                        c->res_name_len = l;
                        c->res_type     = 0;
                    }
                    else if (t == TM_RES_TYPE_ERROR ||
                             t == TM_RES_TYPE_ERROR_INV)
                    {
                        c->res_type = -1;
                    }
                    o += 2 + l + 4;
                }
                if (c->res_type == -2)
                    c->res_type = -1;
                c->res_done = 1;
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
                        !tm_memeq(d + 3, c->trig_fwd, TM_SHA1_LEN))
                    {
                        tm_log(
                            TM_LOG_W,
                            "SENDME v1 trigger mismatch: tearing down circuit");
                        c->up = 0;
                        return -1;
                    }
                }
                else
                {
                    tm_log(TM_LOG_W,
                           "SENDME unknown version %u: tearing circuit down",
                           ver);
                    c->up = 0;
                    return -1;
                }
            }
            c->pack_window += TM_SENDME_INCR; /* credit for our sends */
            c->sent_cells = 0;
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
pump_once (tm_client * c, int wait_ms)
{
    if (!c->chan)
        return -1;
    tm_chan_pump(c->chan);
    for (int guard = 0; guard < 100000; guard++)
    {
        tm_cell cell;
        int     r = tm_chan_next_cell(c->chan, &cell);
        if (r == 0)
            break;
        if (r < 0)
            return -1;
        if (cell.cmd == TM_CMD_RELAY_EARLY)
        {
            /* docs/torspec/spec/tor-spec/relay-early.md: RELAY_EARLY inbound is
             * a protocol violation — close the circuit immediately */
            tm_log(TM_LOG_W, "RELAY_EARLY received (protocol violation)");
            if (cell.circid == c->circid)
                c->up = 0;
        }
        else if (cell.cmd == TM_CMD_RELAY)
        {
            if (cell.circid != c->circid)
            { /* docs/torspec/spec/tor-spec/routing-relay-cells.md: drop */
                tm_cell_free(&cell);
                continue;
            }
            int     from = 0;
            uint8_t plain[TM_RELAY_BODY_LEN];
            int     ok = tm_circuit_unwrap_back(c->circ, cell.body.b,
                                                TM_RELAY_BODY_LEN, &from, plain);
            if (ok == 1)
                handle_relay_cell(c, plain, from);
        }
        else if (cell.cmd == TM_CMD_DESTROY)
        {
            tm_log(TM_LOG_D, "DESTROY on channel cid=%08x reason=%d",
                   cell.circid, cell.body.len ? cell.body.b[0] : -1);
            if (cell.circid == c->circid)
                c->up = 0;
        }
        else if (cell.cmd == TM_CMD_VERSIONS || cell.cmd == TM_CMD_NETINFO ||
                 cell.cmd == TM_CMD_CERTS || cell.cmd == TM_CMD_AUTH_CHALLENGE)
        {
            /* late handshake cells: ignorable (already consumed) */
        }
        tm_cell_free(&cell);
    }
    if (wait_ms > 0)
        tm_sock_pending_data(tm_chan_fd(c->chan), wait_ms);
    return c->up ? 0 : -1;
}

int
wait_pred (tm_client * c, int * flag, int timeout_ms)
{
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        if (*flag)
            return 0;
        if (pump_once(c, POLL_STEP_MS) < 0)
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
next_stream_id (tm_client * c)
{
    uint16_t id = c->next_sid++;
    /* no stream may have StreamID 0:
       docs/torspec/spec/tor-spec/relay-cells.md */
    if (c->next_sid == 0)
        c->next_sid = 1; /* StreamID 0 = circuit-level only */
    return id;
}

static void
flow_note_sent_data (tm_client * c)
{
    if (c->pack_window)
        c->pack_window--;
    c->out_data++;
    if (c->out_data % TM_SENDME_INCR == 0) /* remember trigger digest */
        tm_circuit_digest_at(c->circ, tm_circuit_nops(c->circ), 0, c->trig_fwd);
}

static void
flow_sendme_v1 (tm_client * c)
{
    uint8_t b[3 + TM_SHA1_LEN];
    b[0] = TM_SENDME_VER1;
    b[1] = 0;
    b[2] = (uint8_t) TM_SHA1_LEN;
    memcpy(b + 3, c->trig_bwd, TM_SHA1_LEN);
    tm_buf sb;
    tm_buf_init(&sb);
    tm_circuit_wrap(c->circ, tm_circuit_nops(c->circ), TM_RELAY_SENDME, 0, b,
                    sizeof b, &sb);
    tm_chan_send_cell(c->chan, c->circid, TM_CMD_RELAY, sb.b, sb.len);
    tm_buf_free(&sb);
}

int
send_relay (tm_client * c, int cmd, int dest_hop, uint16_t sid,
            const void * data, size_t dl, int early)
{
    if (!c->up)
        return -1;
    tm_buf b;
    tm_buf_init(&b);
    if (tm_circuit_wrap(c->circ, dest_hop, (uint8_t) cmd, sid, data, dl, &b))
    {
        tm_buf_free(&b);
        return -1;
    }
    if (tm_trace & TM_TRACE_CELLS)
        tm_log(TM_LOG_D, "cell out: cmd=%d dest=%d cid=%08x dl=%zu", cmd,
               dest_hop, c->circid, dl);
    int rc = tm_chan_send_cell(c->chan, c->circid,
                               early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, b.b,
                               b.len);
    tm_buf_free(&b);
    c->sent_cells++;
    if (!rc && cmd == TM_RELAY_DATA)
        flow_note_sent_data(c); /* windows: DATA only */
    return rc;
}

/* ---------- stream API ---------- */

void
tm_client_destroy_circuit (tm_client * c)
{
    if (c->chan && c->circid)
    {
        /* DESTROY reason 0 = NONE:
           docs/torspec/spec/tor-spec/tearing-down-circuits.md */
        uint8_t b[1] = {0}; /* DESTROY reason 0 = NONE */
        tm_chan_send_cell(c->chan, c->circid, TM_CMD_DESTROY, b, 1);
    }
    if (c->circ)
    {
        tm_circuit_free(c->circ);
        c->circ = NULL;
    }
    if (c->chan)
    {
        tm_chan_free(c->chan);
        c->chan = NULL;
    }
    c->circid = 0;
    c->up     = 0;
}

int
tm_client_up (tm_client * c)
{
    return c->up && pump_once(c, 0) == 0;
}

/* ---------- streams ---------- */

tm_stream *
tm_stream_open (tm_client * c, const char * host, uint16_t port, int timeout_ms)
{
    if (!c->up)
        return NULL;
    tm_stream * s = tm_calloc(sizeof *s);
    if (!s)
        return NULL;
    s->cl = c;
    tm_buf_init(&s->rx);
    s->sid     = next_stream_id(c);
    s->next    = c->streams;
    c->streams = s;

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
    int nops = tm_circuit_nops(c->circ);
    {
        int ex = nops - 1;
        if (ex >= 0 && ex < 3 &&
            !tm_policy_allows_public_port(&c->md[ex].pol, port))
        {
            s->end_reason = TM_END_REASON_EXITPOLICY;
            tm_log(TM_LOG_D, "exit %s summary does not list port %u",
                   c->hops[ex] ? c->hops[ex]->nick : "?", (unsigned) port);
            tm_buf_free(&b);
            tm_stream_close(s);
            return NULL;
        }
    }
    if (send_relay(c, TM_RELAY_BEGIN, nops, s->sid, b.b, b.len, 0))
    {
        tm_buf_free(&b);
        tm_stream_close(s);
        return NULL;
    }
    tm_buf_free(&b);

    int64_t t0 = tm_mono_ms();
    while (s->state == 0 && tm_mono_ms() - t0 < timeout_ms)
    {
        if (pump_once(c, POLL_STEP_MS) < 0)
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
tm_stream_read (tm_stream * s, void * buf, size_t cap, size_t * n,
                int timeout_ms)
{
    *n         = 0;
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        if (s->rx.len > s->rx.off)
        {
            size_t avail = s->rx.len - s->rx.off;
            size_t take  = avail < cap ? avail : cap;
            memcpy(buf, s->rx.b + s->rx.off, take);
            tm_buf_consume(&s->rx, take);
            *n = take;
            return 0;
        }
        if (s->state >= 2)
            return 0; /* EOF */
        if (pump_once(s->cl, POLL_STEP_MS) < 0)
            return -1;
        if (tm_mono_ms() - t0 > timeout_ms)
        {
            tm_log(TM_LOG_D, "wait_pred TIMEOUT %dms", timeout_ms);
            return -1;
        }
    }
}

int
tm_stream_write (tm_stream * s, const void * buf, size_t len, size_t * n,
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
        if (s->state >= 2)
            return -1;
        /* docs/torspec/spec/tor-spec/flow-control.md: with a zero package
         * window we MUST stop sending DATA cells until a SENDME credits the
         * circuit */
        while (s->cl->up && s->cl->pack_window == 0)
        {
            if (pump_once(s->cl, 50) < 0)
                return -1; /* slower poll while stalled */
            if (tm_mono_ms() - t0 > timeout_ms)
                return -1;
        }
        if (!s->cl->up)
            return -1;
        if (send_relay(s->cl, TM_RELAY_DATA, tm_circuit_nops(s->cl->circ),
                       s->sid, (const uint8_t *) buf + off, chunk, 0))
            return -1;
        off += chunk;
        *n = off;
        if (tm_mono_ms() - t0 > timeout_ms)
            break;
    }
    return 0;
}

int
tm_stream_eof (tm_stream * s)
{
    return s->state >= 2 && s->rx.len == s->rx.off;
}

void
tm_stream_close (tm_stream * s)
{
    if (!s)
        return;
    tm_client * c = s->cl;
    if (c->up && s->state < 2)
    {
        /* docs/torspec/spec/tor-spec/closing-streams.md: originators SHOULD
         * send REASON_MISC */
        uint8_t reason = TM_END_REASON_MISC;
        send_relay(c, TM_RELAY_END, tm_circuit_nops(c->circ), s->sid, &reason,
                   1, 0);
    }
    tm_stream ** pp = &c->streams;
    while (*pp)
    {
        if (*pp == s)
        {
            *pp = s->next;
            break;
        }
        pp = &(*pp)->next;
    }
    tm_buf_free(&s->rx);
    free(s);
}

/* shared RESOLVE driver: wants_type 4 (A) or 0 (PTR hostname)
   (answer types: docs/torspec/spec/tor-spec/remote-hostname-lookup.md) */
static int
resolve_want (tm_client * c, const char * name, int wants_type, int timeout_ms)
{
    if (!c->up)
        return -1;
    tm_buf b;
    tm_buf_init(&b);
    tm_buf_put(&b, name, strlen(name));
    /* hostname NUL: docs/torspec/spec/tor-spec/remote-hostname-lookup.md */
    tm_buf_putc(&b, 0); /* remote-hostname-lookup: hostname NUL; FLAGS absent */
    int      dest = tm_circuit_nops(c->circ);
    uint16_t rsid = next_stream_id(c);
    c->res_sid    = rsid;
    if (send_relay(c, TM_RELAY_RESOLVE, dest, rsid, b.b, b.len, 0))
    {
        tm_buf_free(&b);
        return -1;
    }
    tm_buf_free(&b);
    c->res_done     = 0;
    c->res_type     = 0;
    c->res_name_len = 0;
    if (wait_pred(c, &c->res_done, timeout_ms))
        return -1;
    return c->res_type == wants_type ? 0 : -1;
}

int
tm_client_resolve (tm_client * c, const char * hostname, uint8_t ip4[4],
                   int timeout_ms)
{
    int rc = resolve_want(c, hostname, 4, timeout_ms);
    if (!rc)
        memcpy(ip4, c->res_ip, 4);
    return rc;
}

int
tm_client_resolve_ptr (tm_client * c, const char * arpa, char * out, size_t cap,
                       int timeout_ms)
{
    int rc = resolve_want(c, arpa, 0, timeout_ms);
    if (rc)
        return rc;
    if (c->res_name_len >= cap)
        return -1;
    memcpy(out, c->res_name, c->res_name_len);
    out[c->res_name_len] = 0;
    return 0;
}
