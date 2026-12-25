/**
 * @file
 * @brief Client session core: stream open/data/close (BEGIN, CONNECTED, DATA,
 * END), window flow control with SENDMEs, RESOLVE hostname lookup and circuit
 * teardown.
 * Implements the client side of
 * docs/torspec/spec/tor-spec/opening-streams.md,
 * docs/torspec/spec/tor-spec/closing-streams.md,
 * docs/torspec/spec/tor-spec/flow-control.md,
 * docs/torspec/spec/tor-spec/remote-hostname-lookup.md and
 * docs/torspec/spec/tor-spec/tearing-down-circuits.md (module map:
 * docs/spec-map.md); circuit construction lives in
 * sources/tormin/protocol/tor-spec/build.c and shares this state through
 * sources/tormin/protocol/tor-spec/client_internal.h.
 * Terminology: StreamID is a stream identifier; DATA, END, CONNECTED and
 * SENDME are relay message names; RESOLVE and RESOLVED are hostname lookup
 * request and response messages.
 * Caller must know: calls that wait or queue channel traffic run on the caller
 * thread -- no threads, no locks. Protocol violations can clear the circuit
 * liveness flag (cli->up = 0), including DATA on an unknown stream, an invalid
 * circuit-level SENDME v1 (length or trigger), an unknown circuit-level SENDME
 * version in a body of at least three bytes, TRUNCATED, and RELAY_EARLY or
 * DESTROY for the current circuit.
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
    tm_client * cli = tm_calloc(sizeof *cli);
    if (!cli)
        return NULL;
    cli->boot     = boot;
    cli->next_sid = 1;
    cli->tlsctx   = tm_tls_client_ctx();
    return cli;
}

void
tm_client_free (tm_client * cli)
{
    if (!cli)
        return;
    tm_client_destroy_circuit(cli);
    while (cli->streams)
    { /* circuits are gone: no END cells */
        tm_stream * next_stream = cli->streams->next;
        tm_buf_free(&cli->streams->rx);
        free(cli->streams);
        cli->streams = next_stream;
    }
    for (int i = 0; i < 3; i++)
        tm_microdesc_free(&cli->md[i]);
    if (cli->tlsctx)
        tm_tlsctx_free(cli->tlsctx);
    free(cli);
}

/* ---------- receive / dispatch ---------- */

static void flow_sendme_v1 (tm_client * cli);

/**
 * @brief Scan the client stream list for the stream carrying this StreamID.
 * @param cli Stream list walked (in; the list is read, not modified).
 * @param sid Host-order StreamID to match (in; circuit-level id 0 is not
 *            issued to streams).
 * @return The matching stream, or NULL when no stream on cli carries sid.
 */
static tm_stream *
find_stream (tm_client * cli, uint16_t sid)
{
    for (tm_stream * stream = cli->streams; stream; stream = stream->next)
        if (stream->sid == sid)
            return stream;
    return NULL;
}

/**
 * @brief Decode one unwrapped relay body and apply its command.
 * Nonempty DATA is appended to a known stream's rx while state < 2 and updates
 * in_data and deliv_window and periodically updates trig_bwd; when
 * deliv_window is zero after accounting and up is set, the client attempts a
 * SENDME v1. CONNECTED and END
 * update a matching stream; TRUNCATED clears up. EXTENDED2 and the first
 * recognized RESOLVED answer or error are captured for the builder and lookup
 * driver. RESOLVED records use Type(1)|Length(1)|Value|TTL(4); TTL is skipped,
 * hostname values are non-NUL DNS presentation bytes, and IPv4 values are four
 * network-order octets.
 * @param cli Circuit state updated (in/out; up, windows, counters and capture
 *            fields written).
 * @param plain Decrypted relay frame body (in; exactly TM_RELAY_BODY_LEN bytes
 *              as unwrapped by tm_circuit_unwrap_back).
 * @param from_hop Origin hop of the cell (in; selects the periodic backward
 *                 digest snapshot on DATA and is used in TRUNCATED
 *                 diagnostics).
 * @return 1 when the cell was handled, including END for a foreign stream,
 * RESOLVED of another StreamID, stream-level SENDME, and TRUNCATED (which
 * clears up); -1 for an undecodable body, DATA on an unknown stream, an invalid
 * circuit-level SENDME v1 (DATA_LEN below 20, fewer than 23 payload bytes, or a
 * digest mismatch), or an unknown circuit-level SENDME version when at least
 * three payload bytes are available. Unknown-stream DATA and invalid
 * circuit-level SENDME clear up; a decode failure does not itself clear up.
 * @note Inbound DATA tm_buf append results are ignored; growth failure can
 * discard received bytes. The SENDME v1 check compares the first 20 DATA bytes
 * and does not require DATA_LEN to equal 20 or all announced DATA to be
 * present.
 */
static int
handle_relay_cell (tm_client * cli, const uint8_t * plain, int from_hop)
{
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * data;
    size_t          dl;
    int             header_recognized;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &data, &dl,
                        &header_recognized))
        return -1;
    switch (cmd)
    {
        case TM_RELAY_DATA:
        {
            tm_stream * stream = find_stream(cli, sid);
            if (!stream)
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
            if (dl && stream->state < 2)
                tm_buf_put(&stream->rx, data, dl);
            if (stream->state < 2)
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
            tm_stream * stream = find_stream(cli, sid);
            if (stream)
                stream->state = 1;
            return 1;
        }
        case TM_RELAY_END:
        {
            tm_stream * stream = find_stream(cli, sid);
            /* docs/torspec/spec/tor-spec/closing-streams.md: body = 1 reason
             * byte
             * (+extras for some reasons); empty END == REASON_MISC;
             * unknown values MUST be accepted */
            int reason = dl >= 1 ? (int) data[0] : TM_END_REASON_MISC;
            if (stream)
            {
                stream->state      = 2;
                stream->end_reason = reason;
            }
            tm_log(TM_LOG_D, "END sid=%u reason=%d", (unsigned) sid, reason);
            return 1;
        }
        case TM_RELAY_TRUNCATED:
            /* docs/torspec/spec/tor-spec/tearing-down-circuits.md: a client
             * told the circuit was truncated must tear it down; this path only
             * clears up and does not send DESTROY itself */
            tm_log(TM_LOG_D, "TRUNCATED (hop %d): tearing down circuit",
                   from_hop);
            cli->up = 0;
            return 1;
        case TM_RELAY_EXTENDED2:
            if (!cli->ext2_done && dl <= sizeof cli->ext2)
            {
                memcpy(cli->ext2, data, dl);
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
                size_t pos    = 0;
                cli->res_type = -2; /* -2 = no answer seen */
                while (pos + 2 <= dl && cli->res_type == -2)
                {
                    uint8_t type = data[pos];
                    size_t  len  = data[pos + 1];
                    if (pos + 2 + len + 4 > dl)
                        break;
                    if (type == TM_RES_TYPE_IPV4 && len == 4)
                    {
                        memcpy(cli->res_ip, data + pos + 2, 4);
                        cli->res_type = 4;
                    }
                    else if (type == TM_RES_TYPE_HOSTNAME && len &&
                             len < sizeof cli->res_name)
                    {
                        memcpy(cli->res_name, data + pos + 2, len);
                        cli->res_name_len = len;
                        cli->res_type     = 0;
                    }
                    else if (type == TM_RES_TYPE_ERROR ||
                             type == TM_RES_TYPE_ERROR_INV)
                    {
                        cli->res_type = -1;
                    }
                    pos += 2 + len + 4;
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
             * the trigger digest (proposal 289, authenticated SENDME) which
             * MUST match, else tear down the circuit. */
            if (sid != 0)
                return 1; /* stream-level: not used */
            if (dl >= 3)
            {
                uint8_t ver  = data[0];
                size_t  dlen = ((size_t) data[1] << 8) | data[2];
                if (ver == TM_SENDME_VER0)
                { /* empty/no-op */
                }
                else if (ver == TM_SENDME_VER1)
                {
                    if (dlen < TM_SHA1_LEN || dl < 3 + TM_SHA1_LEN ||
                        !tm_memeq(data + 3, cli->trig_fwd, TM_SHA1_LEN))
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
                   dl, dl ? (const char *) data : "");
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
        int     rc = tm_chan_next_cell(cli->chan, &cell);
        if (rc == 0)
            break;
        if (rc < 0)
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
            int     ok = tm_circuit_unwrap_back(cli->circ, cell.body.bytes,
                                                TM_RELAY_BODY_LEN, &from, plain);
            if (ok == 1)
                handle_relay_cell(cli, plain, from);
        }
        else if (cell.cmd == TM_CMD_DESTROY)
        {
            tm_log(TM_LOG_D, "DESTROY on channel cid=%08x reason=%d",
                   cell.circid, cell.body.len ? cell.body.bytes[0] : -1);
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
wait_pred (tm_client * cli, int * pred, int timeout_ms)
{
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        if (*pred)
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

/**
 * @brief Account one outgoing DATA cell whose channel queueing succeeded.
 * Decrements pack_window when it is nonzero, increments out_data, and attempts
 * to capture the last hop's forward (d_send) rolling digest every
 * TM_SENDME_INCR (100th) DATA cell. The tm_circuit_digest_at() result is
 * ignored.
 * @param cli Windows, counter and trigger updated (in/out; pack_window,
 *            out_data and trig_fwd).
 */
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

/**
 * @brief Attempt to credit the remote side with a StreamID-0 SENDME v1.
 * Builds VERSION(1)|DATA_LEN(2)|DATA with VERSION = 1, DATA_LEN = 20 encoded
 * big-endian, and DATA = trig_bwd (a 20-byte SHA-1 rolling digest), then wraps
 * the cell toward the last hop and attempts a RELAY channel send. Wrapping and
 * channel-send return values are ignored.
 * @param cli Client whose deliver window was re-armed (in/out; trig_bwd is
 *            copied into the body and the channel send is attempted).
 */
static void
flow_sendme_v1 (tm_client * cli)
{
    uint8_t body[3 + TM_SHA1_LEN];
    body[0] = TM_SENDME_VER1;
    body[1] = 0;
    body[2] = (uint8_t) TM_SHA1_LEN;
    memcpy(body + 3, cli->trig_bwd, TM_SHA1_LEN);
    tm_buf wrap_buf;
    tm_buf_init(&wrap_buf);
    tm_circuit_wrap(cli->circ, tm_circuit_nops(cli->circ), TM_RELAY_SENDME, 0,
                    body, sizeof body, &wrap_buf);
    tm_chan_send_cell(cli->chan, cli->circid, TM_CMD_RELAY, wrap_buf.bytes,
                      wrap_buf.len);
    tm_buf_free(&wrap_buf);
}

int
send_relay (tm_client * cli, int cmd, int dest_hop, uint16_t sid,
            const void * data, size_t dl, int early)
{
    if (!cli->up)
        return -1;
    tm_buf buf;
    tm_buf_init(&buf);
    if (tm_circuit_wrap(cli->circ, dest_hop, (uint8_t) cmd, sid, data, dl,
                        &buf))
    {
        tm_buf_free(&buf);
        return -1;
    }
    if (tm_trace & TM_TRACE_CELLS)
        tm_log(TM_LOG_D, "cell out: cmd=%d dest=%d cid=%08x dl=%zu", cmd,
               dest_hop, cli->circid, dl);
    int rc = tm_chan_send_cell(cli->chan, cli->circid,
                               early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY,
                               buf.bytes, buf.len);
    tm_buf_free(&buf);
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
        uint8_t reason[1] = {0}; /* DESTROY reason 0 = NONE */
        tm_chan_send_cell(cli->chan, cli->circid, TM_CMD_DESTROY, reason, 1);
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
    tm_stream * stream = tm_calloc(sizeof *stream);
    if (!stream)
        return NULL;
    stream->owner = cli;
    tm_buf_init(&stream->rx);
    stream->sid  = next_stream_id(cli);
    stream->next = cli->streams;
    cli->streams = stream;

    tm_buf buf;
    /* BEGIN body: "ADDR:PORT", NUL-terminated
     * docs/torspec/spec/tor-spec/opening-streams.md#opening */
    tm_buf_init(&buf);
    char addr_port[300];
    int  addr_port_len =
        snprintf(addr_port, sizeof addr_port, "%s:%u", host, (unsigned) port);
    if (addr_port_len < 0 || addr_port_len >= (int) sizeof addr_port)
    {
        tm_buf_free(&buf);
        tm_stream_close(stream);
        return NULL;
    }
    tm_buf_put(&buf, addr_port, (size_t) addr_port_len);
    tm_buf_putc(&buf, 0); /* FLAGS absent (== 0) -> omitted */
    /* Client-side guess from the exit's port SUMMARY only: the spec says
     * clients "can only guess whether a relay accepts their request, try
     * the BEGIN, and might get end-reason-exit-policy" (item:p:approximate
     * in docs/torspec/spec/dir-spec/computing-microdescriptors.md). If the
     * wanted port is not summarized as open, skip the round-trip. */
    int nops = tm_circuit_nops(cli->circ);
    {
        int exit_hop = nops - 1;
        if (exit_hop >= 0 && exit_hop < 3 &&
            !tm_policy_allows_public_port(&cli->md[exit_hop].pol, port))
        {
            stream->end_reason = TM_END_REASON_EXITPOLICY;
            tm_log(TM_LOG_D, "exit %s summary does not list port %u",
                   cli->hops[exit_hop] ? cli->hops[exit_hop]->nick : "?",
                   (unsigned) port);
            tm_buf_free(&buf);
            tm_stream_close(stream);
            return NULL;
        }
    }
    if (send_relay(cli, TM_RELAY_BEGIN, nops, stream->sid, buf.bytes, buf.len,
                   0))
    {
        tm_buf_free(&buf);
        tm_stream_close(stream);
        return NULL;
    }
    tm_buf_free(&buf);

    int64_t t0 = tm_mono_ms();
    while (stream->state == 0 && tm_mono_ms() - t0 < timeout_ms)
    {
        if (pump_once(cli, POLL_STEP_MS) < 0)
            break;
    }
    if (stream->state != 1)
    { /* no CONNECTED (END/timeout/down) */
        tm_log(TM_LOG_D, "stream_open failed: state=%d sid=%u", stream->state,
               (unsigned) stream->sid);
        tm_stream_close(stream);
        return NULL;
    }
    return stream;
}

int
tm_stream_read (tm_stream * stream, void * dst, size_t cap, size_t * n,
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
            memcpy(dst, stream->rx.bytes + stream->rx.off, take);
            tm_buf_consume(&stream->rx, take);
            *n = take;
            return 0;
        }
        if (stream->state >= 2)
            return 0; /* EOF */
        if (pump_once(stream->owner, POLL_STEP_MS) < 0)
            return -1;
        if (tm_mono_ms() - t0 > timeout_ms)
        {
            tm_log(TM_LOG_D, "wait_pred TIMEOUT %dms", timeout_ms);
            return -1;
        }
    }
}

int
tm_stream_write (tm_stream * stream, const void * dst, size_t len, size_t * n,
                 int timeout_ms)
{
    size_t offset = 0;
    *n            = 0;
    int64_t t0    = tm_mono_ms();
    while (offset < len)
    {
        /* 11 hdr + 1 reason + 495 data stays under the 509 relay body;
           docs/torspec/spec/tor-spec/relay-cells.md#relay-cells */
        size_t chunk = (size_t) (len - offset) > TOR_STREAM_DATA_CHUNK
                           ? TOR_STREAM_DATA_CHUNK
                           : len - offset;
        if (stream->state >= 2)
            return -1;
        /* docs/torspec/spec/tor-spec/flow-control.md: with a zero package
         * window we MUST stop sending DATA cells until a SENDME credits the
         * circuit */
        while (stream->owner->up && stream->owner->pack_window == 0)
        {
            if (pump_once(stream->owner, 50) < 0)
                return -1; /* slower poll while stalled */
            if (tm_mono_ms() - t0 > timeout_ms)
                return -1;
        }
        if (!stream->owner->up)
            return -1;
        if (send_relay(stream->owner, TM_RELAY_DATA,
                       tm_circuit_nops(stream->owner->circ), stream->sid,
                       (const uint8_t *) dst + offset, chunk, 0))
            return -1;
        offset += chunk;
        *n = offset;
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
    tm_client * cli = stream->owner;
    if (cli->up && stream->state < 2)
    {
        /* docs/torspec/spec/tor-spec/closing-streams.md: originators SHOULD
         * send REASON_MISC */
        uint8_t reason = TM_END_REASON_MISC;
        send_relay(cli, TM_RELAY_END, tm_circuit_nops(cli->circ), stream->sid,
                   &reason, 1, 0);
    }
    tm_stream ** cur = &cli->streams;
    while (*cur)
    {
        if (*cur == stream)
        {
            *cur = stream->next;
            break;
        }
        cur = &(*cur)->next;
    }
    tm_buf_free(&stream->rx);
    free(stream);
}

/**
 * @brief Shared RESOLVE driver: queue RELAY_RESOLVE for name on a fresh
 * StreamID, wait for the matching RESOLVED and check the captured answer kind.
 * The lookup does not allocate a tm_stream.
 * @param cli Client driving the lookup (in/out; on the send path res_sid is
 *            set before sending; res_done, res_type and res_name_len are
 *            initialized after a successful send and can be unchanged on
 *            earlier failure; answer buffers are written only for a parsed
 *            answer).
 * @param name Query string (in; NUL-terminated hostname or in-addr.arpa name;
 *             the wire NUL is appended here; the string is not retained).
 * @param wants_type Answer kind required (in; 4 for an A record, 0 for a PTR
 *                   hostname).
 * @param timeout_ms Wait budget (in; milliseconds; checked after each pump).
 * @return 0 when wait_pred() succeeds and the captured answer kind equals
 * wants_type; -1 when the circuit is down before or during the wait, the send
 * or wait fails, the wait times out, or the captured answer has another kind.
 * @note wait_pred() tests pred before another pump, but checks the timeout
 * after each successful pump. A matching RESOLVED therefore does not override
 * a post-pump timeout or a pump error: if that pump clears cli->up,
 * pump_once() returns -1 and this driver returns -1.
 * @note The query tm_buf append results are ignored; growth failure is not
 * reported and can send a partial query.
 * @note Only the first matching RESOLVED is processed; later matching cells
 * are ignored after res_done is set.
 */
static int
resolve_want (tm_client * cli, const char * name, int wants_type,
              int timeout_ms)
{
    if (!cli->up)
        return -1;
    tm_buf buf;
    tm_buf_init(&buf);
    tm_buf_put(&buf, name, strlen(name));
    /* hostname NUL: docs/torspec/spec/tor-spec/remote-hostname-lookup.md */
    tm_buf_putc(&buf, 0); /* remote-hostname-lookup: NUL; FLAGS absent */
    int      dest        = tm_circuit_nops(cli->circ);
    uint16_t resolve_sid = next_stream_id(cli);
    cli->res_sid         = resolve_sid;
    if (send_relay(cli, TM_RELAY_RESOLVE, dest, resolve_sid, buf.bytes, buf.len,
                   0))
    {
        tm_buf_free(&buf);
        return -1;
    }
    tm_buf_free(&buf);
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
