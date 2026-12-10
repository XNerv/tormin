/* tormin — TLS channel + in-protocol handshake (link 3/4).
 * Spec: docs/torspec/spec/tor-spec/negotiating-channels.md and
 *       docs/torspec/spec/tor-spec/cell-packet-format.md.
 * States: TLS_WAIT -> VERSIONS_WAIT -> CERTS_WAIT -> CHALLENGE_WAIT ->
 *         NETINFO_WAIT -> OPEN. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include "channel.h"
#include "cert.h"
#include "crypto.h"
#include "tls.h"
#include "../common/util.h"
#include "../common/proto.h"

struct tm_chan
{
    tm_tls *        tls;
    int             is_server;
    int             st;
    int             link_ver;
    int             link4;
    tm_buf          rx;   /* post-TLS byte stream */
    tm_buf          outq; /* cells awaiting socket writes */
    uint8_t         expected_ed[32];
    uint8_t         challenge[32];
    uint8_t         signing_pub[32];
    const uint8_t * certs_body; /* responder */
    size_t          certs_len;
    int             netinfo_sent;
    uint32_t        cid_rand;
    uint32_t        peer_ip4; /* tm_ip4_parse-style (in_addr) value; 0 = none */
    int             has_ip4;
};

int
tm_netinfo_body (uint8_t out[11], int is_server, uint32_t now_sec,
                 uint32_t peer_addr)
{
    /* TIME(4) | ATYPE(1) | ALEN(1) | ADDRESS(ALEN) | N_OTHER(1):
     * docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells —
     * TIME is "the current time, per the server's clock" and a client
     * SHOULD send zeroed TIME (anti-fingerprinting); other_addr, when known,
     * SHOULD carry the actual peer address (ADR-001: live relays drop
     * channels arriving with it zeroed). peer_addr follows the
     * tm_ip4_parse / in_addr convention (first textual octet is the value's
     * low byte), so the wire octets go out in text order - the same rule
     * EXTEND2's [00] specifier applies with a memcpy (build.c). */
    memset(out, 0, 11);
    if (is_server)
    {
        out[0] = (uint8_t) (now_sec >> 24);
        out[1] = (uint8_t) (now_sec >> 16);
        out[2] = (uint8_t) (now_sec >> 8);
        out[3] = (uint8_t) now_sec; /* TIME is a number: big-endian */
    }
    if (peer_addr)
    {
        out[4] = 4;                     /* ATYPE: IPv4 */
        out[5] = 4;                     /* ALEN */
        memcpy(out + 6, &peer_addr, 4); /* memory order == textual order */
        return 11;
    }
    return 7; /* ATYPE 0, ALEN 0, absent address */
}

void
tm_chan_set_peer_ipv4 (tm_chan * c, uint32_t addr)
{
    c->peer_ip4 = addr;
    c->has_ip4  = addr != 0;
}

tm_chan *
tm_chan_new_client (tm_tls * tls, const uint8_t expected_ed25519[32])
{
    tm_chan * c = tm_calloc(sizeof *c);
    if (!c)
        return NULL;
    c->tls = tls;
    c->st  = TM_CH_TLS;
    tm_buf_init(&c->rx);
    tm_buf_init(&c->outq);
    if (expected_ed25519)
        memcpy(c->expected_ed, expected_ed25519, 32);
    c->cid_rand = (uint32_t) tm_now_ms();
    tm_rand(&c->cid_rand, 4);
    return c;
}

tm_chan *
tm_chan_new_responder (tm_tls * tls, const uint8_t * certs_body,
                       size_t certs_len)
{
    tm_chan * c = tm_calloc(sizeof *c);
    if (!c)
        return NULL;
    c->tls       = tls;
    c->st        = TM_CH_TLS;
    c->is_server = 1;
    tm_buf_init(&c->rx);
    tm_buf_init(&c->outq);
    c->certs_body = certs_body;
    c->certs_len  = certs_len;
    tm_rand(&c->cid_rand, 4);
    return c;
}

int
tm_chan_state (tm_chan * c)
{
    return c->st;
}
int
tm_chan_link_ver (tm_chan * c)
{
    return c->link_ver;
}
tm_sock
tm_chan_fd (tm_chan * c)
{
    return tm_tls_fd(c->tls);
}

static int
queue_cell_raw (tm_chan * c, uint32_t cid, uint8_t cmd, const void * b,
                size_t n)
{
    return tm_cell_write(&c->outq, c->link4, cid, cmd, b, n);
}

static int
send_versions (tm_chan * c)
{
    static const uint8_t v[] = {0x00, TOR_LINK_VERSION_MIN, 0x00,
                                TOR_LINK_VERSION_MAX};
    return queue_cell_raw(c, 0, TM_CMD_VERSIONS, v, sizeof v);
}

static int
parse_versions (const uint8_t * b, size_t n, int * best)
{
    /* VERSIONS body: a sequence of 2-octet version numbers
     * docs/torspec/spec/tor-spec/negotiating-channels.md#VERSIONS-cells */
    if (n == 0 || n % 2)
        return -1;
    *best = 0;
    for (size_t i = 0; i + 1 < n; i += 2)
    {
        int v = (b[i] << 8) | b[i + 1];
        if ((v == TOR_LINK_VERSION_MIN || v == TOR_LINK_VERSION_MAX) &&
            v > *best)
            *best = v;
    }
    return *best ? 0 : -1;
}

static int
send_netinfo (tm_chan * c)
{
    uint8_t ni[11];
    int     n;
    /* BODY layout + octet rules documented at the builder: ADR-001 evidence
     * lives in docs/decisions/ADR-001-netinfo-other-addr.md */
    n = tm_netinfo_body(ni, c->is_server, (uint32_t) tm_now_sec(),
                        c->has_ip4 ? c->peer_ip4 : 0u);
    return queue_cell_raw(c, 0, TM_CMD_NETINFO, ni, (size_t) n);
}

static int
send_auth_challenge (tm_chan * c)
{
    /* Body: Challenge(32) | N_Methods(2)=0 | pad — the current layout is
     * Challenge(32)|N_Methods(2)|Methods[] per docs/torspec/spec/tor-spec/
     * negotiating-channels.md#AUTH-CHALLENGE-cells. The mock offers no
     * methods; a client never authenticates its own circuits anyway
     * (docs/torspec/spec/tor-spec/channels.md#does-initiator-authenticate). */
    uint8_t body[36];
    memset(body, 0, sizeof body);
    tm_rand(body, 32);
    /* methods = 0 (implicit LinkAuth v1 only) */
    return queue_cell_raw(c, 0, TM_CMD_AUTH_CHALLENGE, body, sizeof body);
}

static int
try_flush (tm_chan * c)
{
    int guard = 0;
    while (c->outq.len > c->outq.off)
    {
        /* watchdog: a healthy flush drains in a handful of iterations */
        if (++guard > 10000)
        {
            fprintf(stderr, "[flush] write loop stalled\n");
            return -1;
        }
        int w = tm_tls_write(c->tls, c->outq.b + c->outq.off,
                             c->outq.len - c->outq.off);
        if (w == TM_TLS_AGAIN)
            return 0;
        if (w < 0)
        {
            c->st = TM_CH_ERR;
            return -1;
        }
        if (w == 0)
        {
            fprintf(stderr, "[flush] w==0\n");
            return -1;
        }
        tm_buf_consume(&c->outq, (size_t) w);
    }
    return 0;
}

int
tm_chan_pump (tm_chan * c)
{
    if (c->st == TM_CH_ERR)
        return c->st;

    /* ALWAYS retry the flush first: a mid-handshake WANT_WRITE would leave
     * cells (e.g. our NETINFO/CREATE2) stuck in outq forever; the channel
     * never becomes established at the relay, which ignores us in silence */
    if (c->outq.len > c->outq.off)
        try_flush(c);

    if (tm_tls_state(c->tls) != 0)
    {
        int r = tm_tls_handshake(c->tls);
        if (r == TM_TLS_OK && c->st == TM_CH_TLS)
        {
            c->st = TM_CH_VERSIONS_WAIT;
            if (!c->is_server)
                send_versions(c);
        }
        if (r == TM_TLS_ERR)
            c->st = TM_CH_ERR;
        try_flush(c);
        return c->st;
    }
    /* TLS done: pull bytes */
    int r = tm_tls_read(c->tls, &c->rx);
    if (r == TM_TLS_ERR)
    {
        c->st = TM_CH_ERR;
        return c->st;
    }

    for (;;)
    {
        if (c->st == TM_CH_OPEN)
            break; /* cells: tm_chan_next_cell path */
        tm_cell cell;
        int     link4_now = c->link_ver >= 4;
        int     pr        = tm_cell_read(&c->rx, link4_now, &cell);
        if (pr == 0)
            break;
        if (pr < 0)
        {
            c->st = TM_CH_ERR;
            return c->st;
        }
        if (tm_trace & TM_TRACE_CELLS)
            tm_log(TM_LOG_D, "hs cell: st=%d cmd=%d len=%zu", c->st, cell.cmd,
                   cell.body.len);

        if (c->st == TM_CH_VERSIONS_WAIT)
        {
            if (cell.cmd != TM_CMD_VERSIONS)
            {
                tm_cell_free(&cell);
                c->st = TM_CH_ERR;
                return c->st;
            }
            int best = 0;
            if (parse_versions(cell.body.b, cell.body.len, &best))
            {
                tm_cell_free(&cell);
                c->st = TM_CH_ERR;
                return c->st;
            }
            c->link_ver = best;
            c->link4    = best >= 4;
            if (c->is_server)
            {
                /* responder: sends VERSIONS, CERTS, AUTH_CHALLENGE, NETINFO */
                send_versions(c);
                if (c->certs_body)
                    queue_cell_raw(c, 0, TM_CMD_CERTS, c->certs_body,
                                   c->certs_len);
                send_auth_challenge(c);
                send_netinfo(c);
                c->netinfo_sent = 1;
                c->st = TM_CH_NETINFO_WAIT; /* wait for the initiator NETINFO */
            }
            else
            {
                c->st = TM_CH_CERTS_WAIT;
            }
            tm_cell_free(&cell);
        }
        else if (c->st == TM_CH_CERTS_WAIT)
        {
            if (cell.cmd != TM_CMD_CERTS)
            {
                tm_cell_free(&cell);
                c->st = TM_CH_ERR;
                return c->st;
            }
            size_t          plen = 0;
            const uint8_t * pder = tm_tls_peer_cert_der(c->tls, &plen);
            int             rv =
                tm_verify_relay_identity(cell.body.b, cell.body.len, pder, plen,
                                         c->expected_ed, c->signing_pub);
            tm_cell_free(&cell);
            if (rv)
            {
                c->st = TM_CH_ERR;
                return c->st;
            }
            c->st = TM_CH_CHALLENGE_WAIT;
        }
        else if (c->st == TM_CH_CHALLENGE_WAIT)
        {
            if (cell.cmd == TM_CMD_AUTH_CHALLENGE)
            {
                /* the client does NOT authenticate: an initiator without a
                   relay identity MUST NOT send AUTHENTICATE */
                tm_cell_free(&cell);
            }
            else if (cell.cmd != TM_CMD_NETINFO)
            {
                tm_cell_free(&cell);
                c->st = TM_CH_ERR;
                return c->st;
            }
            else
            { /* NETINFO without challenge: proceed */
                tm_cell_free(&cell);
            }
            if (!c->netinfo_sent)
            {
                send_netinfo(c); /* clients never authenticate */
                c->netinfo_sent = 1;
            }
            c->st = TM_CH_NETINFO_WAIT;
            continue;
        }
        else if (c->st == TM_CH_NETINFO_WAIT)
        {
            if (cell.cmd != TM_CMD_NETINFO)
            {
                tm_cell_free(&cell);
                c->st = TM_CH_ERR;
                return c->st;
            }
            tm_cell_free(&cell);
            c->st = TM_CH_OPEN; /* both roles have now sent and received
                                   NETINFO */
        }
        else
        {
            tm_cell_free(&cell);
            break;
        }
        if (try_flush(c) < 0)
        {
            c->st = TM_CH_ERR;
            return c->st;
        }
    }
    return c->st;
}

int
tm_chan_send_cell (tm_chan * c, uint32_t cid, uint8_t cmd, const void * b,
                   size_t n)
{
    if (c->st != TM_CH_OPEN)
        return -1;
    if (queue_cell_raw(c, cid, cmd, b, n))
        return -1;
    try_flush(c);
    return 0;
}

int
tm_chan_next_cell (tm_chan * c, tm_cell * out)
{
    if (c->st != TM_CH_OPEN)
        return -1;
    int r = tm_cell_read(&c->rx, c->link4, out);
    return r <= 0 ? r : 1;
}

void
tm_chan_dbg (tm_chan * c, int n)
{
    fprintf(stderr, "[ch%d] st=%d rx=%zu off=%zu outq=%zu tls=%d\n", n, c->st,
            c->rx.len, c->rx.off, c->outq.len - c->outq.off,
            tm_tls_state(c->tls));
}

uint32_t
tm_chan_new_circid (tm_chan * c)
{
    uint32_t v;
    do
    {
        tm_rand(&v, 4);
        /* Initiator circuit ids have the high-order bit set; link4 ids are
           32 bits, link3 ids 16 bits
           (docs/torspec/spec/tor-spec/create-created-cells.md#choosing-circid;
           widths: docs/torspec/spec/tor-spec/cell-packet-format.md#circid). */
        if (c->link4 || v > 0xffff)
        {
            v &= 0x7fffffff;
            v |= 0x80000000; /* client (initiator): MSB=1 */
        }
        else
        {
            v &= 0x7fff;
            v |= 0x8000;
        }
    } while (v == 0);
    (void) c->cid_rand;
    return v;
}

void
tm_chan_free (tm_chan * c)
{
    if (!c)
        return;
    tm_buf_free(&c->rx);
    tm_buf_free(&c->outq);
    tm_tls_free(c->tls); /* the channel owns its TLS session */
    free(c);
}
