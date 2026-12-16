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
    int             state;
    int             link_ver;
    int             link4;
    tm_buf          rx;   /* post-TLS byte stream */
    tm_buf          outq; /* cells awaiting socket writes */
    uint8_t         expected_ed[32];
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
tm_chan_set_peer_ipv4 (tm_chan * ch, uint32_t addr)
{
    ch->peer_ip4 = addr;
    ch->has_ip4  = addr != 0;
}

tm_chan *
tm_chan_new_client (tm_tls * tls, const uint8_t expected_ed25519[32])
{
    tm_chan * ch = tm_calloc(sizeof *ch);
    if (!ch)
        return NULL;
    ch->tls   = tls;
    ch->state = TM_CH_TLS;
    tm_buf_init(&ch->rx);
    tm_buf_init(&ch->outq);
    if (expected_ed25519)
        memcpy(ch->expected_ed, expected_ed25519, 32);
    ch->cid_rand = (uint32_t) tm_now_ms();
    tm_rand(&ch->cid_rand, 4);
    return ch;
}

tm_chan *
tm_chan_new_responder (tm_tls * tls, const uint8_t * certs_body,
                       size_t certs_len)
{
    tm_chan * ch = tm_calloc(sizeof *ch);
    if (!ch)
        return NULL;
    ch->tls       = tls;
    ch->state     = TM_CH_TLS;
    ch->is_server = 1;
    tm_buf_init(&ch->rx);
    tm_buf_init(&ch->outq);
    ch->certs_body = certs_body;
    ch->certs_len  = certs_len;
    tm_rand(&ch->cid_rand, 4);
    return ch;
}

int
tm_chan_state (tm_chan * ch)
{
    return ch->state;
}
int
tm_chan_link_ver (tm_chan * ch)
{
    return ch->link_ver;
}
tm_sock
tm_chan_fd (tm_chan * ch)
{
    return tm_tls_fd(ch->tls);
}

/* queue one raw cell into ch (inout: outq grows); see tm_cell_write for
 * framing; returns its 0/-1 */
static int
queue_cell_raw (tm_chan * ch, uint32_t cid, uint8_t cmd, const void * body,
                size_t n)
{
    return tm_cell_write(&ch->outq, ch->link4, cid, cmd, body, n);
}

/* offer our link-version range on ch (inout); 0/-1 from queue_cell_raw */
static int
send_versions (tm_chan * ch)
{
    static const uint8_t ver[] = {0x00, TOR_LINK_VERSION_MIN, 0x00,
                                  TOR_LINK_VERSION_MAX};
    return queue_cell_raw(ch, 0, TM_CMD_VERSIONS, ver, sizeof ver);
}

/* find the highest version we also offer; buf (in: n bytes of 2-octet
 * pairs), best (out: negotiated version). 0 found, -1 malformed/none. */
static int
parse_versions (const uint8_t * versions, size_t n, int * best)
{
    /* VERSIONS body: a sequence of 2-octet version numbers
     * docs/torspec/spec/tor-spec/negotiating-channels.md#VERSIONS-cells */
    if (n == 0 || n % 2)
        return -1;
    *best = 0;
    for (size_t i = 0; i + 1 < n; i += 2)
    {
        int ver = (versions[i] << 8) | versions[i + 1];
        if ((ver == TOR_LINK_VERSION_MIN || ver == TOR_LINK_VERSION_MAX) &&
            ver > *best)
            *best = ver;
    }
    return *best ? 0 : -1;
}

/* queue our NETINFO on ch (inout: uses is_server/peer state); 0/-1 */
static int
send_netinfo (tm_chan * ch)
{
    uint8_t netinfo[11];
    int     n;
    /* BODY layout + octet rules documented at the builder: ADR-001 evidence
     * lives in docs/decisions/ADR-001-netinfo-other-addr.md */
    n = tm_netinfo_body(netinfo, ch->is_server, (uint32_t) tm_now_sec(),
                        ch->has_ip4 ? ch->peer_ip4 : 0u);
    return queue_cell_raw(ch, 0, TM_CMD_NETINFO, netinfo, (size_t) n);
}

/* responder: queue an AUTH_CHALLENGE with no methods on ch (inout);
 * 0/-1 from queue_cell_raw */
static int
send_auth_challenge (tm_chan * ch)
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
    return queue_cell_raw(ch, 0, TM_CMD_AUTH_CHALLENGE, body, sizeof body);
}

/* drain ch->outq (inout) to the socket; 0 = drained or would-block,
 * -1 = hard error (ch faulted) */
static int
try_flush (tm_chan * ch)
{
    int guard = 0;
    while (ch->outq.len > ch->outq.off)
    {
        /* watchdog: a healthy flush drains in a handful of iterations */
        if (++guard > 10000)
        {
            fprintf(stderr, "[flush] write loop stalled\n");
            return -1;
        }
        int written = tm_tls_write(ch->tls, ch->outq.bytes + ch->outq.off,
                                   ch->outq.len - ch->outq.off);
        if (written == TM_TLS_AGAIN)
            return 0;
        if (written < 0)
        {
            ch->state = TM_CH_ERR;
            return -1;
        }
        if (written == 0)
        {
            fprintf(stderr, "[flush] written==0\n");
            return -1;
        }
        tm_buf_consume(&ch->outq, (size_t) written);
    }
    return 0;
}

/* fault the channel: release the cell if one was read (cell: in, may be
 * NULL), set TM_CH_ERR and report the state ch (inout) - the single
 * error exit of the pump, so no failure path
 * can leak a cell body (CODING_STYLE rule 8: structured exits, no goto) */
static int
chan_fail (tm_chan * ch, tm_cell * cell)
{
    if (cell)
        tm_cell_free(cell);
    ch->state = TM_CH_ERR;
    return ch->state;
}

int
tm_chan_pump (tm_chan * ch)
{
    if (ch->state == TM_CH_ERR)
        return ch->state;

    /* ALWAYS retry the flush first: a mid-handshake WANT_WRITE would leave
     * cells (e.g. our NETINFO/CREATE2) stuck in outq forever; the channel
     * never becomes established at the relay, which ignores us in silence */
    if (ch->outq.len > ch->outq.off)
        try_flush(ch);

    if (tm_tls_state(ch->tls) != 0)
    {
        int rc = tm_tls_handshake(ch->tls);
        if (rc == TM_TLS_OK && ch->state == TM_CH_TLS)
        {
            ch->state = TM_CH_VERSIONS_WAIT;
            if (!ch->is_server)
                send_versions(ch);
        }
        if (rc == TM_TLS_ERR)
            ch->state = TM_CH_ERR;
        try_flush(ch);
        return ch->state;
    }
    /* TLS done: pull bytes */
    int rc = tm_tls_read(ch->tls, &ch->rx);
    if (rc == TM_TLS_ERR)
        return chan_fail(ch, NULL);

    for (;;)
    {
        if (ch->state == TM_CH_OPEN)
            break; /* cells: tm_chan_next_cell path */
        tm_cell cell;
        int     link4_now = ch->link_ver >= 4;
        int     read_rc   = tm_cell_read(&ch->rx, link4_now, &cell);
        if (read_rc == 0)
            break;
        if (read_rc < 0)
        {
            return chan_fail(ch, NULL);
        }
        if (tm_trace & TM_TRACE_CELLS)
            tm_log(TM_LOG_D, "hs cell: st=%d cmd=%d len=%zu", ch->state,
                   cell.cmd, cell.body.len);

        if (ch->state == TM_CH_VERSIONS_WAIT)
        {
            if (cell.cmd != TM_CMD_VERSIONS)
            {
                return chan_fail(ch, &cell);
            }
            int best = 0;
            if (parse_versions(cell.body.bytes, cell.body.len, &best))
            {
                return chan_fail(ch, &cell);
            }
            ch->link_ver = best;
            ch->link4    = best >= 4;
            if (ch->is_server)
            {
                /* responder: sends VERSIONS, CERTS, AUTH_CHALLENGE, NETINFO */
                send_versions(ch);
                if (ch->certs_body)
                    queue_cell_raw(ch, 0, TM_CMD_CERTS, ch->certs_body,
                                   ch->certs_len);
                send_auth_challenge(ch);
                send_netinfo(ch);
                ch->netinfo_sent = 1;
                ch->state =
                    TM_CH_NETINFO_WAIT; /* wait for the initiator NETINFO */
            }
            else
            {
                ch->state = TM_CH_CERTS_WAIT;
            }
            tm_cell_free(&cell);
        }
        else if (ch->state == TM_CH_CERTS_WAIT)
        {
            if (cell.cmd != TM_CMD_CERTS)
            {
                return chan_fail(ch, &cell);
            }
            size_t          peer_len = 0;
            const uint8_t * peer_der = tm_tls_peer_cert_der(ch->tls, &peer_len);
            int rv = tm_verify_relay_identity(cell.body.bytes, cell.body.len,
                                              peer_der, peer_len,
                                              ch->expected_ed, ch->signing_pub);
            tm_cell_free(&cell);
            if (rv)
                return chan_fail(ch, NULL);
            ch->state = TM_CH_CHALLENGE_WAIT;
        }
        else if (ch->state == TM_CH_CHALLENGE_WAIT)
        {
            if (cell.cmd == TM_CMD_AUTH_CHALLENGE)
            {
                /* the client does NOT authenticate: an initiator without a
                   relay identity MUST NOT send AUTHENTICATE */
                tm_cell_free(&cell);
            }
            else if (cell.cmd != TM_CMD_NETINFO)
            {
                return chan_fail(ch, &cell);
            }
            else
            { /* NETINFO without challenge: proceed */
                tm_cell_free(&cell);
            }
            if (!ch->netinfo_sent)
            {
                send_netinfo(ch); /* clients never authenticate */
                ch->netinfo_sent = 1;
            }
            ch->state = TM_CH_NETINFO_WAIT;
            continue;
        }
        else if (ch->state == TM_CH_NETINFO_WAIT)
        {
            if (cell.cmd != TM_CMD_NETINFO)
            {
                return chan_fail(ch, &cell);
            }
            tm_cell_free(&cell);
            ch->state = TM_CH_OPEN; /* both roles have now sent and received
                                    NETINFO */
        }
        else
        {
            tm_cell_free(&cell);
            break;
        }
        if (try_flush(ch) < 0)
        {
            return chan_fail(ch, NULL);
        }
    }
    return ch->state;
}

int
tm_chan_send_cell (tm_chan * ch, uint32_t cid, uint8_t cmd, const void * body,
                   size_t n)
{
    if (ch->state != TM_CH_OPEN)
        return -1;
    if (queue_cell_raw(ch, cid, cmd, body, n))
        return -1;
    try_flush(ch);
    return 0;
}

int
tm_chan_next_cell (tm_chan * ch, tm_cell * out)
{
    if (ch->state != TM_CH_OPEN)
        return -1;
    int rc = tm_cell_read(&ch->rx, ch->link4, out);
    return rc <= 0 ? rc : 1;
}

uint32_t
tm_chan_new_circid (tm_chan * ch)
{
    uint32_t cid;
    do
    {
        tm_rand(&cid, 4);
        /* Initiator circuit ids have the high-order bit set; link4 ids are
           32 bits, link3 ids 16 bits
           (docs/torspec/spec/tor-spec/create-created-cells.md#choosing-circid;
           widths: docs/torspec/spec/tor-spec/cell-packet-format.md#circid). */
        if (ch->link4 || cid > 0xffff)
        {
            cid &= 0x7fffffff;
            cid |= 0x80000000; /* client (initiator): MSB=1 */
        }
        else
        {
            cid &= 0x7fff;
            cid |= 0x8000;
        }
    } while (cid == 0);
    (void) ch->cid_rand;
    return cid;
}

void
tm_chan_free (tm_chan * ch)
{
    if (!ch)
        return;
    tm_buf_free(&ch->rx);
    tm_buf_free(&ch->outq);
    tm_tls_free(ch->tls); /* the channel owns its TLS session */
    free(ch);
}
