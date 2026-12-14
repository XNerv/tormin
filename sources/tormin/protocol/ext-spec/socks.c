/* tormin - SOCKS5 edge service: greeting/methods, CONNECT onto a Tor
 * stream, F0/F1 RESOLVE/RESOLVED and optimistic data. These are loose
 * torspec docs, not a book (module map: docs/spec-map.md):
 *   docs/torspec/spec/socks-extensions.md, docs/torspec/spec/http-connect.md
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "socks.h"
#include "../common/util.h"
#include "../common/proto.h"

struct tm_socks
{
    tm_client * cl;
};

tm_socks *
tm_socks_new (tm_client * client)
{
    tm_socks * sock = tm_calloc(sizeof *sock);
    if (sock)
        sock->cl = client;
    return sock;
}
void
tm_socks_free (tm_socks * sock)
{
    free(sock);
}

int
tm_socks_ensure_circuit (tm_socks * sock, uint16_t want_port, int timeout_ms)
{
    if (tm_client_up(sock->cl))
        return 0;
    return tm_client_build(sock->cl, want_port, timeout_ms);
}

/* read exactly n bytes into buf, pumping the non-blocking client socket cli
 * until they arrive, the connection breaks or timeout_ms expires. 0 / -1. */
static int
rdn (tm_conn * cli, tm_buf * rx, void * buf, size_t n, int timeout_ms)
{
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        if (rx->len - rx->off >= n)
        {
            memcpy(buf, rx->bytes + rx->off, n);
            tm_buf_consume(rx, n);
            return 0;
        }
        if (tm_sock_pending_data(cli->fd, POLL_STEP_MS) < 0)
            return -1;
        uint8_t tmp[RECV_BUF];
        int     rc = tm_recv_nb(cli->fd, tmp, sizeof tmp);
        if (rc > 0)
            tm_buf_put(rx, tmp, (size_t) rc);
        else if (rc < 0)
            return -1; /* error or orderly EOF; 0 = would-block, keep polling */
        if (tm_mono_ms() - t0 > timeout_ms)
            return -1;
    }
}
/* write all n bytes of buf to the client socket cli. 0 / -1 */
static int
wr (tm_conn * cli, const void * buf, size_t n)
{
    size_t offset = 0;
    while (offset < n)
    {
        int rc = tm_send_nb(cli->fd, (const char *) buf + offset,
                            (int) (n - offset));
        if (rc <= 0)
            return -1;
        offset += (size_t) rc;
    }
    return 0;
}

/* short {VER, REP} reply: the two-octet greeting/failure writer sites */
static int
socks_reply (tm_conn * cli, uint8_t rep)
{
    uint8_t f[2] = {5, rep};
    return wr(cli, f, 2);
}

/* greeting: VER, NMETHODS, METHODS drain; NOAUTH (meth 0) required —
 * RFC 1928 greeting/methods + docs/torspec/spec/socks-extensions.md */
static int
socks_greeting (tm_conn * cli, tm_buf * rxp, int timeout_ms)
{
    uint8_t hdr[3];
    if (rdn(cli, rxp, hdr, 2, timeout_ms))
        return -1; /* VER, NMETHODS */
    if (hdr[0] != 5)
        return -1;
    int nm = hdr[1];
    if (nm <= 0)
        return -1;
    uint8_t meths[64];
    int     scan = nm < (int) sizeof meths ? nm : (int) sizeof meths;
    if (rdn(cli, rxp, meths, (size_t) scan, timeout_ms))
        return -1;
    for (int i = scan; i < nm; i++)
    {
        uint8_t meth;
        if (rdn(cli, rxp, &meth, 1, timeout_ms))
            return -1;
    } /* drain */
    int has_noauth = 0;
    for (int i = 0; i < scan; i++)
        if (meths[i] == 0)
            has_noauth = 1;
    if (!has_noauth)
        return -1;
    if (socks_reply(cli, 0))
        return -1;
    return 0;
}

static int
socks_resolve (tm_socks * sock, tm_conn * cli, tm_buf * rxp, int cmd, int atyp,
               int timeout_ms)
{
    /* docs/torspec/spec/socks-extensions.md: F0 RESOLVE carries a DOMAIN
     * name and answers with BND.ADDR = IPv4; F1 RESOLVE_PTR carries an
     * IPv4 and answers with a domain name. Failures: rep 0x05. */
    if (cmd == TM_SOCKS_CMD_RESOLVE)
    {
        if (atyp != 3)
            return -1;
        char    host[256] = {0};
        uint8_t hl;
        if (rdn(cli, rxp, &hl, 1, timeout_ms))
            return -1;
        if (hl == 0 || hl > 254)
            return -1;
        if (rdn(cli, rxp, host, hl, timeout_ms))
            return -1;
        host[hl] = 0;
        uint8_t ip4[4];
        if (tm_client_resolve(sock->cl, host, ip4, SOCKS_WAIT_MS))
        {
            socks_reply(cli, 0x05);
            return 0;
        }
        uint8_t r8[8] = {5, 0, 0, 1, 0, 0, 0, 0}; /* VER|REP|RSV|ATYP4|ADDR */
        memcpy(r8 + 4, ip4, 4);
        return wr(cli, r8, 8);
    }
    if (atyp != 1)
        return -1;
    uint8_t a4[4];
    if (rdn(cli, rxp, a4, 4, timeout_ms))
        return -1;
    char arpa[80];
    snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", (unsigned) a4[3],
             (unsigned) a4[2], (unsigned) a4[1], (unsigned) a4[0]);
    char name[256];
    if (tm_client_resolve_ptr(sock->cl, arpa, name, sizeof name, SOCKS_WAIT_MS))
    {
        socks_reply(cli, 0x05);
        return 0;
    }
    size_t nl = strlen(name);
    if (nl > 254)
        nl = 254;
    uint8_t rr[4 + 1 + 254 + 2];
    memcpy(rr, "\x05\x00\x00\x03", 4);
    rr[4] = (uint8_t) nl;
    memcpy(rr + 5, name, nl);
    rr[5 + nl]     = 0;
    rr[5 + nl + 1] = 0; /* BND.PORT = 0 */
    return wr(cli, rr, 5 + nl + 2);
}

/* CONNECT target: ATYP 1/3/2 + BND.PORT read.
 * returns 0 to continue; -1 protocol error; 1 unsupported answered */
static int
socks_target (tm_conn * cli, tm_buf * rxp, int atyp, char * host, size_t hostsz,
              uint16_t * port, int timeout_ms)
{
    if (atyp == 1)
    {
        uint8_t addr[4];
        if (rdn(cli, rxp, addr, 4, timeout_ms))
            return -1;
        snprintf(host, hostsz, "%u.%u.%u.%u", addr[0], addr[1], addr[2],
                 addr[3]);
    }
    else if (atyp == 3)
    {
        uint8_t hl;
        if (rdn(cli, rxp, &hl, 1, timeout_ms))
            return -1;
        if (!hl || (size_t) hl >= hostsz)
            return -1; /* RFC 1928: 1..255 octets, and it must fit
                        * (socks-extensions.md; the check mirrors
                        * socks_resolve's domain guard) */
        if (rdn(cli, rxp, host, hl, timeout_ms))
            return -1;
        host[hl] = 0;
    }
    else if (atyp == 2)
    {
        uint8_t addr[16];
        if (rdn(cli, rxp, addr, 16, timeout_ms))
            return -1;
        socks_reply(cli, 0x04);
        return 1;
    } /* IPv6 not supported */
    else
        return -1;
    uint8_t pb[2];
    if (rdn(cli, rxp, pb, 2, timeout_ms))
        return -1;
    *port = (uint16_t) ((pb[0] << 8) | pb[1]);
    return 0;
}

/* CONNECT tail: circuit, stream open, bound reply, optimistic data, pump.
 * tm_stream_open/close stay ordered exactly as before the split */
static int
socks_relay (tm_socks * sock, tm_conn * cli, tm_buf * rxp, const char * host,
             uint16_t port, int timeout_ms)
{
    if (tm_socks_ensure_circuit(sock, port, timeout_ms))
    {
        socks_reply(cli, 0x05);
        return 0;
    }
    tm_stream * st = tm_stream_open(sock->cl, host, port, OPEN_STREAM_WAIT_MS);
    if (!st)
    {
        socks_reply(cli, 0x05);
        return 0;
    }
    uint8_t bound[10] = {5, 0, 0, 1, 0,
                         0, 0, 0, 0, 0}; /* VER|REP|RSV|ATYP|BNDADDR|BNDPORT */
    if (wr(cli, bound, 10))
    {
        tm_stream_close(st);
        return -1;
    }

    /* docs/torspec/spec/socks-extensions.md (optimistic data): bytes that
     * arrived with the CONNECT request are payload — forward them first */
    if (rxp->len > rxp->off)
    {
        size_t extra = rxp->len - rxp->off, n = 0;
        tm_stream_write(st, rxp->bytes + rxp->off, extra, &n, SOCKS_WAIT_MS);
        tm_buf_consume(rxp, extra);
    }

    /* relay: socks<->stream */
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        size_t  n;
        uint8_t buf[RECV_BUF];
        if (tm_stream_read(st, buf, sizeof buf, &n, 0) == 0 && n)
        {
            if (wr(cli, buf, n))
                break;
            t0 = tm_mono_ms();
        }
        if (tm_stream_eof(st))
            break;
        int rdy = tm_sock_pending_data(cli->fd, POLL_STEP_MS);
        if (rdy > 0)
        {
            int rc = tm_recv_nb(cli->fd, buf, sizeof buf);
            if (rc > 0)
            {
                if (tm_stream_write(st, buf, (size_t) rc, &n, SOCKS_WAIT_MS))
                    break;
                t0 = tm_mono_ms();
            }
            else if (rc == 0)
                break;
            else
                break;
        }
        if (tm_mono_ms() - t0 > 60000)
            break; /* idle timeout */
    }
    tm_stream_close(st);
    return 0;
}

static int
tm_socks_serve (tm_socks * sock, tm_conn * cli, int timeout_ms, tm_buf * rxp)
{
    if (socks_greeting(cli, rxp, timeout_ms))
        return -1;

    uint8_t hdr[4];
    if (rdn(cli, rxp, hdr, 4, timeout_ms))
        return -1; /* VER CMD RSV ATYP */
    if (hdr[0] != 5)
        return -1;
    int cmd  = hdr[1];
    int atyp = hdr[3];

    if (cmd == TM_SOCKS_CMD_RESOLVE || cmd == TM_SOCKS_CMD_RESOLVE_PTR)
        return socks_resolve(sock, cli, rxp, cmd, atyp, timeout_ms);
    if (cmd != TM_SOCKS_CMD_CONNECT)
    { /* 0x07: cmd not supported */
        socks_reply(cli, 0x07);
        return 0;
    }

    char     host[256] = {0};
    uint16_t port      = 0;
    int rc = socks_target(cli, rxp, atyp, host, sizeof host, &port, timeout_ms);
    if (rc < 0)
        return -1;
    if (rc > 0)
        return 0;
    return socks_relay(sock, cli, rxp, host, port, timeout_ms);
}

int
tm_socks_serve_once (tm_socks * sock, tm_sock listener, int timeout_ms)
{
    if (tm_sock_pending_data(listener, timeout_ms) <= 0)
        return 0;
    tm_conn cli;
    memset(&cli, 0, sizeof cli);
    cli.fd = TM_SOCK_BAD;
    int rc = tm_accept_nb(listener, &cli);
    if (rc != 1)
        return rc;
    tm_socks_handle(sock, &cli, 30000); /* protocol timeout, not poll */
    tm_sock_close(cli.fd);
    return 1;
}

int
tm_socks_handle (tm_socks * sock, tm_conn * cli, int timeout_ms)
{
    tm_buf rx;
    tm_buf_init(&rx);
    int rc = tm_socks_serve(sock, cli, timeout_ms, &rx);
    tm_buf_free(&rx);
    return rc;
}
