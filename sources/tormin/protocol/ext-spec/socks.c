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
    tm_client * owner;
};

tm_socks *
tm_socks_new (tm_client * client)
{
    tm_socks * socks_ctx = tm_calloc(sizeof *socks_ctx);
    if (socks_ctx)
        socks_ctx->owner = client;
    return socks_ctx;
}
void
tm_socks_free (tm_socks * socks_ctx)
{
    free(socks_ctx);
}

int
tm_socks_ensure_circuit (tm_socks * socks_ctx, uint16_t want_port,
                         int timeout_ms)
{
    if (tm_client_up(socks_ctx->owner))
        return 0;
    return tm_client_build(socks_ctx->owner, want_port, timeout_ms);
}

/* read exactly n bytes into buf, pumping the non-blocking client socket cli
 * until they arrive, the connection breaks or timeout_ms expires. 0 / -1. */
static int
read_exact (tm_conn * conn, tm_buf * rx, void * buf, size_t n, int timeout_ms)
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
        if (tm_sock_pending_data(conn->fd, POLL_STEP_MS) < 0)
            return -1;
        uint8_t chunk[RECV_BUF];
        int     rc = tm_recv_nb(conn->fd, chunk, sizeof chunk);
        if (rc > 0)
            tm_buf_put(rx, chunk, (size_t) rc);
        else if (rc < 0)
            return -1; /* error or orderly EOF; 0 = would-block, keep polling */
        if (tm_mono_ms() - t0 > timeout_ms)
            return -1;
    }
}
/* write all n bytes of buf to the client socket cli. 0 / -1 */
static int
write_all (tm_conn * conn, const void * buf, size_t n)
{
    size_t offset = 0;
    while (offset < n)
    {
        int rc = tm_send_nb(conn->fd, (const char *) buf + offset,
                            (int) (n - offset));
        if (rc <= 0)
            return -1;
        offset += (size_t) rc;
    }
    return 0;
}

/* short {VER, REP} reply: the two-octet greeting/failure writer sites */
static int
socks_reply (tm_conn * conn, uint8_t rep)
{
    uint8_t reply[2] = {5, rep};
    return write_all(conn, reply, 2);
}

/* greeting: VER, NMETHODS, METHODS drain; NOAUTH (meth 0) required —
 * RFC 1928 greeting/methods + docs/torspec/spec/socks-extensions.md */
static int
socks_greeting (tm_conn * conn, tm_buf * rx, int timeout_ms)
{
    uint8_t hdr[3];
    if (read_exact(conn, rx, hdr, 2, timeout_ms))
        return -1; /* VER, NMETHODS */
    if (hdr[0] != 5)
        return -1;
    int n_meths = hdr[1];
    if (n_meths <= 0)
        return -1;
    uint8_t meths[64];
    int n_scan = n_meths < (int) sizeof meths ? n_meths : (int) sizeof meths;
    if (read_exact(conn, rx, meths, (size_t) n_scan, timeout_ms))
        return -1;
    for (int i = n_scan; i < n_meths; i++)
    {
        uint8_t meth;
        if (read_exact(conn, rx, &meth, 1, timeout_ms))
            return -1;
    } /* drain */
    int has_noauth = 0;
    for (int i = 0; i < n_scan; i++)
        if (meths[i] == 0)
            has_noauth = 1;
    if (!has_noauth)
        return -1;
    if (socks_reply(conn, 0))
        return -1;
    return 0;
}

static int
socks_resolve (tm_socks * socks_ctx, tm_conn * conn, tm_buf * rx, int cmd,
               int atyp, int timeout_ms)
{
    /* docs/torspec/spec/socks-extensions.md: F0 RESOLVE carries a DOMAIN
     * name and answers with BND.ADDR = IPv4; F1 RESOLVE_PTR carries an
     * IPv4 and answers with a domain name. Failures: rep 0x05. */
    if (cmd == TM_SOCKS_CMD_RESOLVE)
    {
        if (atyp != 3)
            return -1;
        char    host[256] = {0};
        uint8_t host_len;
        if (read_exact(conn, rx, &host_len, 1, timeout_ms))
            return -1;
        if (host_len == 0 || host_len > 254)
            return -1;
        if (read_exact(conn, rx, host, host_len, timeout_ms))
            return -1;
        host[host_len] = 0;
        uint8_t ip4[4];
        if (tm_client_resolve(socks_ctx->owner, host, ip4, SOCKS_WAIT_MS))
        {
            socks_reply(conn, 0x05);
            return 0;
        }
        uint8_t reply_ip4[8] = {5, 0, 0, 1,
                                0, 0, 0, 0}; /* VER|REP|RSV|ATYP4|ADDR */
        memcpy(reply_ip4 + 4, ip4, 4);
        return write_all(conn, reply_ip4, 8);
    }
    if (atyp != 1)
        return -1;
    uint8_t addr[4];
    if (read_exact(conn, rx, addr, 4, timeout_ms))
        return -1;
    char arpa[80];
    snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", (unsigned) addr[3],
             (unsigned) addr[2], (unsigned) addr[1], (unsigned) addr[0]);
    char name[256];
    if (tm_client_resolve_ptr(socks_ctx->owner, arpa, name, sizeof name,
                              SOCKS_WAIT_MS))
    {
        socks_reply(conn, 0x05);
        return 0;
    }
    size_t name_len = strlen(name);
    if (name_len > 254)
        name_len = 254;
    uint8_t reply_name[4 + 1 + 254 + 2];
    memcpy(reply_name, "\x05\x00\x00\x03", 4);
    reply_name[4] = (uint8_t) name_len;
    memcpy(reply_name + 5, name, name_len);
    reply_name[5 + name_len]     = 0;
    reply_name[5 + name_len + 1] = 0; /* BND.PORT = 0 */
    return write_all(conn, reply_name, 5 + name_len + 2);
}

/* CONNECT target: ATYP 1/3/2 + BND.PORT read.
 * returns 0 to continue; -1 protocol error; 1 unsupported answered */
static int
socks_target (tm_conn * conn, tm_buf * rx, int atyp, char * host,
              size_t host_cap, uint16_t * port, int timeout_ms)
{
    if (atyp == 1)
    {
        uint8_t addr[4];
        if (read_exact(conn, rx, addr, 4, timeout_ms))
            return -1;
        snprintf(host, host_cap, "%u.%u.%u.%u", addr[0], addr[1], addr[2],
                 addr[3]);
    }
    else if (atyp == 3)
    {
        uint8_t host_len;
        if (read_exact(conn, rx, &host_len, 1, timeout_ms))
            return -1;
        if (!host_len || (size_t) host_len >= host_cap)
            return -1; /* RFC 1928: 1..255 octets, and it must fit
                        * (socks-extensions.md; the check mirrors
                        * socks_resolve's domain guard) */
        if (read_exact(conn, rx, host, host_len, timeout_ms))
            return -1;
        host[host_len] = 0;
    }
    else if (atyp == 2)
    {
        uint8_t addr[16];
        if (read_exact(conn, rx, addr, 16, timeout_ms))
            return -1;
        socks_reply(conn, 0x04);
        return 1;
    } /* IPv6 not supported */
    else
        return -1;
    uint8_t port_bytes[2];
    if (read_exact(conn, rx, port_bytes, 2, timeout_ms))
        return -1;
    *port = (uint16_t) ((port_bytes[0] << 8) | port_bytes[1]);
    return 0;
}

/* CONNECT tail: circuit, stream open, bound reply, optimistic data, pump.
 * tm_stream_open/close stay ordered exactly as before the split */
static int
socks_relay (tm_socks * socks_ctx, tm_conn * conn, tm_buf * rx,
             const char * host, uint16_t port, int timeout_ms)
{
    if (tm_socks_ensure_circuit(socks_ctx, port, timeout_ms))
    {
        socks_reply(conn, 0x05);
        return 0;
    }
    tm_stream * stream =
        tm_stream_open(socks_ctx->owner, host, port, OPEN_STREAM_WAIT_MS);
    if (!stream)
    {
        socks_reply(conn, 0x05);
        return 0;
    }
    uint8_t bound[10] = {5, 0, 0, 1, 0,
                         0, 0, 0, 0, 0}; /* VER|REP|RSV|ATYP|BNDADDR|BNDPORT */
    if (write_all(conn, bound, 10))
    {
        tm_stream_close(stream);
        return -1;
    }

    /* docs/torspec/spec/socks-extensions.md (optimistic data): bytes that
     * arrived with the CONNECT request are payload — forward them first */
    if (rx->len > rx->off)
    {
        size_t extra = rx->len - rx->off, n = 0;
        tm_stream_write(stream, rx->bytes + rx->off, extra, &n, SOCKS_WAIT_MS);
        tm_buf_consume(rx, extra);
    }

    /* relay: socks<->stream */
    int64_t t0 = tm_mono_ms();
    for (;;)
    {
        size_t  n;
        uint8_t buf[RECV_BUF];
        if (tm_stream_read(stream, buf, sizeof buf, &n, 0) == 0 && n)
        {
            if (write_all(conn, buf, n))
                break;
            t0 = tm_mono_ms();
        }
        if (tm_stream_eof(stream))
            break;
        int rdy = tm_sock_pending_data(conn->fd, POLL_STEP_MS);
        if (rdy > 0)
        {
            int rc = tm_recv_nb(conn->fd, buf, sizeof buf);
            if (rc > 0)
            {
                if (tm_stream_write(stream, buf, (size_t) rc, &n,
                                    SOCKS_WAIT_MS))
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
    tm_stream_close(stream);
    return 0;
}

static int
tm_socks_serve (tm_socks * socks_ctx, tm_conn * conn, int timeout_ms,
                tm_buf * rx)
{
    if (socks_greeting(conn, rx, timeout_ms))
        return -1;

    uint8_t hdr[4];
    if (read_exact(conn, rx, hdr, 4, timeout_ms))
        return -1; /* VER CMD RSV ATYP */
    if (hdr[0] != 5)
        return -1;
    int cmd  = hdr[1];
    int atyp = hdr[3];

    if (cmd == TM_SOCKS_CMD_RESOLVE || cmd == TM_SOCKS_CMD_RESOLVE_PTR)
        return socks_resolve(socks_ctx, conn, rx, cmd, atyp, timeout_ms);
    if (cmd != TM_SOCKS_CMD_CONNECT)
    { /* 0x07: cmd not supported */
        socks_reply(conn, 0x07);
        return 0;
    }

    char     host[256] = {0};
    uint16_t port      = 0;
    int rc = socks_target(conn, rx, atyp, host, sizeof host, &port, timeout_ms);
    if (rc < 0)
        return -1;
    if (rc > 0)
        return 0;
    return socks_relay(socks_ctx, conn, rx, host, port, timeout_ms);
}

int
tm_socks_serve_once (tm_socks * socks_ctx, tm_sock listener, int timeout_ms)
{
    if (tm_sock_pending_data(listener, timeout_ms) <= 0)
        return 0;
    tm_conn conn;
    memset(&conn, 0, sizeof conn);
    conn.fd = TM_SOCK_BAD;
    int rc  = tm_accept_nb(listener, &conn);
    if (rc != 1)
        return rc;
    tm_socks_handle(socks_ctx, &conn, 30000); /* protocol timeout, not poll */
    tm_sock_close(conn.fd);
    return 1;
}

int
tm_socks_handle (tm_socks * socks_ctx, tm_conn * conn, int timeout_ms)
{
    tm_buf rx;
    tm_buf_init(&rx);
    int rc = tm_socks_serve(socks_ctx, conn, timeout_ms, &rx);
    tm_buf_free(&rx);
    return rc;
}
