/**
 * @file
 * @brief SOCKS5 edge service: greeting/methods, CONNECT onto a Tor stream, F0
 * RESOLVE / F1 RESOLVE_PTR and optimistic data.
 * The caller gets one SOCKS5 request per accepted connection; the shared
 * tm_client carries every CONNECT onto a Tor stream and performs both name
 * lookups. Bytes that arrive behind the CONNECT request are forwarded as
 * payload before any reply is awaited. The torspec pages here are loose docs,
 * not a book (module map: docs/spec-map.md).
 * @par Spec
 * docs/torspec/spec/socks-extensions.md
 * docs/torspec/spec/socks-extensions.md#optimistic-data
 * docs/torspec/spec/http-connect.md */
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

/** @brief Pull exactly n bytes off the client connection into buf, pumping the
 * non-blocking socket until they arrive.
 * Bytes already staged in rx are served from there; otherwise the loop polls
 * every POLL_STEP_MS and appends what tm_recv_nb returns. A partial arrival is
 * not a success: the pump continues. The socket is conn->fd - there is no
 * separate client-socket argument. Orderly EOF is reported as failure, never as
 * a short success.
 * @param conn Client connection (in; its fd is polled and read).
 * @param rx Staging buffer (in/out; consumed on success, grows while polling).
 * @param buf Destination for the n bytes (out).
 * @param n Byte count to deliver (in).
 * @param timeout_ms Whole-loop budget in ms measured from entry (in).
 * @return 0 when all n bytes are in buf; -1 on poll failure, receive error,
 * orderly EOF, or expired budget. */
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

/** @brief Push all n bytes of buf to the client connection, retrying the
 * non-blocking send while it makes progress.
 * @param conn Client connection (in; its fd is written).
 * @param buf Bytes to send (in).
 * @param n Byte count (in).
 * @return 0 once every byte is accepted; -1 as soon as a send returns 0
 * (would-block ends the write, it is not waited out) or an error. */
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

/** @brief Write the two-octet {5, rep} greeting/failure frame to the client.
 * @param conn Client connection (in).
 * @param rep REP octet to send (in; 0 ok, 0x04/0x05/0x07 answered failures).
 * @return 0 written, -1 on the underlying write failure. */
static int
socks_reply (tm_conn * conn, uint8_t rep)
{
    uint8_t reply[2] = {5, rep};
    return write_all(conn, reply, 2);
}

/** @brief Read and validate the RFC 1928 greeting, then answer NOAUTH.
 * VER must be 5 and NMETHODS at least 1; the METHOD list is drained whole, and
 * only its first 64 octets are inspected for the NOAUTH offer. NOAUTH (meth 0)
 * is mandatory: a client offering only other methods is refused without a reply
 * frame. On success the {5, 0} NOAUTH answer is written.
 * @param conn Client connection (in; the greeting reply is written here).
 * @param rx Staging buffer (in/out; drained by the greeting).
 * @param timeout_ms Per-read budget in ms (in).
 * @return 0 when the greeting was accepted and NOAUTH answered; -1 on bad
 * version, missing NOAUTH, or a failed read or write. */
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

/** @brief Answer the F0 RESOLVE and F1 RESOLVE_PTR extensions on an
 * already-parsed request header.
 * F0 demands ATYP 3 (DOMAIN) and echoes the IPv4 in BND.ADDR; F1 demands ATYP 1
 * (IPv4), rewrites it as the reversed in-addr.arpa name and answers with the
 * domain in ATYP 3, BND.PORT 0. A name longer than 254 octets is truncated to
 * fit. A failed lookup is answered REP 0x05 and still counts as served. Wrong
 * ATYP or a truncated request is a protocol error.
 * @param socks_ctx Server handle (in; its owner client performs the lookup).
 * @param conn Client connection (in; the reply frame is written here).
 * @param rx Staging buffer (in/out; consumed for the target).
 * @param cmd Command octet (in; TM_SOCKS_CMD_RESOLVE or
 *            TM_SOCKS_CMD_RESOLVE_PTR).
 * @param atyp Address-type octet already read (in; 3 for F0, 1 for F1).
 * @param timeout_ms Per-read budget in ms (in).
 * @return 0 when a reply was written (success or REP 0x05); -1 protocol
 * error. */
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

/** @brief Read the CONNECT target after the request header: ATYP 1 dotted quad,
 * ATYP 3 domain, ATYP 2 IPv6, then BND.PORT.
 * ATYP 1 renders the four octets into host as text. ATYP 3 takes a
 * length-prefixed name (1 to host_cap-1 octets, at most 255 with the sole
 * caller's host[256], and it must fit in host_cap with room for the NUL). ATYP
 * 2 is drained and answered REP 0x04 - IPv6 is not supported. BND.PORT is read
 * network-order and returned in host order.
 * @param conn Client connection (in).
 * @param rx Staging buffer (in/out: consumed for the target and port).
 * @param atyp Address-type octet already read (in).
 * @param host Target host as text, NUL-terminated (out: host_cap bytes).
 * @param host_cap Size of host (in).
 * @param port Destination port, host order (out: written only on 0).
 * @param timeout_ms Per-read budget in ms (in).
 * @return 0 continue with host/port. 1 unsupported ATYP answered (caller
 * stops, does not fail). -1 protocol error. */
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

/** @brief Finish a CONNECT: ensure the circuit, open the Tor stream, send the
 * bound reply, then pump both directions.
 * A missing circuit or an unopenable stream is answered REP 0x05 and returns 0
 * - served, not a protocol break. The bound reply is the all-zero
 * BND.ADDR/BND.PORT frame. Bytes already buffered behind the request go first
 * as optimistic data, as the spec allows. The pump ends on stream EOF, either
 * side closing or erroring, or 60 s with no traffic in either direction; the
 * stream is always closed on the way out.
 * @param socks_ctx Server handle (in; its owner client carries the stream).
 * @param conn Client connection (in; both directions are relayed on its fd).
 * @param rx Staging buffer (in/out; optimistic data is consumed from it).
 * @param host Target host text (in; NUL-terminated).
 * @param port Destination port, host order (in; also the exit-policy guess for
 *             the build).
 * @param timeout_ms Budget in ms for building the circuit (in).
 * @return 0 the session ran to completion (answered errors included); -1
 * when the bound reply itself could not be written. */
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

/** @brief Serve one SOCKS5 request on an accepted connection: greeting, request
 * header, then dispatch to resolve or relay.
 * The 4-octet header is VER CMD RSV ATYP and VER must be 5. F0/F1 go to
 * socks_resolve, CONNECT to the target/relay pair, any other command is
 * answered REP 0x07 and reported as served; a target socks_target answers
 * itself (IPv6) likewise returns 0.
 * @param socks_ctx Server handle (in).
 * @param conn Client connection (in).
 * @param timeout_ms Per-read budget in ms (in).
 * @param rx Staging buffer (in/out; survives into the relay for optimistic
 *           data).
 * @return 0 request served (answered errors included); -1 greeting, header
 * or protocol break. */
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
