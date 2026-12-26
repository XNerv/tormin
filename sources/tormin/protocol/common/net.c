/**
 * @file
 * @brief TCP socket seam plus IPv4 and EXTEND link-specifier helpers.
 * Socket operations look up tm_if->transport and forward to it; the file
 * carries no OS headers (ADR-013). With no backend bound, dispatching
 * functions report their error shape: -1, or TM_SOCK_BAD for tm_listen;
 * tm_sock_close() is a no-op. The IPv4 and tm_ls_find() helpers are local
 * pure-C utilities and do not require a backend.
 * @par Spec
 * - docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND: EXTEND2
 *   link-specifier framing.
 */
#include <stdio.h>
#include <string.h>
#include "net.h"
#include "util.h"
#include "ifaces.h"

/**
 * @brief Decide the table to call: the registered bundle's transport when a
 * backend is bound, NULL when none is. Each caller applies its own no-backend
 * policy: an error return, or a no-op for tm_sock_close().
 */
#define TRANSPORT_DISPATCH() (tm_if ? tm_if->transport : NULL)

int
tm_net_init (void)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    return disp ? disp->init() : -1;
}

static int
parse_octet (const char ** text, unsigned * out)
{
    const char * p      = *text;
    unsigned     value  = 0;
    int          digits = 0;
    while (*p >= '0' && *p <= '9')
    {
        unsigned digit = (unsigned) (*p - '0');
        if (digits == 3 || value > 25 || (value == 25 && digit > 5))
            return -1;
        value = value * 10 + digit;
        digits++;
        p++;
    }
    if (digits == 0)
        return -1;
    *text = p;
    *out  = value;
    return 0;
}

int
tm_ip4_parse (const char * dotted, uint32_t * out_be)
{
    const char * p = dotted;
    unsigned     octet[4];
    int          i;
    if (!dotted || !out_be)
        return -1;
    for (i = 0; i < 4; i++)
    {
        if (parse_octet(&p, &octet[i]) < 0)
            return -1;
        if (i < 3)
        {
            if (*p != '.')
                return -1;
            p++;
        }
    }
    if (*p != 0)
        return -1;
    /* Same convention as in_addr.s_addr on this platform: the first octet is
     * the low byte of the value; memmove to sin_addr yields network order.
     */
    *out_be = ((uint32_t) octet[3] << 24) | (octet[2] << 16) | (octet[1] << 8) |
              octet[0];
    return 0;
}

int
tm_ip4_format (uint32_t ip_be, char * out, size_t cap)
{
    unsigned char * octets = (unsigned char *) &ip_be;
    return snprintf(out, cap, "%u.%u.%u.%u", octets[0], octets[1], octets[2],
                    octets[3]);
}

int
tm_conn_connect_nb (tm_conn * conn, const char * dotted_ip, uint16_t port)
{
    const tormin_transport * disp   = TRANSPORT_DISPATCH();
    tormin_handle            handle = 0;
    int                      rc;
    if (!disp || tm_net_init())
        return -1;
    memset(conn, 0, sizeof *conn);
    if (tm_ip4_parse(dotted_ip, &conn->ip_be))
        return -1;
    conn->port = port;
    rc         = disp->dial(&handle, dotted_ip, port);
    if (rc < 0)
        return -1;
    conn->fd         = (tm_sock) handle;
    conn->connecting = (rc == 0);
    return rc;
}

int
tm_conn_connect_poll (tm_conn * conn)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    if (!disp)
        return -1;
    if (!conn->connecting)
        return conn->fd == TM_SOCK_BAD ? -1 : 1;
    int rc = disp->dial_poll((tormin_handle) conn->fd);
    if (rc == 1)
        conn->connecting = 0;
    if (rc < 0)
        disp->close((tormin_handle) conn->fd);
    return rc;
}

tm_sock
tm_listen (const char * dotted_ip, uint16_t port, uint16_t * bound_port_out)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    tormin_handle            handle;
    if (!disp)
        return TM_SOCK_BAD;
    if (tm_net_init())
        return TM_SOCK_BAD;
    handle = disp->listen(dotted_ip, port, bound_port_out);
    return (tm_sock) (handle ? handle : TM_SOCK_BAD);
}

int
tm_accept_nb (tm_sock listener, tm_conn * conn)
{
    const tormin_transport * disp   = TRANSPORT_DISPATCH();
    tormin_handle            handle = 0;
    uint32_t                 ip     = 0;
    uint16_t                 port   = 0;
    int                      rc;
    if (!disp)
        return -1;
    rc = disp->accept((tormin_handle) listener, &handle, &ip, &port);
    if (rc == 1)
    {
        memset(conn, 0, sizeof *conn);
        conn->fd    = (tm_sock) handle;
        conn->ip_be = ip;
        conn->port  = port;
    }
    return rc;
}

void
tm_sock_close (tm_sock sock)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    if (disp && sock != TM_SOCK_BAD)
        disp->close((tormin_handle) sock);
}

int
tm_sock_pending_data (tm_sock sock, int timeout_ms)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    return disp ? disp->readable((tormin_handle) sock, timeout_ms) : -1;
}

int
tm_send_nb (tm_sock sock, const void * buf, int len)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    return disp ? disp->send((tormin_handle) sock, buf, len) : -1;
}

int
tm_recv_nb (tm_sock sock, void * buf, int cap)
{
    const tormin_transport * disp = TRANSPORT_DISPATCH();
    return disp ? disp->recv((tormin_handle) sock, buf, cap) : -1;
}

const uint8_t *
tm_ls_find (const uint8_t * block, size_t len, uint8_t type, size_t want)
{
    size_t pos = 1;
    int    n   = len ? (int) block[0] : 0;
    while (n-- > 0 && pos + 2 <= len)
    {
        uint8_t ls_type = block[pos], ls_len = block[pos + 1];
        if (pos + 2 + (size_t) ls_len > len)
            break;
        if (ls_type == type && (size_t) ls_len == want)
            return block + pos + 2;
        pos += 2 + (size_t) ls_len;
    }
    return NULL;
}
