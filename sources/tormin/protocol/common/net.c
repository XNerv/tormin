/* tormin — TCP socket seam: pure dispatch to the transport interface.
 * No OS headers belong in this file (tor code, ADR-013). */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "net.h"
#include "util.h"
#include "ifaces.h"

#define TR() (tm_if ? tm_if->transport : NULL)

int
tm_net_init (void)
{
    const tormin_transport * t = TR();
    return t ? t->init() : -1;
}

int
tm_ip4_parse (const char * dotted, uint32_t * out_be)
{
    unsigned o[4];
    char     tail;
    if (!dotted ||
        sscanf(dotted, "%u.%u.%u.%u%c", &o[0], &o[1], &o[2], &o[3], &tail) != 4)
        return -1;
    if (o[0] > 255 || o[1] > 255 || o[2] > 255 || o[3] > 255)
        return -1;
    /* same convention as in_addr.s_addr on this platform: the FIRST octet is
     * the low byte of the value; memmove to sin_addr yields network order */
    *out_be = ((uint32_t) o[3] << 24) | (o[2] << 16) | (o[1] << 8) | o[0];
    return 0;
}

int
tm_ip4_format (uint32_t ip_be, char * out, size_t cap)
{
    unsigned char * p = (unsigned char *) &ip_be;
    return snprintf(out, cap, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
}

int
tm_conn_connect_nb (tm_conn * c, const char * ip, uint16_t port)
{
    const tormin_transport * t = TR();
    tormin_handle            h = 0;
    int                      r;
    if (!t || tm_net_init())
        return -1;
    memset(c, 0, sizeof *c);
    if (tm_ip4_parse(ip, &c->ip_be))
        return -1;
    c->port = port;
    r       = t->dial(&h, ip, port);
    if (r < 0)
        return -1;
    c->fd         = (tm_sock) h;
    c->connecting = (r == 0);
    return r;
}

int
tm_conn_connect_poll (tm_conn * c)
{
    const tormin_transport * t = TR();
    if (!t)
        return -1;
    if (!c->connecting)
        return c->fd == TM_SOCK_BAD ? -1 : 1;
    int r = t->dial_poll((tormin_handle) c->fd);
    if (r == 1)
        c->connecting = 0;
    if (r < 0)
        t->close((tormin_handle) c->fd);
    return r;
}

tm_sock
tm_listen (const char * ip, uint16_t port, uint16_t * got)
{
    const tormin_transport * t = TR();
    tormin_handle            h;
    if (!t)
        return TM_SOCK_BAD;
    if (tm_net_init())
        return TM_SOCK_BAD;
    h = t->listen(ip, port, got);
    return (tm_sock) (h ? h : TM_SOCK_BAD);
}

int
tm_accept_nb (tm_sock listener, tm_conn * out)
{
    const tormin_transport * t    = TR();
    tormin_handle            h    = 0;
    uint32_t                 ip   = 0;
    uint16_t                 port = 0;
    int                      r;
    if (!t)
        return -1;
    r = t->accept((tormin_handle) listener, &h, &ip, &port);
    if (r == 1)
    {
        memset(out, 0, sizeof *out);
        out->fd    = (tm_sock) h;
        out->ip_be = ip;
        out->port  = port;
    }
    return r;
}

void
tm_sock_close (tm_sock s)
{
    const tormin_transport * t = TR();
    if (t && s != TM_SOCK_BAD)
        t->close((tormin_handle) s);
}

int
tm_sock_pending_data (tm_sock s, int timeout_ms)
{
    const tormin_transport * t = TR();
    return t ? t->readable((tormin_handle) s, timeout_ms) : -1;
}

int
tm_send_nb (tm_sock s, const void * buf, int len)
{
    const tormin_transport * t = TR();
    return t ? t->send((tormin_handle) s, buf, len) : -1;
}

int
tm_recv_nb (tm_sock s, void * buf, int cap)
{
    const tormin_transport * t = TR();
    return t ? t->recv((tormin_handle) s, buf, cap) : -1;
}

const uint8_t *
tm_ls_find (const uint8_t * block, size_t len, uint8_t type, size_t want)
{
    /* link-specifier block reader (docs/torspec/spec/tor-spec/
     * create-created-cells.md#EXTEND): NSPEC-driven walk, returns the value
     * of the first specifier of `type` with length `want`, else NULL.
     * Malformed blocks stop at the first out-of-bounds entry (fail closed).
     * Replaces the hand-rolled walks of link_scan, hs_build_three's digest
     * copy and pick_rp's intro-point match (ADR-012). */
    size_t p = 1;
    int    n = len ? (int) block[0] : 0;
    while (n-- > 0 && p + 2 <= len)
    {
        uint8_t lt = block[p], ll = block[p + 1];
        if (p + 2 + (size_t) ll > len)
            break;
        if (lt == type && (size_t) ll == want)
            return block + p + 2;
        p += 2 + (size_t) ll;
    }
    return NULL;
}
