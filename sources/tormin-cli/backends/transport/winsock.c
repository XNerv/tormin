/* tormin reference transport backend: winsock (Windows).
 * Implements tormin_transport (include/tormin/tormin.h section 2).
 * This file — and its siblings under backends/ — are the only places in the
 * product where OS socket APIs appear; the protocol core never sees them
 * (ADR-013). */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"

static int
ip4_parse (const char * dotted, uint32_t * out_be)
{
    unsigned octet[4];
    if (!dotted || sscanf(dotted, "%u.%u.%u.%u", &octet[0], &octet[1],
                          &octet[2], &octet[3]) != 4)
        return -1;
    if (octet[0] > 255 || octet[1] > 255 || octet[2] > 255 || octet[3] > 255)
        return -1;
    *out_be = (uint32_t) octet[0] | ((uint32_t) octet[1] << 8) |
              ((uint32_t) octet[2] << 16) | ((uint32_t) octet[3] << 24);
    return 0; /* same convention as tormin_transport.accept */
}

static void
set_nb (SOCKET sock)
{
    u_long nonblock = 1;
    ioctlsocket(sock, FIONBIO, &nonblock);
}

static int
tr_init (void)
{
    static int done;
    if (!done)
    {
        WSADATA wsa_data;
        if (WSAStartup(MAKEWORD(2, 2), &wsa_data))
            return -1;
        done = 1;
    }
    return 0;
}

static int
tr_dial (tormin_handle * out, const char * ip, uint16_t port)
{
    uint32_t ip_be = 0;
    if (tr_init())
        return -1;
    if (ip4_parse(ip, &ip_be))
        return -1;
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
        return -1;
    set_nb(sock);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(port);
    memmove(&sa.sin_addr.s_addr, &ip_be, 4);
    if (connect(sock, (struct sockaddr *) &sa, sizeof sa) == 0)
    {
        *out = (tormin_handle) (uintptr_t) sock;
        return 1;
    }
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS)
    {
        closesocket(sock);
        return -1;
    }
    *out = (tormin_handle) (uintptr_t) sock;
    return 0;
}

static int
tr_dial_poll (tormin_handle sock)
{
    fd_set    wset;
    int       err     = 0;
    socklen_t socklen = sizeof err;
    FD_ZERO(&wset);
    FD_SET((SOCKET) sock, &wset);
    struct timeval tv = {0, 0};
    if (select(0, NULL, &wset, NULL, &tv) > 0)
    {
        getsockopt((SOCKET) sock, SOL_SOCKET, SO_ERROR, (char *) &err,
                   &socklen);
        if (err)
            return -1;
        return 1;
    }
    getsockopt((SOCKET) sock, SOL_SOCKET, SO_ERROR, (char *) &err, &socklen);
    return err ? -1 : 0;
}

static tormin_handle
tr_listen (const char * ip, uint16_t port, uint16_t * bound)
{
    if (tr_init())
        return 0;
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
        return 0;
    int reuse = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char *) &reuse, sizeof reuse);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(port);
    if (ip)
    {
        uint32_t ip_be = 0;
        if (ip4_parse(ip, &ip_be))
        {
            closesocket(sock);
            return 0;
        }
        memmove(&sa.sin_addr.s_addr, &ip_be, 4);
    }
    else
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(sock, (struct sockaddr *) &sa, sizeof sa) || listen(sock, 16))
    {
        closesocket(sock);
        return 0;
    }
    if (bound)
    {
        socklen_t socklen = sizeof sa;
        getsockname(sock, (struct sockaddr *) &sa, &socklen);
        *bound = ntohs(sa.sin_port);
    }
    set_nb(sock);
    return (tormin_handle) (uintptr_t) sock;
}

static int
tr_accept (tormin_handle listener, tormin_handle * out, uint32_t * peer_ip_be,
           uint16_t * peer_port)
{
    struct sockaddr_in sa;
    socklen_t          socklen = sizeof sa;
    SOCKET             client =
        accept((SOCKET) listener, (struct sockaddr *) &sa, &socklen);
    if (client == INVALID_SOCKET)
    {
        return WSAGetLastError() == WSAEWOULDBLOCK ? 0 : -1;
    }
    set_nb(client);
    *out = (tormin_handle) (uintptr_t) client;
    if (peer_ip_be)
        memmove(peer_ip_be, &sa.sin_addr.s_addr, 4);
    if (peer_port)
        *peer_port = ntohs(sa.sin_port);
    return 1;
}

static int
tr_readable (tormin_handle sock, int timeout_ms)
{
    fd_set rset;
    FD_ZERO(&rset);
    FD_SET((SOCKET) sock, &rset);
    struct timeval tv, *ptv = NULL;
    if (timeout_ms >= 0)
    {
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        ptv        = &tv;
    }
    /* Windows: nfds must be 0 (handles are not small ints) */
    return select(0, &rset, NULL, NULL, ptv);
}

static int
tr_send (tormin_handle sock, const void * buf, int len)
{
    int n = send((SOCKET) sock, (const char *) buf, len, 0);
    if (n > 0)
        return n;
    if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK)
        return 0;
    return -1;
}

static int
tr_recv (tormin_handle sock, void * buf, int cap)
{
    int n = recv((SOCKET) sock, (char *) buf, cap, 0);
    if (n > 0)
        return n;
    if (n == 0)
        return -2; /* orderly EOF */
    if (WSAGetLastError() == WSAEWOULDBLOCK)
        return 0;
    return -1;
}

static void
tr_close (tormin_handle sock)
{
    if (sock)
        closesocket((SOCKET) sock);
}

static int
tr_native (tormin_handle sock)
{
    return (int) (uintptr_t) sock;
}

const tormin_transport tormin_transport_winsock = {
    tr_init,     tr_dial, tr_dial_poll, tr_listen, tr_accept,
    tr_readable, tr_send, tr_recv,      tr_close,  tr_native};
