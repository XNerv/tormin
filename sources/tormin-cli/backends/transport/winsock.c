/**
 * @file
 * @brief Reference transport backend: nonblocking TCP over Winsock 2.
 * Implements @ref tormin_transport for the protocol core. ADR-013 keeps the
 * socket calls out of the protocol modules. Handles are SOCKET values widened
 * to tormin_handle; 0 is the invalid handle, and select() uses nfds 0 as
 * required by Windows.
 * @par Invariants
 * The function-local static int done in tr_init() is the only mutable static
 * state. It is set after a successful WSAStartup() and is never reset. There
 * is no synchronization, so concurrent first callers can both call
 * WSAStartup().
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"

/**
 * @brief Parse a strict dotted-quad address into accept()'s address order.
 * The first octet is stored in the low byte of the output value.
 * @param dotted Dotted-quad text (in; NULL is an error).
 * @param out_be Address value (out; first octet in the low byte).
 * @return 0 when out_be is written; -1 for invalid input.
 */
static int
ip4_parse (const char * dotted, uint32_t * out_be)
{
    struct in_addr addr;
    if (!dotted || !out_be || InetPtonA(AF_INET, dotted, &addr) != 1)
        return -1;
    memcpy(out_be, &addr, sizeof addr);
    return 0;
}

/**
 * @brief Put a socket into nonblocking mode with one FIONBIO ioctlsocket().
 * The result is ignored, so an ioctl failure is not reported and the socket
 * can remain blocking. Every handle returned by this file passes through here.
 * @param sock Winsock socket to change (in).
 */
static void
set_nb (SOCKET sock)
{
    u_long nonblock = 1;
    ioctlsocket(sock, FIONBIO, &nonblock);
}

/**
 * @brief Run WSAStartup(2.2) until it succeeds once; a failed call leaves the
 * flag clear for a retry.
 * There is no lock, so concurrent first calls can both initialize Winsock.
 */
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

/**
 * @brief Create the socket and start a nonblocking connect to ip:port.
 * Startup, address parsing and socket creation fail before a handle exists;
 * a hard connect error closes the socket. WSAEWOULDBLOCK and WSAEINPROGRESS
 * report an in-progress connect.
 */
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

/**
 * @brief Poll with a zero-timeout select() on the write set, then query
 * SO_ERROR even when select() reports no ready socket.
 * The select() and getsockopt() return values are not propagated; only the
 * captured SO_ERROR decides the result.
 */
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

/**
 * @brief Create the listener with SO_REUSEADDR and a backlog of 16; NULL ip
 * selects loopback.
 * Parse, bind and listen failures close the socket. setsockopt(),
 * getsockname() and the nonblocking ioctl results are not checked, so a
 * getsockname() failure can leave bound holding the bind port.
 */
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

/**
 * @brief Set the accepted socket nonblocking and copy its address in
 * ip4_parse() byte order.
 * Only WSAEWOULDBLOCK is treated as "nothing pending".
 */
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

/**
 * @brief Build the select() timeval from the budget (negative selects a NULL
 * timeout) and return the select() result.
 * Windows requires nfds == 0; socket handles are not small integers.
 */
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
    /* Windows requires nfds == 0; socket handles are not small integers. */
    return select(0, &rset, NULL, NULL, ptv);
}

/**
 * @brief Call send() once; WSAEWOULDBLOCK reads as accepted-none.
 * A zero return from send() is reported as an error, not as would-block.
 */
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

/**
 * @brief Call recv() once; 0 becomes -2 for orderly peer shutdown and
 * WSAEWOULDBLOCK becomes 0.
 */
static int
tr_recv (tormin_handle sock, void * buf, int cap)
{
    int n = recv((SOCKET) sock, (char *) buf, cap, 0);
    if (n > 0)
        return n;
    if (n == 0)
        return -2; /* orderly end of file */
    if (WSAGetLastError() == WSAEWOULDBLOCK)
        return 0;
    return -1;
}

/**
 * @brief Call closesocket() for a nonzero handle and ignore the result.
 * An already-closed nonzero handle is not made safe here.
 */
static void
tr_close (tormin_handle sock)
{
    if (sock)
        closesocket((SOCKET) sock);
}

/**
 * @brief Cast the SOCKET handle to int for the TLS backend's descriptor.
 */
static int
tr_native (tormin_handle sock)
{
    return (int) (uintptr_t) sock;
}

/**
 * @brief The Winsock tormin_transport: the ten functions above, in field order.
 */
const tormin_transport tormin_transport_winsock = {
    tr_init,     tr_dial, tr_dial_poll, tr_listen, tr_accept,
    tr_readable, tr_send, tr_recv,      tr_close,  tr_native};
