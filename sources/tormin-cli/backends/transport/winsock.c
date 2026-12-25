/**
 * @file
 * @brief Reference transport backend: nonblocking TCP over Winsock 2.
 * Implements the tormin_transport table called by the protocol core
 * (include/tormin/tormin.h). ADR-013 keeps the socket calls out of
 * sources/tormin/protocol/. Handles are SOCKET values widened to
 * tormin_handle; 0 is the invalid handle, and select() uses nfds 0 as required
 * by Windows.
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
 * @brief Parse four sscanf() unsigned fields into accept()'s address order.
 * The first octet is stored in the low byte. NULL, fewer than four
 * conversions, or an octet above 255 fails. The format does not require the
 * end of the string, so trailing text is accepted; signs and whitespace are
 * governed by sscanf() rather than by a strict dotted-quad grammar.
 * @param dotted Dotted-quad text (in; NULL is an error).
 * @param out_be Address value (out; first octet in the low byte).
 * @return 0 when out_be is written; -1 for NULL, fewer than four fields, or
 * an out-of-range octet.
 */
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
    return 0; /* first octet is the low byte, matching tormin_transport.accept
               */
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
 * @brief Initialize Winsock 2.2 on the first successful call.
 * Later calls return 0 without another WSAStartup(). There is no lock, so
 * concurrent first calls can both initialize Winsock.
 * @return 0 when Winsock 2.2 is initialized; -1 when WSAStartup() fails and
 * can be retried.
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
 * @brief Open a TCP socket and start a nonblocking connect to ip:port.
 * Startup, address parsing and socket creation fail before a handle exists;
 * a hard connect error closes the socket.
 * @param out New handle (out; written only on the 1 and 0 return paths).
 * @param ip Address to reach (in; parsing follows ip4_parse()).
 * @param port Peer port in host byte order (in; converted with htons()).
 * @return 1 when connect() completes immediately, 0 for WSAEWOULDBLOCK or
 * WSAEINPROGRESS, and -1 on startup, parse, socket or hard connect failure.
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
 * @brief Poll a connect started by tr_dial().
 * A zero-timeout select() on the write set is followed by a SO_ERROR query;
 * SO_ERROR is queried even when select() reports no ready socket. The select()
 * and getsockopt() return values themselves are not propagated.
 * @param sock Handle returned by tr_dial() (in).
 * @return 1 when select() reports writable and err is zero (even if
 * getsockopt() failed); -1 when err is nonzero; 0 when select() does not
 * report writable and err is zero.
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
 * @brief Bind and listen, then return a nonblocking listener.
 * SO_REUSEADDR is attempted before bind and the backlog is 16. NULL ip binds
 * the loopback; a non-NULL value is parsed by ip4_parse().
 * @param ip Address to bind, or NULL for the loopback (in).
 * @param port Port in host byte order; 0 requests an ephemeral port (in).
 * @param bound Actual port (out; may be NULL; obtained with getsockname()).
 * @return Listener handle, or 0 on startup, socket, parse, bind or listen
 * failure. After socket creation, parse/bind/listen failures close it.
 * @note setsockopt(), getsockname() and the nonblocking ioctl results are not
 * checked; a getsockname() failure can leave bound holding the bind port.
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
 * @brief Accept one pending connection without intentionally blocking.
 * @param listener Listening handle (in).
 * @param out Peer handle (out; written only on a return of 1; must be valid).
 * @param peer_ip_be Peer address (out; may be NULL; copied raw with the first
 * octet in the low byte, as ip4_parse() packs it).
 * @param peer_port Peer port in host byte order (out; may be NULL).
 * @return 1 when a peer is accepted, 0 for WSAEWOULDBLOCK, and -1 for any
 * other accept error.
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
 * @brief Wait for a socket to become readable.
 * @param sock Socket handle (in).
 * @param timeout_ms Wait budget in milliseconds (in; negative passes a NULL
 * timeout to select() and waits indefinitely).
 * @return The select() result: 1 readable, 0 on timeout, or -1 on a Winsock
 * error. With one socket in the set, the count cannot exceed 1.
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
 * @brief Offer bytes to the socket and return the accepted count.
 * @param sock Socket handle (in).
 * @param buf Bytes to send (in; len bytes).
 * @param len Byte count to offer (in).
 * @return Bytes accepted (> 0), 0 for WSAEWOULDBLOCK, and -1 for other send
 * failures, including a zero return from send().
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
 * @brief Receive whatever the socket makes available into buf.
 * @param sock Socket handle (in).
 * @param buf Destination (out; written only on a positive return).
 * @param cap Destination capacity in bytes (in).
 * @return Bytes delivered (> 0), 0 for WSAEWOULDBLOCK, -2 for an orderly
 * peer shutdown (recv() returned 0), and -1 for any other error.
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
 * @brief Close a socket handle.
 * @param sock Handle to close (in; 0 is ignored). Other values must identify
 * live sockets; an already-closed nonzero handle is not made safe by this
 * function. The closesocket() result is ignored.
 */
static void
tr_close (tormin_handle sock)
{
    if (sock)
        closesocket((SOCKET) sock);
}

/**
 * @brief Convert a transport handle to the native socket value as an int.
 * @param sock Handle to convert (in; 0 remains 0).
 * @return (int) (uintptr_t) sock, with no separate error result. On platforms
 * where SOCKET does not fit in int, the cast can truncate the value.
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
