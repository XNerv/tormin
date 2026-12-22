/**
 * @file
 * @brief Reference transport backend: nonblocking TCP over Winsock 2.
 * Implements the tormin_transport table the protocol core calls through
 * (include/tormin/tormin.h:384-459); the socket calls live here and in the
 * sibling
 * backends, and the CI gate of ADR-013 keeps them out of
 * sources/tormin/protocol/, which is the sense in which the core never
 * sees one. Handles are SOCKETs widened to tormin_handle (line 142), 0
 * is the invalid handle, and select() always gets nfds 0, the Windows
 * convention (line 179-180).
 * @par Invariants
 * static int done (line 40) is the only mutable state in the file: the
 * first thread to call tr_init() writes it, at line 46, and only after
 * WSAStartup returns 0 (line 44-45). Nothing resets it for the life of
 * the process, so it reads false only before the first successful start. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"

/** @brief Parse a dotted quad into the address order accept() reports.
 * Returns -1 for NULL text, for anything sscanf() cannot read as exactly
 * four unsigned decimals (line 20-22), and for any octet above 255
 * (line 23-24). The packing at line 25-26 puts the first octet in the
 * low byte, which is what the table documents for accept.
 * @param dotted The dotted-quad text (in; NULL is an error).
 * @param out_be The address (out; first octet in the low byte, the order
 * accept() copies at line 159-160).
 * @return 0 when out_be holds the address; -1 when the text is NULL,
 * malformed, or out of range. */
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

/** @brief Put a socket into nonblocking mode.
 * One FIONBIO ioctlsocket (line 33-34), whose result is not inspected,
 * so a failed ioctl leaves the socket blocking. Every handle this file
 * hands out passed through here (line 62, 141, 157).
 * @param sock The Winsock socket to flip (in). */
static void
set_nb (SOCKET sock)
{
    u_long nonblock = 1;
    ioctlsocket(sock, FIONBIO, &nonblock);
}

/** @brief Run WSAStartup 2.2 once per process.
 * The first call asks Winsock for 2.2 (line 44); every call after a
 * success returns 0 without touching it again (line 41, 48), so the two
 * socket-creating entry points can call it freely.
 * @return 0 when Winsock 2.2 is up; -1 only while WSAStartup keeps
 * refusing (line 44-45). */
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

/** @brief Open a TCP socket and start a nonblocking connect to ip:port.
 * Startup, address parsing and socket creation all fail before a handle exists
 * (line 97-103); a hard connect error closes the socket again (line 116-119).
 * @param out The new handle (out; written on the 1 and 0 paths only).
 * @param ip Dotted-quad to reach (in; NULL or malformed fails the call).
 * @param port Peer port in host order (in; converted at line 108).
 * @return 1 when connect() completed at once (line 110-113), 0 when it is
 * still running under WSAEWOULDBLOCK or WSAEINPROGRESS (line 115-122), -1 on
 * startup, parse, socket or hard connect failure. */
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

/** @brief Report the progress of a connect that dial called in progress.
 * A zero-timeout select() on the write set plus SO_ERROR decides
 * (line 89-98); when select() reports nothing ready the same SO_ERROR is
 * still consulted, so a failure noticed late is not missed (line 100-101).
 * @param sock The handle from dial (in).
 * @return 1 when writable with SO_ERROR clear, -1 when SO_ERROR is set,
 * 0 while the handshake is still running. */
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

/** @brief Bind, listen, and hand back a nonblocking listener.
 * SO_REUSEADDR is set before bind (line 112-113) and the backlog is 16
 * (line 130); NULL ip binds the loopback (line 128-129), a non-NULL one
 * must parse as a quad.
 * @param ip Dotted-quad to bind, or NULL for the loopback (in).
 * @param port Host-order port; 0 lets the stack choose (in).
 * @param bound Port actually taken (out; may be NULL; filled from
 * getsockname at line 135-140).
 * @return The listener handle, or 0 when startup, socket, address parse,
 * bind or listen failed; each failure path closes the socket first
 * (line 123, 132). */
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

/** @brief Take one pending connection without ever blocking.
 * @param listener The listening handle (in).
 * @param out The peer handle (out; written only on 1).
 * @param peer_ip_be Peer address (out; may be NULL; copied raw at line
 * 159-160, so the first octet is the low byte, as ip4_parse packs it).
 * @param peer_port Peer port in host order (out; may be NULL).
 * @return 1 when a peer was accepted, 0 when none is pending
 * (WSAEWOULDBLOCK, line 153-155), -1 on any other accept error. */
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

/** @brief Wait for the socket to have data.
 * @param sock The handle (in).
 * @param timeout_ms Wait budget (in; a negative value leaves the select()
 *                   timeout NULL, line 248-253, which waits until data arrives
 *                   instead of returning at once).
 * @return select's own count: 1 readable, 0 when the timeout expired, -1 on
 * a Winsock error (line 255). */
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

/** @brief Hand bytes to the socket as far as its buffer takes.
 * @param sock The handle (in).
 * @param buf Bytes to send (in).
 * @param len Count to offer (in).
 * @return Bytes accepted (> 0), 0 when the send buffer was full
 * (WSAEWOULDBLOCK, line 189-190), -1 on any other send failure. */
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

/** @brief Pull whatever the socket already holds into buf.
 * @param sock The handle (in).
 * @param buf Destination (out; filled only on a positive return).
 * @param cap Size of the destination (in).
 * @return Bytes delivered (> 0), 0 when nothing had arrived
 * (WSAEWOULDBLOCK, line 202-203), -2 when the peer closed the read side
 * orderly - recv returned 0 (line 200-201) - and -1 on any other error. */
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

/** @brief Close the socket and forget the handle.
 * @param sock The handle (in; 0 is ignored, so closing an already closed
 * or never created handle is safe, line 210-211). */
static void
tr_close (tormin_handle sock)
{
    if (sock)
        closesocket((SOCKET) sock);
}

/** @brief Widen the handle back to the raw socket value.
 * @param sock The handle (in; 0 stays 0).
 * @return The socket cast to int (line 217). The cast cannot fail, so
 * the caller cannot tell an error from a handle value. */
static int
tr_native (tormin_handle sock)
{
    return (int) (uintptr_t) sock;
}

/** @brief The Winsock tormin_transport: the ten statics above, in field
 * order. */
const tormin_transport tormin_transport_winsock = {
    tr_init,     tr_dial, tr_dial_poll, tr_listen, tr_accept,
    tr_readable, tr_send, tr_recv,      tr_close,  tr_native};
