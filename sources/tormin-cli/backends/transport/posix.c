#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include "tormin/tormin.h"

static int
px_move_fd (int fd)
{
    int copy;
    if (fd != 0)
        return fd;
    copy = fcntl(fd, F_DUPFD, 3);
    close(fd);
    return copy;
}

static int
px_socket (void)
{
    return px_move_fd(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
}

static int
px_set_nonblocking (int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
}

static int
px_parse_address (const char * text, struct sockaddr_in * out)
{
    memset(out, 0, sizeof *out);
    out->sin_family = AF_INET;
    if (!text || inet_pton(AF_INET, text, &out->sin_addr) != 1)
        return -1;
    return 0;
}

static void
px_address_bytes (uint32_t * out, const struct in_addr * addr)
{
    const unsigned char * p = (const unsigned char *) &addr->s_addr;
    *out = (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) |
           ((uint32_t) p[3] << 24);
}

static int
px_would_block (void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK;
}

static int
px_poll_fd (tormin_handle sock)
{
    int fd = (int) (uintptr_t) sock;
    if (!sock || fd <= 0)
        return -1;
    return fd;
}

static int
px_init (void)
{
    return 0;
}

static int
px_dial (tormin_handle * out, const char * addr, uint16_t port)
{
    struct sockaddr_in sa;
    int                fd;
    if (!out || px_parse_address(addr, &sa) < 0)
        return -1;
    sa.sin_port = htons(port);
    fd          = px_socket();
    if (fd < 0)
        return -1;
    if (px_set_nonblocking(fd) < 0)
    {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *) &sa, sizeof sa) == 0)
    {
        *out = (tormin_handle) fd;
        return 1;
    }
    if (errno == EINPROGRESS || px_would_block())
    {
        *out = (tormin_handle) fd;
        return 0;
    }
    close(fd);
    return -1;
}

static int
px_dial_poll (tormin_handle sock)
{
    struct pollfd pfd;
    int           err = 0;
    int           fd  = px_poll_fd(sock);
    socklen_t     len = sizeof err;
    int           rc;
    if (fd < 0)
        return -1;
    pfd.fd      = fd;
    pfd.events  = POLLOUT;
    pfd.revents = 0;
    rc          = poll(&pfd, 1, 0);
    if (rc < 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
        return -1;
    if (err)
        return -1;
    return rc > 0 ? 1 : 0;
}

static tormin_handle
px_listen (const char * addr, uint16_t port, uint16_t * bound)
{
    struct sockaddr_in sa;
    int                fd  = px_socket();
    int                one = 1;
    if (fd < 0)
        return 0;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(port);
    if (addr)
    {
        if (px_parse_address(addr, &sa) < 0)
        {
            close(fd);
            return 0;
        }
        sa.sin_port = htons(port);
    }
    else
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0 ||
        bind(fd, (struct sockaddr *) &sa, sizeof sa) < 0 || listen(fd, 16) < 0)
    {
        close(fd);
        return 0;
    }
    if (bound)
    {
        socklen_t len = sizeof sa;
        if (getsockname(fd, (struct sockaddr *) &sa, &len) == 0)
            *bound = ntohs(sa.sin_port);
    }
    if (px_set_nonblocking(fd) < 0)
    {
        close(fd);
        return 0;
    }
    return (tormin_handle) fd;
}

static int
px_accept (tormin_handle listener, tormin_handle * out, uint32_t * peer_ip_be,
           uint16_t * peer_port)
{
    struct sockaddr_in sa;
    socklen_t          len = sizeof sa;
    int                fd;
    if (!out)
        return -1;
    fd = accept((int) (uintptr_t) listener, (struct sockaddr *) &sa, &len);
    if (fd < 0)
        return px_would_block() ? 0 : -1;
    fd = px_move_fd(fd);
    if (fd < 0 || px_set_nonblocking(fd) < 0)
    {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    *out = (tormin_handle) fd;
    if (peer_ip_be)
        px_address_bytes(peer_ip_be, &sa.sin_addr);
    if (peer_port)
        *peer_port = ntohs(sa.sin_port);
    return 1;
}

static int
px_readable (tormin_handle sock, int timeout_ms)
{
    struct pollfd pfd;
    int           fd = px_poll_fd(sock);
    int           rc;
    if (fd < 0)
        return -1;
    pfd.fd      = fd;
    pfd.events  = POLLIN;
    pfd.revents = 0;
    rc          = poll(&pfd, 1, timeout_ms);
    if (rc < 0 || (pfd.revents & POLLNVAL))
        return -1;
    if (rc == 0)
        return 0;
    return (pfd.revents & (POLLIN | POLLHUP | POLLERR)) ? 1 : 0;
}

static int
px_send (tormin_handle sock, const void * buf, int len)
{
    int n;
    if (!sock || len < 0)
        return -1;
    n = (int) send((int) (uintptr_t) sock, buf, (size_t) len, 0);
    if (n > 0)
        return n;
    if (n < 0 && px_would_block())
        return 0;
    return -1;
}

static int
px_recv (tormin_handle sock, void * buf, int cap)
{
    int n;
    if (!sock || cap < 0)
        return -1;
    n = (int) recv((int) (uintptr_t) sock, buf, (size_t) cap, 0);
    if (n > 0)
        return n;
    if (n == 0)
        return -2;
    if (px_would_block())
        return 0;
    return -1;
}

static void
px_close (tormin_handle sock)
{
    if (sock)
        close((int) (uintptr_t) sock);
}

static int
px_native (tormin_handle sock)
{
    return (int) (uintptr_t) sock;
}

const tormin_transport tormin_transport_posix = {
    px_init,     px_dial, px_dial_poll, px_listen, px_accept,
    px_readable, px_send, px_recv,      px_close,  px_native};
