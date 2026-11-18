#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tormin/net.h"
#include "tormin/util.h"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef int socklen_t;
#define closesocket_ closesocket
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#define closesocket_ close
#endif

int tm_net_init(void) {
#ifdef _WIN32
    static int done;
    if (!done) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd)) return -1;
        done = 1;
    }
#endif
    return 0;
}

static void set_nb(tm_sock s) {
#ifdef _WIN32
    u_long v = 1;
    ioctlsocket((SOCKET)s, FIONBIO, &v);
#else
    fcntl((int)s, F_SETFL, O_NONBLOCK);
#endif
}

int tm_ip4_parse(const char *dotted, uint32_t *out_be) {
    struct in_addr a;
#ifdef _WIN32
    a.S_un.S_addr = inet_addr(dotted);
    if (a.S_un.S_addr == INADDR_NONE) return -1;
#else
    if (inet_pton(AF_INET, dotted, &a) != 1) return -1;
#endif
    *out_be = a.s_addr; /* network order */
    return 0;
}
int tm_ip4_format(uint32_t ip_be, char *out, size_t cap) {
    unsigned char *p = (unsigned char *)&ip_be;
    return snprintf(out, cap, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
}

int tm_conn_connect_nb(tm_conn *c, const char *ip, uint16_t port) {
    if (tm_net_init()) return -1;
    memset(c, 0, sizeof *c);
    tm_sock s = (tm_sock)(uintptr_t)socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == TM_SOCK_BAD) return -1;
    set_nb(s);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (tm_ip4_parse(ip, &c->ip_be)) {
        closesocket_((SOCKET)s);
        return -1;
    }
    memmove(&sa.sin_addr.s_addr, &c->ip_be, 4);
    c->port = port;
    int r = connect((SOCKET)s, (struct sockaddr *)&sa, sizeof sa);
    if (r == 0) {
        c->fd = s;
        c->connecting = 0;
        return 1;
    }
#ifdef _WIN32
    if (WSAGetLastError() != WSAEWOULDBLOCK && WSAGetLastError() != WSAEINPROGRESS) {
        closesocket_((SOCKET)s);
        return -1;
    }
#else
    /* EINPROGRESS ok */
#endif
    c->fd = s;
    c->connecting = 1;
    return 0;
}

int tm_conn_connect_poll(tm_conn *c) {
    if (!c->connecting) return c->fd == TM_SOCK_BAD ? -1 : 1;
    fd_set w;
    FD_ZERO(&w);
    FD_SET((SOCKET)c->fd, &w);
    struct timeval tv = {0, 0};
    int r = select(0, NULL, &w, NULL, &tv);
    if (r <= 0) {
        /* check for a pending error anyway */
        int err = 0;
        socklen_t el = sizeof err;
        getsockopt((SOCKET)c->fd, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
        if (!err) return 0;
        return -1;
    }
    int err = 0;
    socklen_t el = sizeof err;
    getsockopt((SOCKET)c->fd, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
    if (err) return -1;
    c->connecting = 0;
    return 1;
}

tm_sock tm_listen(const char *ip, uint16_t port, uint16_t *got) {
    if (tm_net_init()) return TM_SOCK_BAD;
    tm_sock s = (tm_sock)(uintptr_t)socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == TM_SOCK_BAD) return TM_SOCK_BAD;
    int on = 1;
    setsockopt((SOCKET)s, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (ip)
        tm_ip4_parse(ip, (uint32_t *)&sa.sin_addr.s_addr);
    else
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind((SOCKET)s, (struct sockaddr *)&sa, sizeof sa)) {
        closesocket_((SOCKET)s);
        return TM_SOCK_BAD;
    }
    if (listen((SOCKET)s, 16)) {
        closesocket_((SOCKET)s);
        return TM_SOCK_BAD;
    }
    if (got) {
        socklen_t sl = sizeof sa;
        getsockname((SOCKET)s, (struct sockaddr *)&sa, &sl);
        *got = ntohs(sa.sin_port);
    }
    set_nb(s);
    return s;
}

int tm_accept_nb(tm_sock listener, tm_conn *out) {
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    SOCKET c = accept((SOCKET)listener, (struct sockaddr *)&sa, &sl);
    if (c == INVALID_SOCKET) {
#ifdef _WIN32
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK) return 0;
#else
        return 0;
#endif
        return -1;
    }
    set_nb((tm_sock)(uintptr_t)c);
    memset(out, 0, sizeof *out);
    out->fd = (tm_sock)(uintptr_t)c;
    memmove(&out->ip_be, &sa.sin_addr.s_addr, 4);
    out->port = ntohs(sa.sin_port);
    return 1;
}

void tm_sock_close(tm_sock s) {
    if (s == TM_SOCK_BAD) return;
#ifdef _WIN32
    closesocket((SOCKET)s);
#else
    close((int)s);
#endif
}

int tm_sock_pending_data(tm_sock s, int timeout_ms) {
    fd_set r;
    FD_ZERO(&r);
    FD_SET((SOCKET)s, &r);
    struct timeval tv, *ptv = NULL;
    if (timeout_ms >= 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        ptv = &tv;
    }
    /* Windows: nfds must be 0 (handles are not small ints) */
    return select(0, &r, NULL, NULL, ptv);
}
