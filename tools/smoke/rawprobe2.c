/* rawprobe2 — mirrors tm_http_get (full nonblocking) to bisect */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

int
main (int argc, char ** argv)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    const char * ip = argc > 1 ? argv[1] : "45.66.35.11";
    char         req[256];
    int          rl = snprintf(req, sizeof req,
                               "GET /tor/status-vote/current/consensus-microdesc "
                                        "HTTP/1.0\r\nHost: %s:80\r\n\r\n",
                               ip);
    SOCKET       s  = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long       nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    struct sockaddr_in sa = {0};
    sa.sin_family         = AF_INET;
    sa.sin_port           = htons(80);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    connect(s, (struct sockaddr *) &sa, sizeof sa);
    /* write-poll for connect */
    for (int i = 0; i < 300; i++)
    {
        fd_set w2;
        FD_ZERO(&w2);
        FD_SET(s, &w2);
        struct timeval tv = {0, 50000};
        if (select(0, NULL, &w2, NULL, &tv) > 0)
            break;
    }
    int sent = 0;
    while (sent < rl)
    {
        int n = send(s, req + sent, rl - sent, 0);
        if (n > 0)
            sent += n;
        else if (WSAGetLastError() != WSAEWOULDBLOCK)
        {
            printf("send err %d\n", WSAGetLastError());
            return 1;
        }
    }
    printf("request enviado (%d)\n", sent);
    unsigned long total = 0;
    char          buf[16384];
    for (int i = 0; i < 600; i++)
    { /* 30s @50ms */
        fd_set r;
        FD_ZERO(&r);
        FD_SET(s, &r);
        struct timeval tv  = {0, 50000};
        int            sel = select(0, &r, NULL, NULL, &tv);
        if (sel > 0)
        {
            int got = recv(s, buf, sizeof buf, 0);
            if (got > 0)
            {
                total += got;
                if (i < 2 || total < 3000)
                    printf("chunk: %d\n", got);
            }
            else
            {
                printf("recv=%d gle=%d\n", got, WSAGetLastError());
                break;
            }
        }
    }
    printf("total=%lu\n", total);
    closesocket(s);
    return 0;
}
