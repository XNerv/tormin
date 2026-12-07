/* rawprobe — raw socket client to diff against tm_http_get */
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
    const char * req =
        "GET /tor/status-vote/current/consensus-microdesc HTTP/1.0\r\n"
        "Host: "
        "45.66.35.11\r\n"
        "\r\n";
    SOCKET             s  = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = {0};
    sa.sin_family         = AF_INET;
    sa.sin_port           = htons(80);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    if (connect(s, (struct sockaddr *) &sa, sizeof sa))
    {
        printf("connect fail %d\n", WSAGetLastError());
        return 1;
    }
    send(s, req, (int) strlen(req), 0);
    unsigned long total = 0, n;
    char          buf[16384];
    u_long        zero = 0;
    ioctlsocket(s, FIONBIO, &zero); /* blocking */
    for (int i = 0; i < 300; i++)
    {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(s, &r);
        struct timeval tv = {0, 100000};
        if (select(0, &r, NULL, NULL, &tv) > 0)
        {
            int got = recv(s, buf, sizeof buf, 0);
            if (got <= 0)
            {
                printf("recv=%d (eof/err)\n", got);
                break;
            }
            total += (unsigned long) got;
            if (i < 3)
                printf("chunk %d: %d bytes [%.*s]\n", i, got,
                       got > 60 ? 60 : got, buf);
        }
    }
    printf("ip=%s total=%lu\n", ip, total);
    closesocket(s);
    return 0;
}
