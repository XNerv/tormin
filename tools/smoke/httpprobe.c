/* httpprobe — tm_http_get by hand */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include "../../sources/tormin/protocol/dir-spec/dirhttp.h"
#include "../../sources/tormin/protocol/common/util.h"
#include "../../sources/tormin/protocol/common/net.h"

int
main (int argc, char ** argv)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    tm_buf body;
    tm_buf_init(&body);
    int          st = 0;
    const char * ip = argc > 1 ? argv[1] : "45.66.35.11";
    const char * path =
        argc > 2 ? argv[2] : "/tor/status-vote/current/consensus-microdesc";
    int64_t t0 = tm_mono_ms();
    int r = tm_http_get(ip, (uint16_t) (atoi(argv[3] ? argv[3] : "80")), path,
                        &body, &st, 90000);
    printf("rc=%d st=%d len=%zu em %lldms\n", r, st, body.len,
           (long long) (tm_mono_ms() - t0));
    if (body.len)
        printf("start=[%.120s]\n", (char *) body.b);
    return 0;
}
