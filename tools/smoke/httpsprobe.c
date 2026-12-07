/* httpsprobe - tm_https_get against a real fallback mirror */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../../sources/tormin/protocol/dir-spec/dirhttp.h"
#include "../../sources/tormin/protocol/common/util.h"

int
main (int argc, char ** argv)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    tm_buf body;
    tm_buf_init(&body);
    int st = 0;
    int r  = tm_https_get(argv[1], (uint16_t) atoi(argv[2]),
                          "/tor/status-vote/current/consensus-microdesc", &body,
                          &st, 40000);
    printf("rc=%d st=%d len=%zu ini=[%.60s]\n", r, st, body.len,
           body.len ? (char *) body.b : "");
    return 0;
}
