/* mdprobe — exercita tm_microdesc_fetch (parser novo) no formato b64 real */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../sources/tormin/protocol/common/util.h"
#include "../../sources/tormin/protocol/dir-spec/microdesc.h"

int
main (int argc, char ** argv)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    size_t n;
    FILE * f = fopen(argv[1], "rb");
    if (!f)
    {
        printf("sem arquivo\n");
        return 1;
    }
    fseek(f, 0, SEEK_END);
    n = (size_t) ftell(f);
    fseek(f, 0, SEEK_SET);
    char * cons = malloc(n + 1);
    if (fread(cons, 1, n, f) != n)
    {
        printf("read\n");
        return 1;
    }
    cons[n] = 0;
    fclose(f);
    /* pega 2 m-lines */
    static uint8_t digs[256][32];
    int            nd   = 0;
    int            want = argc > 2 ? atoi(argv[2]) : 2;
    char *         p    = cons;
    while (p < cons + n && nd < want)
    {
        if (p[0] == 'm' && p[1] == ' ')
        {
            char   tok[64] = {0};
            int    i       = 0;
            char * q       = p + 2;
            while (*q && *q != '\n' && *q != '\r' && i < 63)
                tok[i++] = *q++;
            /* b64 sem padding -> 32B */
            while (i % 4)
                tok[i++] = '=';
            tm_buf d;
            tm_buf_init(&d);
            if (tm_b64_dec(tok, i, &d) == 0 && d.len == 32)
            {
                memcpy(digs[nd], d.b, 32);
                nd++;
            }
            tm_buf_free(&d);
        }
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    printf("digests=%d\n", nd);
    static tm_microdesc mds[256];
    memset(mds, 0, sizeof(tm_microdesc) * (size_t) want);
    int rc = tm_microdesc_fetch((const uint8_t(*)[32]) digs, nd, mds, 0);
    printf("fetch rc=%d\n", rc);
    for (int i = 0; i < nd && i < 4; i++)
        printf("  md[%d] ntor=%d ed=%d raw=%p len=%zu\n", i, mds[i].has_ntor,
               mds[i].has_ed, (void *) mds[i].raw,
               mds[i].raw ? strlen(mds[i].raw) : 0);
    return 0;
}
