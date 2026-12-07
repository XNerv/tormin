/* tormin reference store backend: filesystem (Windows paths).
 * Implements tormin_store (include/tormin/tormin.h section 2): named
 * documents under a cache root (default %TEMP%\tormin\), the same role as
 * tor's cached-* state files (docs/torspec/spec/dir-spec/client-operation.md).
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"

#ifndef TOR_CACHE_SUBDIR
#define TOR_CACHE_SUBDIR                                                       \
    "tormin-cache" /* mirrors common/proto.h (GetTempPath                      \
                     ends with a separator) */
#endif

static char g_dir[MAX_PATH * 2];

static void
st_set_dir (const char * dir)
{
    if (dir && *dir)
        snprintf(g_dir, sizeof g_dir, "%s", dir);
}

static void
cache_dir (char * out, size_t cap)
{
    if (g_dir[0])
    {
        snprintf(out, cap, "%s", g_dir);
    }
    else
    {
        char tmp[MAX_PATH] = {0};
        GetTempPathA(sizeof tmp, tmp);
        snprintf(out, cap, "%s" TOR_CACHE_SUBDIR, tmp);
    }
    _mkdir(out); /* exists => error ignored */
}

static void
cache_file (char * out, size_t cap, const char * name)
{
    char dir[MAX_PATH * 2];
    cache_dir(dir, sizeof dir);
    snprintf(out, cap, "%s\\%s", dir, name);
}

static int
st_put (const char * name, const void * data, size_t len)
{
    char   p[MAX_PATH * 2];
    size_t w;
    FILE * f;
    cache_file(p, sizeof p, name);
    f = fopen(p, "wb");
    if (!f)
        return -1;
    w = fwrite(data, 1, len, f);
    fclose(f);
    return w == len ? 0 : -1;
}

static int
st_get (const char * name, void ** data, size_t * len)
{
    char      p[MAX_PATH * 2];
    FILE *    f;
    long      sz;
    uint8_t * buf;
    size_t    rd, total;
    cache_file(p, sizeof p, name);
    f = fopen(p, "rb");
    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END))
    {
        fclose(f);
        return -1;
    }
    sz = ftell(f);
    if (sz <= 0)
    {
        fclose(f);
        return -1;
    }
    rewind(f);
    buf = (uint8_t *) malloc((size_t) sz);
    if (!buf)
    {
        fclose(f);
        return -1;
    }
    for (total = 0; total < (size_t) sz; total += rd)
    {
        rd = fread(buf + total, 1, (size_t) sz - total, f);
        if (rd == 0)
        {
            free(buf);
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    *data = buf;
    *len  = (size_t) sz;
    return 0;
}

const tormin_store tormin_store_fs = {st_put, st_get, st_set_dir};
