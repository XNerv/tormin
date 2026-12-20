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
fs_set_dir (const char * dir)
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
fs_put (const char * name, const void * bytes, size_t len)
{
    char   path[MAX_PATH * 2];
    size_t written;
    FILE * file;
    cache_file(path, sizeof path, name);
    file = fopen(path, "wb");
    if (!file)
        return -1;
    written = fwrite(bytes, 1, len, file);
    fclose(file);
    return written == len ? 0 : -1;
}

static int
fs_get (const char * name, void ** bytes, size_t * len)
{
    char      path[MAX_PATH * 2];
    FILE *    file;
    long      file_size;
    uint8_t * buf;
    size_t    bytes_read, total;
    cache_file(path, sizeof path, name);
    file = fopen(path, "rb");
    if (!file)
        return -1;
    if (fseek(file, 0, SEEK_END))
    {
        fclose(file);
        return -1;
    }
    file_size = ftell(file);
    if (file_size <= 0)
    {
        fclose(file);
        return -1;
    }
    rewind(file);
    buf = (uint8_t *) malloc((size_t) file_size);
    if (!buf)
    {
        fclose(file);
        return -1;
    }
    for (total = 0; total < (size_t) file_size; total += bytes_read)
    {
        bytes_read = fread(buf + total, 1, (size_t) file_size - total, file);
        if (bytes_read == 0)
        {
            free(buf);
            fclose(file);
            return -1;
        }
    }
    fclose(file);
    *bytes = buf;
    *len   = (size_t) file_size;
    return 0;
}

const tormin_store tormin_store_fs = {fs_put, fs_get, fs_set_dir};
