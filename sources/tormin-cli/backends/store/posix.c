#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "tormin/tormin.h"

#define PX_PATH_CAP 4096
#define PX_CACHE_DIR "tormin-cache"

static char * g_dir;

static int
px_name_valid (const char * name)
{
    if (!name || !*name || strchr(name, '/') || strchr(name, '\\') ||
        strstr(name, ".."))
        return 0;
    return 1;
}

static void
px_set_dir (const char * dir)
{
    char * copy;
    size_t len;
    if (!dir || !*dir)
        return;
    len  = strlen(dir) + 1;
    copy = malloc(len);
    if (!copy)
        return;
    memcpy(copy, dir, len);
    free(g_dir);
    g_dir = copy;
}

static int
px_cache_dir (char * out, size_t cap)
{
    const char * base = g_dir;
    int          n;
    if (!base || !*base)
    {
        base = getenv("TMPDIR");
        if (!base || !*base)
            base = "/tmp";
        n = snprintf(out, cap, "%s/%s", base, PX_CACHE_DIR);
    }
    else
    {
        n = snprintf(out, cap, "%s", base);
    }
    if (n < 0 || (size_t) n >= cap)
        return -1;
    if (mkdir(out, 0700) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int
px_cache_file (char * out, size_t cap, const char * name)
{
    char dir[PX_PATH_CAP];
    int  n;
    if (!px_name_valid(name) || px_cache_dir(dir, sizeof dir) != 0)
        return -1;
    n = snprintf(out, cap, "%s/%s", dir, name);
    return n >= 0 && (size_t) n < cap ? 0 : -1;
}

static int
px_put (const char * name, const void * data, size_t len)
{
    char   path[PX_PATH_CAP];
    FILE * file;
    size_t written;
    int    close_rc;
    if (len == 0 || !data)
        return -1;
    if (px_cache_file(path, sizeof path, name) != 0)
        return -1;
    file = fopen(path, "wb");
    if (!file)
        return -1;
    written  = fwrite(data, 1, len, file);
    close_rc = fclose(file);
    return written == len && close_rc == 0 ? 0 : -1;
}

static int
px_get (const char * name, void ** data, size_t * len)
{
    char      path[PX_PATH_CAP];
    FILE *    file;
    long      size;
    uint8_t * buf;
    size_t    total = 0;
    if (!data || !len || px_cache_file(path, sizeof path, name) != 0)
        return -1;
    file = fopen(path, "rb");
    if (!file)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0)
    {
        fclose(file);
        return -1;
    }
    size = ftell(file);
    if (size <= 0 || fseek(file, 0, SEEK_SET) != 0)
    {
        fclose(file);
        return -1;
    }
    buf = malloc((size_t) size);
    if (!buf)
    {
        fclose(file);
        return -1;
    }
    while (total < (size_t) size)
    {
        size_t n = fread(buf + total, 1, (size_t) size - total, file);
        if (n == 0)
        {
            free(buf);
            fclose(file);
            return -1;
        }
        total += n;
    }
    if (fclose(file) != 0)
    {
        free(buf);
        return -1;
    }
    *data = buf;
    *len  = (size_t) size;
    return 0;
}

const tormin_store tormin_store_posix = {px_put, px_get, px_set_dir};
