/* tormin — on-disk document cache.
 * Same role as tor's cached-* state files: survive restarts, absorb the
 * directory port's per-IP rate limiting
 * (docs/torspec/spec/dir-spec/client-operation.md). */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/cache.h"
#include "tormin/util.h"
#include "tormin/proto.h"

static char g_dir[MAX_PATH * 2];

void tm_cache_set_dir(const char *dir) {
    if (dir && *dir) snprintf(g_dir, sizeof g_dir, "%s", dir);
}

static void cache_dir(char *out, size_t cap) {
    if (g_dir[0]) {
        snprintf(out, cap, "%s", g_dir);
    } else {
        char tmp[MAX_PATH] = {0};
        GetTempPathA(sizeof tmp, tmp);
        snprintf(out, cap, "%s" TOR_CACHE_SUBDIR, tmp);
    }
    _mkdir(out); /* exists => error ignored */
}

static void cache_file(char *out, size_t cap, const char *name) {
    char dir[MAX_PATH * 2];
    cache_dir(dir, sizeof dir);
    snprintf(out, cap, "%s\%s", dir, name);
}

int tm_cache_put(const char *name, const void *b, size_t n) {
    char p[MAX_PATH * 2];
    cache_file(p, sizeof p, name);
    FILE *f = fopen(p, "wb");
    if (!f) return -1;
    size_t w = fwrite(b, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}

int tm_cache_get(const char *name, tm_buf *out) {
    char p[MAX_PATH * 2];
    cache_file(p, sizeof p, name);
    FILE *f = fopen(p, "rb");
    if (!f) return -1;
    uint8_t b[TOR_CACHE_CHUNK];
    size_t rd;
    while ((rd = fread(b, 1, sizeof b, f)) > 0)
        if (tm_buf_put(out, b, rd)) {
            fclose(f);
            return -1;
        }
    fclose(f);
    return out->len ? 0 : -1;
}
