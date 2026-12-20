/**
 * @file
 * @brief Reference store backend: one plain file per cached document.
 * Implements the tormin_store table (include/tormin/tormin.h:479-500): named
 * documents under a cache root, the role the cached-* state files play
 * for a tor client (docs/torspec/spec/dir-spec/client-operation.md:159-163).
 * With no root set, that root is GetTempPathA plus the TOR_CACHE_SUBDIR
 * directory (line 40-42), created on demand and never pruned: a
 * document lives until something deletes the file.
 * @par Invariants
 * static char g_dir (line 22) is the only mutable state. Only
 * fs_set_dir() writes it, at line 28, and only for a non-NULL,
 * non-empty argument, so no call can clear a root once it is set;
 * cache_dir() reads it at line 34 and falls back to the temp path while
 * it is still the empty string. Nothing resets it, and no lock guards
 * it, so concurrent calls through the store table interleave on it. */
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
/** @brief Directory name under the temp path that holds the documents.
 * Keeps the value of the protocol-side constant it mirrors
 * (sources/tormin/protocol/common/proto.h:114) and carries no trailing
 * separator, because
 * GetTempPathA already ends with one (line 42). */
#define TOR_CACHE_SUBDIR                                                       \
    "tormin-cache" /* mirrors common/proto.h (GetTempPath                      \
                     ends with a separator) */
#endif

/** @brief Relocated cache root; the empty string means use the temp path. */
static char g_dir[MAX_PATH * 2];

/** @brief Point the store at a different cache root.
 * A NULL or empty string is dropped rather than clearing the root, so
 * the first successful call wins and later empty calls change nothing
 * (line 27-28).
 * @param dir Directory to use from now on (in; NULL or empty string
 * keeps the current root). */
static void
fs_set_dir (const char * dir)
{
    if (dir && *dir)
        snprintf(g_dir, sizeof g_dir, "%s", dir);
}

/** @brief Fill out with the cache root, creating the directory.
 * Uses g_dir when one was set (line 34-36), otherwise GetTempPathA
 * joined with TOR_CACHE_SUBDIR (line 40-42); an already existing
 * directory is not an error (line 44).
 * @param out Destination for the directory path (out; NUL-terminated).
 * @param cap Size of the destination (in; a longer path is truncated by
 * snprintf, never reported). */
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

/** @brief Fill out with the full path of one cached document.
 * The key becomes the file name verbatim under the cache root (line 52),
 * so a key carrying a separator leaves the directory.
 * @param out Destination for the path (out; NUL-terminated).
 * @param cap Size of the destination (in).
 * @param name Document key, used as the file name (in). */
static void
cache_file (char * out, size_t cap, const char * name)
{
    char dir[MAX_PATH * 2];
    cache_dir(dir, sizeof dir);
    snprintf(out, cap, "%s\\%s", dir, name);
}

/** @brief Store bytes under name, truncating any earlier copy.
 * @param name Document key, used as the file name (in).
 * @param bytes Payload to store (in).
 * @param len Its size (in).
 * @return 0 when all len bytes reached the file; -1 when the file could
 * not be opened or fwrite stopped short, which leaves the short file on
 * disk (line 62-67). */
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

/** @brief Load a cached document into a buffer the caller owns.
 * @param name Document key, used as the file name (in).
 * @param bytes Payload (out; malloc at line 94, untouched on every
 * failure, and owned by the caller afterwards).
 * @param len Its size (out; the file length, so always above 0).
 * @return 0 on success; -1 when the file cannot be opened or seeked, has
 * no bytes, malloc fails, or the read loop cannot fill the buffer - a
 * short read frees the partial buffer (line 100-108). */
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

/** @brief The filesystem tormin_store: fs_put, fs_get, fs_set_dir. */
const tormin_store tormin_store_fs = {fs_put, fs_get, fs_set_dir};
