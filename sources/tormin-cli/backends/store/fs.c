/**
 * @file
 * @brief Reference store backend: one plain file per cached document.
 * Implements the tormin_store table (include/tormin/tormin.h): named documents
 * under a cache root, playing the role of the cached-* state files for a Tor
 * client (docs/torspec/spec/dir-spec/client-operation.md).
 * With no root set, cache_dir() uses GetTempPathA() plus TOR_CACHE_SUBDIR and
 * attempts to create that directory. Files are never pruned by this backend.
 * @par Invariants
 * static char g_dir is the only mutable file-scope state. Only fs_set_dir()
 * writes it, and only for a non-NULL, non-empty argument; no call can clear a
 * root once it is set. cache_dir() reads it and uses the temporary-directory
 * fallback while it is empty. No lock protects it, so concurrent calls can
 * interleave.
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
/**
 * @brief Directory name under the temporary path that holds the documents.
 * Mirrors the protocol-side constant in sources/tormin/protocol/common/proto.h
 * and has no trailing separator because GetTempPathA() normally returns one
 * (see cache_dir()).
 */
#define TOR_CACHE_SUBDIR "tormin-cache"
#endif

/**
 * @brief Relocated cache root; an empty string selects the temporary fallback.
 */
static char g_dir[MAX_PATH * 2];

/**
 * @brief Point the store at a different cache root.
 * NULL and empty strings leave the current root unchanged; a later non-empty
 * value replaces it. Long values are truncated to g_dir capacity.
 * @param dir Directory to use from now on (in; NULL or empty keeps the current
 * root).
 */
static void
fs_set_dir (const char * dir)
{
    if (dir && *dir)
        snprintf(g_dir, sizeof g_dir, "%s", dir);
}

/**
 * @brief Fill out with the cache root and attempt to create it.
 * Uses g_dir when set, otherwise GetTempPathA() joined with TOR_CACHE_SUBDIR.
 * @param out Destination for the directory path (out; NUL-terminated when
 * cap is nonzero).
 * @param cap Size of the destination in bytes (in; longer paths are truncated
 * by snprintf and truncation is not reported).
 * @note GetTempPathA() and _mkdir() results are ignored, including errors other
 * than an already-existing directory.
 */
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
    _mkdir(out); /* best effort; every mkdir error is ignored */
}

/**
 * @brief Fill out with the full path of one cached document.
 * The key becomes the file name verbatim under the cache root, so a key with a
 * separator can escape that directory. Long paths are truncated without an
 * error result.
 * @param out Destination for the path (out; NUL-terminated when cap is
 * nonzero).
 * @param cap Size of the destination in bytes (in).
 * @param name Document key used as the file name (in).
 */
static void
cache_file (char * out, size_t cap, const char * name)
{
    char dir[MAX_PATH * 2];
    cache_dir(dir, sizeof dir);
    snprintf(out, cap, "%s\\%s", dir, name);
}

/**
 * @brief Store bytes under name, truncating any earlier copy.
 * @param name Document key used as the file name (in).
 * @param bytes Payload to store (in; len bytes).
 * @param len Payload size in bytes (in).
 * @return 0 when fwrite() writes all len bytes; -1 when the file cannot be
 * opened or fwrite() stops short. A short file remains on disk. fclose()
 * errors are not reported.
 */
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

/**
 * @brief Load a cached document into a buffer owned by the caller.
 * @param name Document key used as the file name (in).
 * @param bytes Payload pointer (out; allocated by malloc and owned by the
 * caller on success; untouched on failure; release with free()).
 * @param len Payload size in bytes (out; the positive file length on success;
 * untouched on failure).
 * @return 0 on success; -1 when the file cannot be opened, sought or sized,
 * is empty, malloc fails, or the read loop cannot fill the buffer. A partial
 * buffer is freed on read failure.
 */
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

/**
 * @brief The filesystem tormin_store: fs_put, fs_get, fs_set_dir.
 */
const tormin_store tormin_store_fs = {fs_put, fs_get, fs_set_dir};
