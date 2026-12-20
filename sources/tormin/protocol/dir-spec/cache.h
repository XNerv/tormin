/* tormin — on-disk directory-document cache */
#ifndef TORMIN_CACHE_H
#define TORMIN_CACHE_H
#include <stddef.h>
#include "../common/util.h"
/* Store/retrieve one directory document through the byte-store
 * interface (ADR-013). Returns 0 on success. Files are named by caller
 * convention:
 * "consensus.txt", "keysall_<i>.txt", "md_<hex(sha256(doc))>.txt". */
/* name in: file key; src in: payload bytes (copied), n in: byte count.
 * Returns 0 when stored, -1 without a store interface or on failure */
int tm_cache_put (const char * name, const void * src, size_t n);
/* name in: file key; out out: appended document bytes (caller-owned
 * buffer). Returns 0 on a hit with bytes, -1 on miss or failure */
int tm_cache_get (const char * name, tm_buf * out);
#endif
