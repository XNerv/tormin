/* tormin — on-disk directory-document cache */
#ifndef TORMIN_CACHE_H
#define TORMIN_CACHE_H
#include <stddef.h>
#include "../common/util.h"
/* Returns 0 on success. Files are named by caller convention:
 * "consensus.txt", "keysall_<i>.txt", "md_<hex(sha256(doc))>.txt". */
int tm_cache_put (const char * name, const void * b, size_t n);
int tm_cache_get (const char * name, tm_buf * out);
#endif
