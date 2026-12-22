/**
 * @file
 * @brief Declares the on-disk directory-document cache: store and fetch one
 * named document.
 *
 * One seam between dir-spec modules and the embedder store interface (ADR-013).
 * Documents are named by
 * caller convention - consensus.txt, keysall_<i>.txt, md_<hex(sha256(doc))>.txt
 * (proto.h TOR_DOC_*
 * names) - so producers and readers agree without shared state. Both verbs
 * return -1 when no store
 * interface is registered. */
#ifndef TORMIN_CACHE_H
#define TORMIN_CACHE_H
#include <stddef.h>
#include "../common/util.h"
/* Store/retrieve one directory document through the byte-store
 * interface (ADR-013). Returns 0 on success. Files are named by caller
 * convention:
 * "consensus.txt", "keysall_<i>.txt", "md_<hex(sha256(doc))>.txt". */

/** @brief Store one directory document under its name through the byte-store
 * interface.
 * @param name File key (in; caller-convention name).
 * @param src Payload bytes (in; copied by the store, never retained).
 * @param n Byte count (in).
 * @return 0 when stored; -1 with no store interface or on store failure. */
int tm_cache_put (const char * name, const void * src, size_t n);

/** @brief Load one directory document by name, appending its bytes to the
 * caller buffer.
 * @param name File key (in; caller-convention name).
 * @param out Document buffer (in/out; bytes appended; caller-owned buffer).
 * @return 0 when out->len is nonzero after appending; -1 on miss, no store
 * interface, or when out stays empty (for example an empty payload appended
 * to an empty buffer). */
int tm_cache_get (const char * name, tm_buf * out);
#endif
