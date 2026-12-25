/**
 * @file
 * @brief Declares the on-disk directory-document cache: store and fetch one
 * named document.
 *
 * One seam between dir-spec modules and the embedder store interface (ADR-013).
 * Documents are named by
 * caller convention - consensus.txt, keysall_<i>.txt, md_<hex(sha256(doc))>.txt
 * (proto.h TOR_DOC_* names) - so producers and readers agree without shared
 * state. Both verbs return -1 when no store interface is registered.
 */
#ifndef TORMIN_CACHE_H
#define TORMIN_CACHE_H
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief Store one directory document under its name through the byte-store
 * interface.
 * @param name File key (in; caller-convention name, passed to the store
 *             callback without validation).
 * @param src Payload bytes (in; n bytes supplied to the store callback;
 *            persistence or copying is the callback's responsibility).
 * @param n Byte count (in).
 * @return The store callback result: 0 on success; -1 with no store interface
 *         or on store failure under the interface contract.
 */
int tm_cache_put (const char * name, const void * src, size_t n);

/**
 * @brief Load one directory document by name, appending its bytes to the
 * caller buffer.
 * @param name File key (in; caller-convention name, passed to the store
 *             callback without validation).
 * @param out Document buffer (in/out; initialized tm_buf; bytes appended;
 *            caller-owned storage).
 * @return 0 when out->len is nonzero after appending, including when the buffer
 *         was already nonempty; -1 on a miss, no store interface, allocation
 *         failure, or when the final length remains zero.
 * @note The store payload is freed after the append; out owns its copied bytes.
 */
int tm_cache_get (const char * name, tm_buf * out);
#endif
