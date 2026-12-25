/**
 * @file
 * @brief Declares the directory-document cache seam over the registered
 * byte-store interface.
 *
 * One seam between dir-spec modules and the embedder store interface
 * (docs/decisions/ADR-013-backend-interfaces.md). Documents are named by
 * caller convention: consensus.txt, keysall_<i>.txt, and the TOR_DOC_MD_FMT
 * form md_<hex>.txt. For microdescriptors, hex is lowercase hexadecimal
 * SHA-256 (Secure Hash Algorithm 256-bit) of the normalized document. The
 * names come from sources/tormin/protocol/common/proto.h so producers and
 * readers agree without shared state. Both verbs return -1 when no store
 * callback is registered.
 */
#ifndef TORMIN_CACHE_H
#define TORMIN_CACHE_H
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief Store one directory document under its name through the byte-store
 * interface.
 * @param name File key (in; NUL-terminated and borrowed for the call; passed
 *             to the store callback without validation).
 * @param src Payload bytes (in; n bytes borrowed for the call; persistence or
 *            copying is the callback's responsibility).
 * @param n Byte count (in).
 * @return The store callback result, returned unchanged. The callback contract
 *         is 0 on success and -1 on error; -1 is also returned when no store
 *         callback is registered.
 */
int tm_cache_put (const char * name, const void * src, size_t n);

/**
 * @brief Load one directory document by name, appending its bytes to the
 * caller buffer.
 * @param name File key (in; NUL-terminated and borrowed for the call; passed
 *             to the store callback without validation).
 * @param out Document buffer (in/out; non-NULL initialized tm_buf; bytes
 *            appended at out->len; caller-owned storage).
 * @return 0 when the store payload was appended successfully and out->len is
 *         nonzero afterward, including when out was already nonempty; -1 on a
 *         store miss/error, no store callback, append/allocation failure, or a
 *         zero-length append to an empty buffer.
 * @note Any bytes already in out are preserved. The store payload is freed
 *       after the append attempt on both success and failure; out owns its
 *       copied bytes.
 */
int tm_cache_get (const char * name, tm_buf * out);
#endif
