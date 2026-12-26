/**
 * @file
 * @brief Directory-document cache seam over the embedder byte-store interface.
 * Forwards one put and one get, keyed by the caller's document name, to
 * tm_if->store; no caching policy or network access lives here. With no store
 * callback registered both verbs return -1 (ADR-013).
 * @par Spec
 * - docs/torspec/spec/dir-spec/client-operation.md: directory cache and retry
 *   discipline.
 */
#include <stdlib.h>
#include "cache.h"
#include "../common/util.h"
#include "../common/ifaces.h"

int
tm_cache_put (const char * name, const void * src, size_t n)
{
    if (!tm_if || !tm_if->store)
        return -1;
    return tm_if->store->put(name, src, n);
}

int
tm_cache_get (const char * name, tm_buf * out)
{
    void * payload = NULL;
    size_t len     = 0;
    int    rc;
    if (!tm_if || !tm_if->store)
        return -1;
    if (tm_if->store->get(name, &payload, &len))
        return -1;
    rc = tm_buf_put(out, payload, len);
    free(payload);
    return rc ? -1 : (out->len ? 0 : -1);
}
