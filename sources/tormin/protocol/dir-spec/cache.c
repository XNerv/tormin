/**
 * @file
 * @brief Directory-document cache seam over the embedder byte-store interface.
 *
 * The reference store can provide the same restart persistence as tor
 * cached-* state files and spare rate-limited directory ports (retry
 * discipline: docs/torspec/spec/dir-spec/client-operation.md). No caching
 * policy lives here - one put, one get, keyed by caller convention (cache.h
 * names). With no store callback registered, both verbs fail with -1 without
 * touching the network (docs/decisions/ADR-013-backend-interfaces.md).
 */
#include <stdlib.h>
#include <string.h>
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
