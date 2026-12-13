/* tormin — directory-document cache seam.
 * Same role as tor's cached-* state files: survive restarts, absorb the
 * directory port's per-IP rate limiting
 * (docs/torspec/spec/dir-spec/client-operation.md). Byte storage is delegated
 * to the store interface (include/tormin/tormin.h section 2, ADR-013). */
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
