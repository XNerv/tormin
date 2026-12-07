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

void
tm_cache_set_dir (const char * dir)
{
    if (tm_if && tm_if->store && tm_if->store->set_dir)
        tm_if->store->set_dir(dir);
}

int
tm_cache_put (const char * name, const void * b, size_t n)
{
    if (!tm_if || !tm_if->store)
        return -1;
    return tm_if->store->put(name, b, n);
}

int
tm_cache_get (const char * name, tm_buf * out)
{
    void * p   = NULL;
    size_t len = 0;
    int    rc;
    if (!tm_if || !tm_if->store)
        return -1;
    if (tm_if->store->get(name, &p, &len))
        return -1;
    rc = tm_buf_put(out, p, len);
    free(p);
    return rc ? -1 : (out->len ? 0 : -1);
}
