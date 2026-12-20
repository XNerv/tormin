/* tormin — minimal directory-port HTTP (plain HTTP/1.0, no TLS) */
#ifndef TORMIN_DIRHTTP_H
#define TORMIN_DIRHTTP_H
#include "../common/util.h"

typedef struct
{
    const char * ip;
    uint16_t     port;
} tm_dir;
/* Test overrides (mock directory); when unset, real authorities are used.
 * dirs in: borrowed array of ip/port pairs, caller-owned, referenced
 * while installed (and after n == 0 clears it); n in: element count,
 * 0 restores the production directory set */
void tm_dir_set_overrides (const tm_dir * dirs, int n);
/* n out: count of installed overrides (0 = production authorities).
 * Returns the override array (caller must not free), NULL when unset */
const tm_dir * tm_dir_get_overrides (int * n);

/* Blocking GET with timeout. ip/port in: directory endpoint, path in:
 * request URL (general-use-http-urls.md forms), body out: appended raw
 * payload (NULL discards it; may be appended to on retry), status out:
 * HTTP code (NULL ok). Returns 0 on 2xx, -1 on transport error,
 * otherwise the HTTP status code.
 * docs/torspec/spec/dir-spec/standards-compliance.md */
int tm_http_get (const char * ip, uint16_t port, const char * path,
                 tm_buf * body, int * status, int timeout_ms);
/* Simple HTTPS for fallback mirrors (their ORPorts serve TLS+HTTP).
 * Same parameter and return contract as tm_http_get; no certificate
 * chain verification — integrity comes from the signed documents.
 * Fallback list (orport): docs/torspec/spec/dir-list-spec.md */
int tm_https_get (const char * ip, uint16_t port, const char * path,
                  tm_buf * body, int * status, int timeout_ms);

#endif
