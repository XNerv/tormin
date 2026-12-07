/* tormin — minimal directory-port HTTP (plain HTTP/1.0, no TLS) */
#ifndef TORMIN_DIRHTTP_H
#define TORMIN_DIRHTTP_H
#include "../common/util.h"

typedef struct
{
    const char * ip;
    uint16_t     port;
} tm_dir;
/* Test overrides (mock directory); when unset, real authorities are used. */
void           tm_dir_set_overrides (const tm_dir * dirs, int n);
const tm_dir * tm_dir_get_overrides (int * n);

/* Blocking GET with timeout. status receives the HTTP code; body the payload.
 * Returns 0 on 2xx, -1 on transport error, otherwise the HTTP status code. */
int tm_http_get (const char * ip, uint16_t port, const char * path,
                 tm_buf * body, int * status, int timeout_ms);
/* Simple HTTPS for fallback mirrors (their ORPorts serve TLS+HTTP). */
int tm_https_get (const char * ip, uint16_t port, const char * path,
                  tm_buf * body, int * status, int timeout_ms);

#endif
