/* tormin — SOCKS5 server with the RESOLVE/RESOLVE-PTR extensions */
#ifndef TORMIN_SOCKS_H
#define TORMIN_SOCKS_H
#include <stdint.h>
#include "../tor-spec/client.h"
#include "../common/net.h"

/* SOCKS5 commands we implement, incl. the RESOLVE extensions
 * (docs/torspec/spec/socks-extensions.md) */
#define TM_SOCKS_CMD_CONNECT 1
#define TM_SOCKS_CMD_RESOLVE 0xF0
#define TM_SOCKS_CMD_RESOLVE_PTR 0xF1

typedef struct tm_socks tm_socks;

/* server handle over a shared client (circuit); client in: the tor client
 * whose circuits all served connections reuse. NULL on allocation failure. */
tm_socks * tm_socks_new (tm_client * client); /* shared circuit */
/* stop accepting and release the handle (NULL-safe) */
void tm_socks_free (tm_socks * socks_ctx);
/* accept one connection on listener (if any arrives within timeout_ms) and
 * serve exactly one SOCKS request. 1 served, 0 nothing pending, -1 error. */
int tm_socks_serve_once (tm_socks * socks_ctx, tm_sock listener,
                         int timeout_ms);
/* serve one already-accepted connection client to completion (used by
 * tests). 0 served (incl. answered errors), -1 protocol/transport break. */
int tm_socks_handle (tm_socks * socks_ctx, tm_conn * client, int timeout_ms);
/* build the circuit on first need; want_port in: the exit-policy port to
 * guess (0 = build only). 0 circuit up, -1 build failed. */
int tm_socks_ensure_circuit (tm_socks * socks_ctx, uint16_t want_port,
                             int timeout_ms);

#endif /* TORMIN_SOCKS_H */
