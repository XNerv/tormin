/* tormin — SOCKS5 server with the RESOLVE extension */
#ifndef TORMIN_SOCKS_H
#define TORMIN_SOCKS_H
#include <stdint.h>
#include "tormin/client.h"
#include "tormin/net.h"

/* SOCKS5 commands we implement, incl. the RESOLVE extensions
 * (docs/torspec/spec/socks-extensions.md) */
#define TM_SOCKS_CMD_CONNECT       1
#define TM_SOCKS_CMD_RESOLVE     0xF0
#define TM_SOCKS_CMD_RESOLVE_PTR 0xF1

typedef struct tm_socks tm_socks;

tm_socks *tm_socks_new(tm_client *client);   /* shared circuit */
/* stop accepting and release */
void      tm_socks_free(tm_socks *s);
/* accept one connection on listener and serve it */
int       tm_socks_serve_once(tm_socks *s, tm_sock listener, int timeout_ms);
/* serve one already-accepted connection (used by tests) */
int       tm_socks_handle(tm_socks *s, tm_conn *client, int timeout_ms);
/* build the circuit on first need */
int       tm_socks_ensure_circuit(tm_socks *s, uint16_t want_port, int timeout_ms);

#endif
