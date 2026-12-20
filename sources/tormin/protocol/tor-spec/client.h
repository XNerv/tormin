/* tormin — high-level client: circuits + streams */
#ifndef TORMIN_CLIENT_H
#define TORMIN_CLIENT_H
#include "../dir-spec/bootstrap.h"

typedef struct tm_client tm_client;
typedef struct tm_stream tm_stream;

/* create a client on the bootstrap state boot (in: borrowed, not
 * owned). Returns client, NULL on OOM. */
tm_client * tm_client_new (tm_bootstrap * boot);
/* tear down streams and circuit, release: cli (inout: freed, NULL ok). */
void tm_client_free (tm_client * cli);
/* build a guard/middle/exit circuit (3 hops, ntor-v3): cli (inout),
 * want_port (in: exit-policy port to guess; 0 = build only), timeout_ms
 * (in: blocking budget). 0 built, -1 failed. blocking w/ timeout
 * (handshake: docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3) */
int tm_client_build (tm_client * cli, uint16_t want_port, int timeout_ms);
/* 1 once the circuit is built, else 0: cli (in, pumps opportunistically) */
int tm_client_up (tm_client * cli);
/* drop the current circuit, if any: cli (inout). (DESTROY:
 * docs/torspec/spec/tor-spec/tearing-down-circuits.md) */
void tm_client_destroy_circuit (tm_client * cli);

/* stream: cli (inout: stream linked in), host = IPv4 dotted OR hostname
 * (resolved by the exit) (in), port (in), timeout_ms (in: wait for
 * CONNECTED). Returns stream, NULL on failure.
 * (BEGIN: docs/torspec/spec/tor-spec/opening-streams.md) */
tm_stream * tm_stream_open (tm_client * cli, const char * host, uint16_t port,
                            int timeout_ms);
/* stream (inout: rx consumed), buf (out: up to cap bytes), cap (in), n
 * (out: bytes stored; *n == 0 on remote EOF (END received)), timeout_ms
 * (in). 0 ok; -1 closed/error. */
int tm_stream_read (tm_stream * stream, void * dst, size_t cap, size_t * n,
                    int timeout_ms);
/* stream (inout), buf (in: len bytes), len (in: count), n (out: bytes
 * accepted), timeout_ms (in). 0 ok; -1 closed/error. */
int tm_stream_write (tm_stream * stream, const void * dst, size_t len,
                     size_t * n, int timeout_ms);
int tm_stream_eof (tm_stream * stream); /* in: 1 if remote END/EOF */
/* send END (stream: inout) (docs/torspec/spec/tor-spec/closing-streams.md)
 * and free (NULL ok). */
void tm_stream_close (tm_stream * stream);

/* RESOLVE over the circuit: cli (inout), hostname (in: NUL string),
 * ip4 (out: 4 octets on success), timeout_ms (in).
 * (docs/torspec/spec/tor-spec/remote-hostname-lookup.md): A record
 * (IPv4). 0 ok, -1 failed/timeout. */
int tm_client_resolve (tm_client * cli, const char * hostname, uint8_t ip4[4],
                       int timeout_ms);
/* PTR lookup via in-addr.arpa name (in); cli (inout); out (out: NUL
 * hostname, cap bytes max), cap (in), timeout_ms (in). 0, -1.
 * answer TYPE 0 hostname */
int tm_client_resolve_ptr (tm_client * cli, const char * arpa, char * out,
                           size_t cap, int timeout_ms);

#endif
