/* tormin — high-level client: circuits + streams */
#ifndef TORMIN_CLIENT_H
#define TORMIN_CLIENT_H
#include "../dir-spec/bootstrap.h"

typedef struct tm_client tm_client;
typedef struct tm_stream tm_stream;

/* create a client on the bootstrap state (does not own it) */
tm_client * tm_client_new (tm_bootstrap * boot);
/* tear down streams and circuit, release */
void tm_client_free (tm_client * c);
/* build a guard/middle/exit circuit (3 hops, ntor-v3). blocking w/ timeout
 * (handshake: docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3) */
int tm_client_build (tm_client * c, uint16_t want_port, int timeout_ms);
/* 1 once the circuit is built, else 0 */
int tm_client_up (tm_client * c);
/* drop the current circuit, if any (DESTROY:
 * docs/torspec/spec/tor-spec/tearing-down-circuits.md) */
void tm_client_destroy_circuit (tm_client * c);

/* stream: host = IPv4 dotted OR hostname (resolved by the exit)
 * (BEGIN: docs/torspec/spec/tor-spec/opening-streams.md) */
tm_stream * tm_stream_open (tm_client * c, const char * host, uint16_t port,
                            int timeout_ms);
/* 0 ok; -1 closed/error. *n == 0 on remote EOF (END received) */
int tm_stream_read (tm_stream * s, void * buf, size_t cap, size_t * n,
                    int timeout_ms);
/* 0 ok; -1 closed/error; *n = bytes accepted */
int tm_stream_write (tm_stream * s, const void * buf, size_t len, size_t * n,
                     int timeout_ms);
int tm_stream_eof (tm_stream * s); /* 1 if remote END/EOF */
/* send END (docs/torspec/spec/tor-spec/closing-streams.md) and free */
void tm_stream_close (tm_stream * s);

/* RESOLVE over the circuit
 * (docs/torspec/spec/tor-spec/remote-hostname-lookup.md): A record (IPv4) */
int tm_client_resolve (tm_client * c, const char * hostname, uint8_t ip4[4],
                       int timeout_ms);
/* PTR lookup via in-addr.arpa name; answer TYPE 0 hostname */
int tm_client_resolve_ptr (tm_client * c, const char * arpa, char * out,
                           size_t cap, int timeout_ms);

#endif
