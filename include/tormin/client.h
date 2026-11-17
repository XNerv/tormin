/* tormin — cliente de alto nível: circuito 3-hop + streams */
#ifndef TORMIN_CLIENT_H
#define TORMIN_CLIENT_H
#include "tormin/bootstrap.h"

typedef struct tm_client tm_client;
typedef struct tm_stream tm_stream;

tm_client *tm_client_new(tm_bootstrap *boot);
void       tm_client_free(tm_client *c);
/* constrói circuito guard/middle/exit (3 hops, ntor). bloqueante com timeout */
int        tm_client_build(tm_client *c, uint16_t want_port, int timeout_ms);
int        tm_client_up(tm_client *c);
void       tm_client_destroy_circuit(tm_client *c);

/* stream: host = IPv4 dotted OU hostname (resolvido pelo exit) */
tm_stream *tm_stream_open(tm_client *c, const char *host, uint16_t port,
                          int timeout_ms);
/* 0 ok; -1 fechada/erro. *n = 0 quando EOF remoto (END recebido) */
int tm_stream_read(tm_stream *s, void *buf, size_t cap, size_t *n, int timeout_ms);
int tm_stream_write(tm_stream *s, const void *buf, size_t len, size_t *n, int timeout_ms);
int tm_stream_eof(tm_stream *s);   /* 1 se END/EOF remoto */
void tm_stream_close(tm_stream *s);

/* RESOLVE via circuito (remote-hostname-lookup.md): A record (IPv4) */
int tm_client_resolve(tm_client *c, const char *hostname, uint8_t ip4[4], int timeout_ms);
/* PTR lookup via in-addr.arpa name; answer TYPE 0 hostname */
int tm_client_resolve_ptr(tm_client *c, const char *arpa, char *out, size_t cap,
                          int timeout_ms);

#endif
