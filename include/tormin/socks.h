/* tormin — servidor SOCKS5 com extensão RESOLVE (control-spec) */
#ifndef TORMIN_SOCKS_H
#define TORMIN_SOCKS_H
#include <stdint.h>
#include "tormin/client.h"
#include "tormin/net.h"

typedef struct tm_socks tm_socks;

tm_socks *tm_socks_new(tm_client *client);   /* circuito compartilhada */
void      tm_socks_free(tm_socks *s);
int       tm_socks_serve_once(tm_socks *s, tm_sock listener, int timeout_ms);
/* atende 1 conexão já aceita (usado por testes e pelo serve_once) */
int       tm_socks_handle(tm_socks *s, tm_conn *client, int timeout_ms);
/* constrói o circuito na primeira necessidade */
int       tm_socks_ensure_circuit(tm_socks *s, uint16_t want_port, int timeout_ms);

#endif
