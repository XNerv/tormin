/* tormin — wrapper TLS (OpenSSL) não bloqueante + exportador de chaves */
#ifndef TORMIN_TLS_H
#define TORMIN_TLS_H
#include <stddef.h>
#include <stdint.h>
#include "tormin/net.h"
#include "tormin/util.h"

typedef struct tm_tlsctx tm_tlsctx;
typedef struct tm_tls    tm_tls;

enum { TM_TLS_AGAIN = 1, TM_TLS_OK = 0, TM_TLS_ERR = -1 };

tm_tlsctx *tm_tls_client_ctx(void);
/* ctx servidor com cert autoassinado P-256 gerado; exporta o DER do cert */
tm_tlsctx *tm_tls_server_ctx_selfsigned(uint8_t **cert_der_out, size_t *len_out);
void       tm_tlsctx_free(tm_tlsctx *);

tm_tls *tm_tls_new(tm_tlsctx *ctx, tm_sock fd, int is_server, const char *sni);
/* avança handshake/IO; chama de novo quando fd pronto */
int  tm_tls_handshake(tm_tls *t);
int  tm_tls_state(tm_tls *t);           /* 1 handshake pendente, 0 ok, -1 erro */
tm_sock tm_tls_fd(tm_tls *t);
const char *tm_tls_version(tm_tls *t);
/* escreve (SSL_write); retorna n escritos, TM_TLS_AGAIN, TM_TLS_ERR */
int  tm_tls_write(tm_tls *t, const void *p, size_t n);
/* lê para buf; 0=sem dados agora, >0 bytes, -1 erro */
int  tm_tls_read(tm_tls *t, tm_buf *out);
/* DER do certificado X.509 do peer (servidor) */
const uint8_t *tm_tls_peer_cert_der(tm_tls *t, size_t *len);
int  tm_tls_exporter(tm_tls *t, const char *label, const uint8_t *ctx, size_t clen,
                     size_t want, uint8_t *out);
void tm_tls_free(tm_tls *t);
#endif
