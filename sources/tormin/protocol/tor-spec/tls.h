/* tormin - nonblocking TLS + key exporter: core-side dispatchers through
 * the tls interface (ADR-013); the OpenSSL implementation lives in
 * sources/tormin-cli/backends/ */
#ifndef TORMIN_TLS_H
#define TORMIN_TLS_H
#include <stddef.h>
#include <stdint.h>
#include "../common/net.h"
#include "../common/util.h"

typedef struct tm_tlsctx tm_tlsctx;
typedef struct tm_tls    tm_tls;

enum
{
    TM_TLS_AGAIN = 1,
    TM_TLS_OK    = 0,
    TM_TLS_ERR   = -1
};

/* a reusable client-side TLS context */
tm_tlsctx * tm_tls_client_ctx (void);
/* server ctx with a generated self-signed P-256 cert; exports its DER */
tm_tlsctx * tm_tls_server_ctx_selfsigned (uint8_t ** cert_der_out,
                                          size_t *   len_out);
/* release the context */
void tm_tlsctx_free (tm_tlsctx *);

/* wrap an existing socket as client or server */
tm_tls * tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server,
                     const char * sni);
/* advance handshake/IO; call again when the fd is ready */
int     tm_tls_handshake (tm_tls * t);
int     tm_tls_state (tm_tls * t); /* 1 handshake pending, 0 ok, -1 error */
tm_sock tm_tls_fd (tm_tls * t);
/* write (SSL_write); returns bytes written, TM_TLS_AGAIN, TM_TLS_ERR */
int tm_tls_write (tm_tls * t, const void * p, size_t n);
/* read into buf; 0 = none now, >0 bytes, -1 error */
int tm_tls_read (tm_tls * t, tm_buf * out);
/* DER of the peer (server) X.509 certificate */
const uint8_t * tm_tls_peer_cert_der (tm_tls * t, size_t * len);
/* TLS key material exporter (SSL_export_keying_material) */
int tm_tls_exporter (tm_tls * t, const char * label, const uint8_t * ctx,
                     size_t clen, size_t want, uint8_t * out);
/* release the session */
void tm_tls_free (tm_tls * t);
#endif
