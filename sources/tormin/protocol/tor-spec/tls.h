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

/* a reusable client-side TLS context. Returns ctx, NULL on failure. */
tm_tlsctx * tm_tls_client_ctx (void);
/* server ctx with a generated self-signed P-256 cert; exports its DER:
 * cert_der_out/len_out (out: caller-freed cert). Returns ctx, NULL. */
tm_tlsctx * tm_tls_server_ctx_selfsigned (uint8_t ** cert_der_out,
                                          size_t *   len_out);
/* release the context: ctx (inout: freed, may be NULL). */
void tm_tlsctx_free (tm_tlsctx * ctx);

/* wrap an existing socket as client or server: ctx (in: not owned), fd
 * (in), is_server (in: role flag), sni (in: hostname or NULL). Returns
 * session, NULL on failure. */
tm_tls * tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server,
                     const char * sni);
/* advance handshake/IO: tls (inout); call again when the fd is ready.
 * Returns TM_TLS_OK / TM_TLS_AGAIN / TM_TLS_ERR. */
int tm_tls_handshake (tm_tls * tls);
/* current state: tls (in). 1 handshake pending, 0 ok, -1 error */
int tm_tls_state (tm_tls * tls);
/* the underlying socket: tls (in). */
tm_sock tm_tls_fd (tm_tls * tls);
/* write (SSL_write): tls (inout), src (in: n bytes), n (in: count).
 * Returns bytes written, TM_TLS_AGAIN, TM_TLS_ERR. */
int tm_tls_write (tm_tls * tls, const void * src, size_t n);
/* read decrypted bytes into out (inout: appended): tls (inout).
 * TM_TLS_AGAIN = none now, >0 bytes, TM_TLS_ERR. */
int tm_tls_read (tm_tls * tls, tm_buf * out);
/* DER of the peer (server) X.509 certificate: tls (in), len (out: byte
 * count). Returns pointer owned by the session, NULL if none. */
const uint8_t * tm_tls_peer_cert_der (tm_tls * tls, size_t * len);
/* TLS key material exporter (SSL_export_keying_material): tls (inout),
 * label (in: NUL string), ctx (in: clen context bytes, may be NULL),
 * clen (in), want (in: byte count), out (out). 0, TM_TLS_ERR. */
int tm_tls_exporter (tm_tls * tls, const char * label, const uint8_t * ctx,
                     size_t clen, size_t want, uint8_t * out);
/* release the session: tls (inout: freed, may be NULL). */
void tm_tls_free (tm_tls * tls);
#endif
