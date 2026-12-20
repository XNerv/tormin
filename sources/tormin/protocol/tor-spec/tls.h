/**
 * @file
 * @brief Nonblocking TLS sessions and the key exporter: the core-side seam over
 * the embedder's tls backend (ADR-013).
 * The OpenSSL implementation lives in
 * sources/tormin-cli/backends/tls/openssl.c; these declarations are the whole
 * contract the protocol sees. Read before the prototypes: sessions are
 * nonblocking, so the TM_TLS_* coding distinguishes
 * call-again-when-the-fd-is-ready from hard failure; ctx and fd are borrowed
 * (tm_tls_free releases the session, not the socket); the session owns the peer
 * DER it hands out - never free it.
 * @par Spec
 * docs/torspec/spec/tor-spec/negotiating-channels.md */
#ifndef TORMIN_TLS_H
#define TORMIN_TLS_H
#include <stddef.h>
#include <stdint.h>
#include "../common/net.h"
#include "../common/util.h"

/** @brief Opaque TLS context wrapping the backend's shared context; sessions
 * are built from it and must be freed before it. */
typedef struct tm_tlsctx tm_tlsctx;

/** @brief Opaque TLS session: one backend session plus the socket it rides. */
typedef struct tm_tls tm_tls;

enum
{
    /** @brief Would block: no progress now, call again when the fd is ready. */
    TM_TLS_AGAIN = 1,

    /** @brief Operation complete (handshake established, exporter bytes
     * written). */
    TM_TLS_OK = 0,

    /** @brief Hard failure: protocol error, or no tls backend registered to
     * dispatch to. */
    TM_TLS_ERR = -1
};

/** @brief Build a reusable client-side TLS context through the backend.
 * @return The context, or NULL when no tls backend is registered, memory
 * fails, or the backend refuses to create it. */
tm_tlsctx * tm_tls_client_ctx (void);

/** @brief Build a server-side context with a freshly minted self-signed
 * certificate and export its DER.
 * The backend generates a P-256 (prime256v1) key and self-signs an X.509 with
 * it; the DER lives on the OpenSSL heap, so the caller frees it with
 * OPENSSL_free, never free().
 * @param cert_der_out Certificate DER bytes (out; OpenSSL-allocated,
 *                     caller-freed).
 * @param len_out Their byte count (out).
 * @return The context, or NULL when no backend is registered, memory fails,
 * or minting the key or certificate failed. */
tm_tlsctx * tm_tls_server_ctx_selfsigned (uint8_t ** cert_der_out,
                                          size_t *   len_out);

/** @brief Release a TLS context, backend part included.
 * @param ctx Context (in/out; freed, may be NULL). */
void tm_tlsctx_free (tm_tlsctx * ctx);

/** @brief Wrap an existing socket as a client or server TLS session on the
 * given context.
 * @param ctx Context to build on (in; not owned).
 * @param fd Socket carrying the session (in; not owned and never closed by this
 *           module).
 * @param is_server Role flag (in; 0 client, 1 server).
 * @param sni Hostname to signal, or NULL (in).
 * @return The session, or NULL when no backend is registered, ctx is NULL,
 * memory fails, or the backend cannot open the session. */
tm_tls * tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server,
                     const char * sni);

/** @brief Advance the handshake (and pending IO) one step; call again when the
 * fd is ready.
 * @param tls Session (in/out).
 * @return TM_TLS_OK when established, TM_TLS_AGAIN while more readiness is
 * needed, TM_TLS_ERR on failure (including no backend registered). */
int tm_tls_handshake (tm_tls * tls);

/** @brief Report where the session stands.
 * @param tls Session (in).
 * @return 1 handshake pending, 0 established, -1 error; also -1 when no
 * backend is registered. */
int tm_tls_state (tm_tls * tls);

/** @brief The socket the session was wrapped on, as stored at creation.
 * @param tls Session (in; dereferenced directly - must be a live session).
 * @return The underlying socket handle. */
tm_sock tm_tls_fd (tm_tls * tls);

/** @brief Hand n plaintext bytes to the backend for encryption and sending;
 * wire-traced when bytes move.
 * @param tls Session (in/out).
 * @param src Plaintext (in; n bytes).
 * @param n Byte count (in).
 * @return Bytes accepted (>0); TM_TLS_AGAIN when the socket would block;
 * TM_TLS_ERR on failure or missing backend. */
int tm_tls_write (tm_tls * tls, const void * src, size_t n);

/** @brief Decrypt everything the backend has ready and append it to out.
 * The dispatcher drains: a full 8 KiB chunk triggers another backend read, so
 * out may already have grown even when the call ends at TM_TLS_AGAIN, and a
 * positive return is the size of the final backend read, not the total
 * appended. Watch the buffer, not the code alone.
 * @param tls Session (in/out).
 * @param out Receive buffer (in/out; decrypted bytes appended).
 * @return >0 bytes of the final backend read; TM_TLS_AGAIN when nothing more
 * is available now (out may still have grown); TM_TLS_ERR on failure or
 * missing backend. */
int tm_tls_read (tm_tls * tls, tm_buf * out);

/** @brief The peer certificate of this session, DER-encoded.
 * The bytes belong to the session and are released with it by the backend; the
 * caller must not free them. The peer is role-mirrorred: the server for a
 * client session, the client for a server session.
 * @param tls Session (in).
 * @param len DER byte count (out; set to 0 together with a NULL result).
 * @return Pointer to the DER, or NULL when the peer sent none or no backend
 * is registered. */
const uint8_t * tm_tls_peer_cert_der (tm_tls * tls, size_t * len);

/** @brief Derive key material from the established session (TLS key exporter).
 * @param tls Session (in/out).
 * @param label Exporter label (in; NUL string).
 * @param ctx Context bytes mixed in (in; may be NULL).
 * @param clen Count of ctx (in).
 * @param want Byte count wanted (in).
 * @param out Destination (out; want bytes on success).
 * @return 0 when want bytes were written; TM_TLS_ERR on failure or missing
 * backend. */
int tm_tls_exporter (tm_tls * tls, const char * label, const uint8_t * ctx,
                     size_t clen, size_t want, uint8_t * out);

/** @brief Release a TLS session and its backend counterpart; the socket itself
 * stays open - the caller closes it.
 * @param tls Session (in/out; freed, may be NULL). */
void tm_tls_free (tm_tls * tls);
#endif
