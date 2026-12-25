/**
 * @file
 * @brief Nonblocking TLS sessions and key export through the embedder backend.
 *
 * The OpenSSL implementation lives in
 * sources/tormin-cli/backends/tls/openssl.c; these declarations are the
 * protocol-facing contract (ADR-013). Sessions are nonblocking, so TM_TLS_*
 * reports pending/retry and hard-failure conditions; the operation-specific
 * return rules below apply. The caller retains ctx and fd: tm_tls_free()
 * releases the session but not the socket, and sessions must be released
 * before their context. Peer DER (Distinguished Encoding Rules) bytes are
 * session-owned and must not be freed by the caller.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells: certificate
 *   exchange and relay authentication.
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#Ed25519-SHA256-RFC5705:
 *   the TLS key exporter used for link authentication.
 */
#ifndef TORMIN_TLS_H
#define TORMIN_TLS_H
#include <stddef.h>
#include <stdint.h>
#include "../common/net.h"
#include "../common/util.h"

/**
 * @brief Opaque reusable TLS context wrapping a backend context.
 *
 * Create with tm_tls_client_ctx() or tm_tls_server_ctx_selfsigned(), release
 * with tm_tlsctx_free(), and release all sessions before the context.
 */
typedef struct tm_tlsctx tm_tlsctx;

/**
 * @brief Opaque nonblocking TLS session containing a backend session and its
 * saved socket handle.
 *
 * Create with tm_tls_new() and release with tm_tls_free().
 */
typedef struct tm_tls tm_tls;

/**
 * @brief Status constants used by TLS operations and state queries.
 */
enum
{
    /**
     * @brief Retry/pending status: no progress is currently possible; call
     * again when the fd is ready or more data is available.
     */
    TM_TLS_AGAIN = 1,

    /**
     * @brief Success/completed value: handshake established, exporter
     * completed, or state query established.
     */
    TM_TLS_OK = 0,

    /**
     * @brief Hard failure or missing backend; tm_tls_read() also returns it
     * when appending decrypted bytes fails.
     */
    TM_TLS_ERR = -1
};

/**
 * @brief Create a reusable client-side TLS context through the backend.
 * @return New context owned by the caller and released with tm_tlsctx_free(),
 *         or NULL when no backend is registered, wrapper allocation fails, or
 *         backend context creation fails.
 * @see tm_tlsctx_free()
 */
tm_tlsctx * tm_tls_client_ctx (void);

/**
 * @brief Create a server-side context with a fresh self-signed certificate.
 *
 * The reference backend generates a P-256 (prime256v1) key and a self-signed
 * X.509 certificate. DER (Distinguished Encoding Rules) output is allocated on
 * the OpenSSL heap and must be released with OPENSSL_free(), not free().
 *
 * @param cert_der_out Certificate DER output (out; may be NULL to skip export).
 *                     When non-NULL, it receives an OpenSSL-allocated buffer
 *                     on successful export; the caller owns and frees it.
 * @param len_out DER byte count (out; required when cert_der_out is non-NULL;
 *                written only after successful export).
 * @return New context owned by the caller and released with tm_tlsctx_free(),
 *         or NULL when no backend is registered, wrapper allocation fails, or
 *         backend context creation fails.
 * @note Optional DER export failure is not separately reported: the reference
 *       backend can return a context with cert_der_out and len_out untouched.
 * @see tm_tlsctx_free()
 */
tm_tlsctx * tm_tls_server_ctx_selfsigned (uint8_t ** cert_der_out,
                                          size_t *   len_out);

/**
 * @brief Release a TLS context and, when a backend is registered, its backend
 * context.
 * @param ctx Context to release (in/out; may be NULL; invalid afterwards;
 *            release sessions first).
 * @see tm_tls_client_ctx()
 * @see tm_tls_server_ctx_selfsigned()
 */
void tm_tlsctx_free (tm_tlsctx * ctx);

/**
 * @brief Wrap an existing socket as a client or server TLS session.
 *
 * The caller retains ownership of the context and socket and remains
 * responsible for tm_tlsctx_free(); release sessions before the context. The
 * socket is not closed by this module.
 *
 * @param ctx Context to build on (in; non-NULL; borrowed by this wrapper).
 * @param fd Socket carrying the session (in; borrowed; the caller closes it).
 * @param is_server Role flag (in; 0 client, nonzero server in the reference
 *                  backend).
 * @param sni Server name indication (SNI) hostname for a client (in; NULL or
 *            empty sends no SNI; ignored for server sessions by the reference
 *            backend).
 * @return New session owned by the caller and released with tm_tls_free(), or
 *         NULL when no backend is registered, ctx is NULL, wrapper allocation
 *         fails, or backend session creation fails.
 * @note The reference backend does not check SSL_new() or SSL_set_fd(); a
 *       non-NULL session does not prove that either OpenSSL call succeeded.
 * @see tm_tls_free()
 */
tm_tls * tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server,
                     const char * sni);

/**
 * @brief Advance the TLS handshake and pending I/O one step.
 *
 * Call again when the fd is ready while the result is TM_TLS_AGAIN.
 *
 * @param tls Live session (in/out; must be non-NULL).
 * @return TM_TLS_OK when established; TM_TLS_AGAIN while the handshake is
 *         pending; TM_TLS_ERR on failure or when no backend is registered.
 *         The backend result is returned unchanged when a backend exists.
 * @see tm_tls_state()
 */
int tm_tls_handshake (tm_tls * tls);

/**
 * @brief Report handshake state without advancing it.
 * @param tls Live session (in; must be non-NULL).
 * @return TM_TLS_AGAIN (1) while the handshake is pending; TM_TLS_OK (0) when
 *         established; TM_TLS_ERR (-1) on error or missing backend.
 *         The backend result is returned unchanged when a backend exists.
 * @see tm_tls_handshake()
 */
int tm_tls_state (tm_tls * tls);

/**
 * @brief Return the socket handle saved when the session was created.
 *
 * This accessor does not dispatch to a backend or validate the session.
 *
 * @param tls Live session (in; must be non-NULL; dereferenced directly).
 * @return The tm_sock value supplied to tm_tls_new(); the caller retains
 *         ownership.
 * @see tm_tls_new()
 */
tm_sock tm_tls_fd (tm_tls * tls);

/**
 * @brief Offer plaintext bytes to the backend for encryption and sending.
 *
 * Positive writes and errors are wire-traced when TM_TRACE_WIRE is enabled. A
 * backend result of 0 is mapped to TM_TLS_AGAIN; positive and negative results
 * otherwise pass through.
 *
 * @param tls Live session (in/out; must be non-NULL).
 * @param src Plaintext bytes (in; n octets).
 * @param n Plaintext byte count (in).
 * @return Positive number of plaintext octets accepted (possibly less than n);
 *         TM_TLS_AGAIN for a backend 0 result; a negative backend error
 *         unchanged (the reference backend returns TM_TLS_ERR); TM_TLS_ERR
 *         when no backend is registered.
 *
 * @note TM_TLS_AGAIN is 1, the same value as a one-octet accepted write. The
 *       return value alone therefore cannot distinguish those two cases.
 */
int tm_tls_write (tm_tls * tls, const void * src, size_t n);

/**
 * @brief Drain available plaintext from the backend and append it to out.
 *
 * The dispatcher reads in 8192-octet chunks and continues after each full
 * chunk. out may therefore grow even when the result is TM_TLS_AGAIN or
 * TM_TLS_ERR. A positive result is the final backend read size, not the total
 * appended.
 *
 * @param tls Live session (in/out; must be non-NULL).
 * @param out Initialized receive buffer (in/out; caller owns storage;
 *            decrypted octets are appended).
 * @return Positive size of the final backend read; TM_TLS_AGAIN when the
 *         backend reports no more data for now; TM_TLS_ERR on a backend error,
 *         buffer append failure, or missing backend.
 *
 * @note TM_TLS_AGAIN is 1, the same value as a one-octet final read. The
 *       numeric result alone is ambiguous; callers must also inspect out->len
 *       and the buffer growth during the call.
 * @see tm_tls_write()
 */
int tm_tls_read (tm_tls * tls, tm_buf * out);

/**
 * @brief Return the peer certificate in DER (Distinguished Encoding Rules)
 * form.
 *
 * The reference backend captures the certificate when the handshake completes;
 * the peer is the server for a client session and the client for a server
 * session. The bytes remain session-owned and must not be freed by the caller.
 *
 * @param tls Live session (in; must be non-NULL).
 * @param len DER byte count (out; must be non-NULL; the reference backend
 *            writes 0 when no certificate is available, and the no-backend
 *            path here also sets it to 0).
 * @return Session-owned DER pointer, or NULL when no peer certificate is
 *         available (including before handshake completion in the reference
 *         backend) or no backend is registered. The pointer is valid only
 *         until tm_tls_free().
 * @see tm_tls_free()
 */
const uint8_t * tm_tls_peer_cert_der (tm_tls * tls, size_t * len);

/**
 * @brief Derive keying material from an established session (TLS key exporter).
 *
 * The reference OpenSSL backend passes use_context=0; ctx is carried through
 * the interface but is not mixed into the exported material by that backend.
 *
 * @param tls Live session (in; must be non-NULL).
 * @param label Exporter label (in; NUL-terminated string).
 * @param ctx Context bytes passed to the backend (in; clen octets; may be NULL
 *            when clen is 0; the reference backend does not mix them into the
 *            export).
 * @param clen Context byte count (in; passed through; ignored by the reference
 *             backend because use_context is 0).
 * @param want Requested output size in octets (in).
 * @param out Destination (out; at least want octets; receives want octets on
 *            success).
 * @return 0 when want octets were written; TM_TLS_ERR on export failure,
 *         including a call before handshake completion, or missing backend.
 *         The backend result is returned unchanged when a backend exists.
 * @see tm_tls_handshake()
 * @par Spec
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#Ed25519-SHA256-RFC5705:
 *   exporter parameters and TLS version rules.
 */
int tm_tls_exporter (tm_tls * tls, const char * label, const uint8_t * ctx,
                     size_t clen, size_t want, uint8_t * out);

/**
 * @brief Release a TLS session and, when a backend is registered, its backend
 * session.
 *
 * The socket remains open and caller-owned; release the context separately
 * after the session.
 *
 * @param tls Session to release (in/out; may be NULL; invalid afterwards).
 * @see tm_tlsctx_free()
 */
void tm_tls_free (tm_tls * tls);
#endif
