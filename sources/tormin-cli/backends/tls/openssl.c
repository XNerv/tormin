/**
 * @file
 * @brief Reference TLS backend: the tormin_tls table over OpenSSL.
 * Implements the interface declared in include/tormin/tormin.h. Relay identity
 * is checked in-protocol by CERTS/AUTH cells rather than by TLS chain
 * validation (docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells).
 * The client context sets SSL_VERIFY_NONE; this backend therefore does not
 * provide certificate-chain authentication.
 * A session starts in state 1. Call tl_handshake() until it returns 0;
 * tl_read() and tl_write() return 0 while the handshake is pending, meaning
 * that more socket progress is needed rather than end-of-transfer.
 * @par Invariants
 * - No file-scope mutable state: the only file-scope object is the const
 *   dispatch table in this file.
 * - tls_sess.state is written by tl_session() and tl_handshake(); tl_read(),
 *   tl_write() and tl_state() only read it. Handshake failure latches state -1.
 *   Fatal read/write errors return -1 but do not change the state field.
 * - tls_sess.peer_der remains NULL until a completed handshake exports a peer
 *   certificate. tl_peer_der() can be called earlier and returns NULL;
 *   tl_free() releases the buffer with OPENSSL_free() because i2d_X509()
 *   allocated it.
 */
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>

/**
 * @brief Wrapper owning a reusable OpenSSL SSL_CTX.
 */
struct tls_ctx
{
    SSL_CTX * ctx;
};
/**
 * @brief OpenSSL session and its captured peer-certificate state.
 * @par Members
 * state is 1 while handshaking, 0 when open, and -1 after handshake failure;
 * peer_der and peer_len describe the optional DER certificate owned by the
 * session.
 */
struct tls_sess
{
    SSL *     ssl;
    int       is_server;
    int       state; /* 1 = handshake pending, 0 = open, -1 = handshake error */
    uint8_t * peer_der;
    size_t    peer_len;
};

/**
 * @brief Build the SSL_CTX shared by client and server sessions.
 * Sets a TLS 1.2 minimum version, disables compression, renegotiation and
 * session tickets, and enables partial writes and moving write buffers.
 * @param is_server Nonzero builds a server context; zero builds a client one
 * (in).
 * @return New SSL_CTX, or NULL when SSL_CTX_new() fails. Option and mode setter
 * results are not checked.
 */
static SSL_CTX *
base_ctx (int is_server)
{
    SSL_CTX * ctx =
        SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                                 SSL_OP_NO_TICKET);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return ctx;
}

/**
 * @brief Make the reusable client context for the TLS table.
 * Uses base_ctx() and disables certificate-chain verification; relay identity
 * is handled by the in-protocol CERTS/AUTH cells.
 * @return Non-NULL client context on success; NULL when the wrapper or base
 * SSL_CTX cannot be created.
 */
static void *
tl_ctx_client (void)
{
    struct tls_ctx * ctx = calloc(1, sizeof *ctx);
    if (!ctx)
        return NULL;
    ctx->ctx = base_ctx(0);
    if (!ctx->ctx)
    {
        free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx->ctx, SSL_VERIFY_NONE,
                       NULL); /* chain validation is intentionally disabled */
    return ctx;
}

/**
 * @brief Make a server context with a fresh self-signed certificate.
 * Generates a P-256 key and an X.509 v3 certificate with CN=tormin-mock,
 * signed with SHA-256 and valid for one year. The certificate exists for a
 * mock relay handshake and is not intended to be trusted by peers.
 * @param der_out Certificate DER destination (out; may be NULL to skip export).
 * On successful export, the caller owns the OpenSSL-allocated bytes and must
 * release them with OPENSSL_free(), not free().
 * @param len_out DER size destination (out; written only when der_out is
 * non-NULL and export succeeds). When der_out is non-NULL, len_out must be a
 * valid writable pointer; it is not checked.
 * @return Non-NULL server context on success; NULL when key generation,
 * certificate creation, context creation, or certificate/private-key
 * installation fails. A returned context is usable when der_out is NULL.
 */
static void *
tl_ctx_server_selfsigned (uint8_t ** der_out, size_t * len_out)
{
    EVP_PKEY *     pkey = NULL;
    EVP_PKEY_CTX * pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!pctx)
        return NULL;
    if (EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <=
            0 ||
        EVP_PKEY_keygen(pctx, &pkey) <= 0)
    {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);

    X509 * cert = X509_new();
    if (!cert)
    {
        EVP_PKEY_free(pkey);
        return NULL;
    }
    X509_set_version(cert, 2); /* encodes as X.509 v3 */
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 60L * 60 * 24 * 365); /* 1 year */
    X509_set_pubkey(cert, pkey);
    X509_NAME * name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *) "tormin-mock", -1, -1,
                               0);
    X509_set_issuer_name(cert, name);
    if (!X509_sign(cert, pkey, EVP_sha256()))
    {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NULL;
    }

    struct tls_ctx * ctx = calloc(1, sizeof *ctx);
    if (!ctx)
    {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return NULL;
    }
    ctx->ctx = base_ctx(1);
    if (!ctx->ctx || SSL_CTX_use_certificate(ctx->ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx->ctx, pkey) != 1)
    {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        SSL_CTX_free(ctx->ctx);
        free(ctx);
        return NULL;
    }
    if (der_out)
    {
        unsigned char * der     = NULL;
        int             der_len = i2d_X509(cert, &der);
        if (der_len > 0)
        {
            *der_out = der;
            *len_out = (size_t) der_len;
        }
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ctx;
}

/**
 * @brief Release a context made by tl_ctx_client() or
 * tl_ctx_server_selfsigned().
 * @param self Context wrapper (in; may be NULL and is unusable afterwards).
 * @note Separately exported DER is not freed here.
 */
static void
tl_ctx_free (void * self)
{
    struct tls_ctx * ctx = self;
    if (!ctx)
        return;
    if (ctx->ctx)
        SSL_CTX_free(ctx->ctx);
    free(ctx);
}

/**
 * @brief Wrap a transport handle as a client or server TLS session.
 * @param ctx Context from tl_ctx_client() or tl_ctx_server_selfsigned() (in;
 * borrowed, not released by the session; keep it alive until after tl_free()).
 * @param sock Transport handle (in; converted to an int descriptor for
 * SSL_set_fd()). The socket remains caller-owned and is not closed by
 * tl_free().
 * @param is_server Nonzero selects server accept state; zero selects client
 * connect state (in).
 * @param sni TLS SNI name (in; NULL or empty sends no extension; ignored for
 * server sessions).
 * The session starts in state 1, so tl_handshake() must run before reads or
 * writes.
 * @return Non-NULL session when the wrapper allocation succeeds; NULL only
 * when that allocation fails. SSL_new() and SSL_set_fd() results are not
 * checked, so an SSL_new() failure is not reported as a NULL return.
 */
static void *
tl_session (void * ctx, tormin_handle sock, int is_server, const char * sni)
{
    struct tls_sess * sess = calloc(1, sizeof *sess);
    if (!sess)
        return NULL;
    sess->ssl       = SSL_new(((struct tls_ctx *) ctx)->ctx);
    sess->is_server = is_server;
    sess->state     = 1;
    SSL_set_fd(sess->ssl,
               (int) (uintptr_t) sock); /* same handle space as transport */
    if (is_server)
        SSL_set_accept_state(sess->ssl);
    else
    {
        SSL_set_connect_state(sess->ssl);
        if (sni && *sni)
            SSL_set_tlsext_host_name(sess->ssl, sni);
    }
    return sess;
}

/**
 * @brief Advance the TLS handshake by one OpenSSL step.
 * @param self Session (in/out; state advances and an available peer certificate
 * is captured on completion).
 * @return 0 when complete; peer DER is captured only when a peer certificate
 * exists and i2d_X509() succeeds. 1 while more socket progress is needed; -1
 * on failure or an already-failed session. Handshake failure latches state -1.
 */
static int
tl_handshake (void * self)
{
    struct tls_sess * sess = self;
    if (sess->state == 0)
        return 0;
    if (sess->state < 0)
        return -1;
    ERR_clear_error();
    int rc = sess->is_server ? SSL_accept(sess->ssl) : SSL_connect(sess->ssl);
    if (rc == 1)
    {
        sess->state      = 0;
        X509 * peer_cert = SSL_get_peer_certificate(sess->ssl);
        if (peer_cert)
        {
            unsigned char * der     = NULL;
            int             der_len = i2d_X509(peer_cert, &der);
            if (der_len > 0)
            {
                sess->peer_der = der;
                sess->peer_len = (size_t) der_len;
            }
            X509_free(peer_cert);
        }
        return 0;
    }
    int err = SSL_get_error(sess->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 1;
    sess->state = -1;
    return -1;
}

/**
 * @brief Read the session's handshake state without calling OpenSSL.
 * @param self Session (in).
 * @return 1 handshake pending, 0 open, or -1 failed, as last recorded by
 * tl_handshake(); this function has no failure path of its own.
 */
static int
tl_state (void * self)
{
    struct tls_sess * sess = self;
    return sess->state;
}

/**
 * @brief Name of the TLS protocol in use, for example "TLSv1.3".
 * @param self Session (in).
 * @return The static string returned by SSL_get_version(): the negotiated
 * protocol name after handshake, or the method's version name before it. The
 * caller must not free it.
 */
static const char *
tl_version (void * self)
{
    struct tls_sess * sess = self;
    return SSL_get_version(sess->ssl);
}

/**
 * @brief Encrypt src and offer as much of it as OpenSSL accepts.
 * @param self Session (in/out; state is consulted and OpenSSL retains pending
 * bytes).
 * @param src Bytes to send (in; n bytes).
 * @param n Byte count (in; passed to SSL_write() as an int).
 * @return Bytes accepted (> 0, possibly fewer than n; offer the remainder
 * again); 0 when nothing is accepted for now because the handshake is pending
 * or OpenSSL wants socket progress; -1 for a failed session or fatal
 * SSL_write() error. A fatal write error does not change the state field.
 */
static int
tl_write (void * self, const void * src, size_t n)
{
    struct tls_sess * sess = self;
    if (sess->state != 0)
        return sess->state < 0 ? -1 : 0;
    ERR_clear_error();
    int written = SSL_write(sess->ssl, src, (int) n);
    if (written > 0)
        return written;
    return SSL_get_error(sess->ssl, written) == SSL_ERROR_WANT_WRITE ||
                   SSL_get_error(sess->ssl, written) == SSL_ERROR_WANT_READ
               ? 0
               : -1;
}

/**
 * @brief Attempt one SSL_read() into buf, returning at most cap bytes.
 * @param self Session (in/out; state is consulted and application data is
 * consumed).
 * @param buf Destination (out; at most cap bytes).
 * @param cap Destination capacity in bytes (in).
 * @return Bytes delivered (> 0); 0 when no data is available now because the
 * handshake is pending or the socket must move; -1 for any other failure,
 * including a closed peer. There is no separate end-of-file code, and a fatal
 * read error does not change the state field.
 */
static int
tl_read (void * self, void * buf, int cap)
{
    struct tls_sess * sess = self;
    if (sess->state != 0)
        return sess->state < 0 ? -1 : 0;
    ERR_clear_error();
    int rc = SSL_read(sess->ssl, buf, cap);
    if (rc > 0)
        return rc;
    int err = SSL_get_error(sess->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    return -1;
}

/**
 * @brief Return the peer certificate captured by this session.
 * @param self Session (in).
 * @param len DER size (out; written unconditionally, and 0 when no certificate
 * was captured).
 * @return Session-owned DER, valid until tl_free() and never to be freed by
 * the caller; NULL when no peer certificate was captured.
 */
static const uint8_t *
tl_peer_der (void * self, size_t * len)
{
    struct tls_sess * sess = self;
    *len                   = sess->peer_len;
    return sess->peer_der;
}

/**
 * @brief Export TLS keying material for the CERTS/AUTH channel binding.
 * @param self Session (in).
 * @param label NUL-terminated exporter label (in; the relay binding uses
 * "EXPORTER FOR TOR TLS CLIENT BINDING AUTH0003").
 * @param ctx Context bytes (in; clen bytes, carried for the interface). The
 * OpenSSL call passes use_context = 0, so these bytes are not mixed in.
 * @param clen Context-byte count (in).
 * @param want Requested output size in bytes (in).
 * @param out Destination (out; want bytes on success).
 * @return 0 when OpenSSL writes the material; -1 when the export fails,
 * including a session state OpenSSL rejects.
 */
static int
tl_exporter (void * self, const char * label, const uint8_t * ctx, size_t clen,
             size_t want, uint8_t * out)
{
    struct tls_sess * sess = self;
    ERR_clear_error();
    int rc = SSL_export_keying_material(sess->ssl, out, want, label,
                                        strlen(label), ctx, clen, 0);
    return rc == 1 ? 0 : -1;
}

/**
 * @brief Release a session, its SSL handle/BIOs and captured peer DER.
 * The underlying socket and borrowed context are not closed or freed here.
 * @param self Session (in; may be NULL and is unusable afterwards).
 */
static void
tl_free (void * self)
{
    struct tls_sess * sess = self;
    if (!sess)
        return;
    if (sess->ssl)
        SSL_free(sess->ssl); /* frees the internal BIOs too */
    if (sess->peer_der)
        OPENSSL_free(sess->peer_der); /* i2d_X509: OpenSSL heap */
    free(sess);
}

/**
 * @brief The TLS bundle this backend publishes: every tormin_tls member
 * wired to the tl_ statics above, in declaration order.
 */
const tormin_tls tormin_tls_openssl = {
    tl_ctx_client,            /* ctx_client */
    tl_ctx_server_selfsigned, /* ctx_server_selfsigned */
    tl_ctx_free,              /* ctx_free */
    tl_session,               /* session */
    tl_handshake,             /* handshake */
    tl_state,                 /* state */
    tl_version,               /* version */
    tl_write,                 /* write */
    tl_read,                  /* read */
    tl_peer_der,              /* peer_der */
    tl_exporter,              /* exporter */
    tl_free,                  /* free */
};
