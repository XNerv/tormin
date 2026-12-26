/**
 * @file
 * @brief Reference TLS backend: @ref tormin_tls over OpenSSL.
 * Relay identity is checked in-protocol by CERTS/AUTH cells, not by TLS chain
 * validation (docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells).
 * The client context sets SSL_VERIFY_NONE; this backend therefore does not
 * provide certificate-chain authentication.
 * A session starts in state 1, so tl_handshake() must complete first. While it
 * is pending, tl_read() and tl_write() return 0, meaning that more socket
 * progress is needed rather than end-of-transfer.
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
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include "tormin/tormin.h"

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
    int       state;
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
 * @brief Allocate the reusable client context with certificate-chain
 * verification disabled; relay identity is handled in-protocol.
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
 * @brief Make a server context with a fresh self-signed certificate: a P-256
 * key and an X.509 v3 certificate with CN=tormin-mock, signed with SHA-256 and
 * valid for one year.
 * The certificate exists for a mock relay handshake and is not intended to be
 * trusted by peers. When der_out is non-NULL, len_out must be a valid writable
 * pointer (not checked), and the DER is written only when i2d_X509() succeeds.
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
 * @brief Release the wrapper and its SSL_CTX; a separately exported DER is not
 * freed here.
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
 * @brief Allocate the wrapper, attach sock with SSL_set_fd(), and set the
 * initial state to 1.
 * SSL_new() and SSL_set_fd() results are not checked, so an SSL_new() failure
 * is not reported as a NULL return. SNI is sent only for a client session.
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
 * @brief Run one SSL_accept() or SSL_connect() step.
 * On completion, a peer certificate is exported to session-owned DER when it
 * exists and i2d_X509() succeeds. A handshake failure latches state -1.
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
 * @brief Return the state field latched by tl_session()/tl_handshake() without
 * calling OpenSSL; this function has no failure path of its own.
 */
static int
tl_state (void * self)
{
    struct tls_sess * sess = self;
    return sess->state;
}

/**
 * @brief Return SSL_get_version()'s static string: the negotiated name after
 * the handshake, or the method's version name before it.
 */
static const char *
tl_version (void * self)
{
    struct tls_sess * sess = self;
    return SSL_get_version(sess->ssl);
}

/**
 * @brief Call SSL_write() once while the session is open, passing n as an int.
 * A pending handshake returns 0 and a failed session returns -1; a fatal write
 * error does not change the state field.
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
 * @brief Call SSL_read() once while the session is open.
 * WANT_READ and WANT_WRITE read as 0 for now; every other failure, including a
 * closed peer, is -1. A fatal read error does not change the state field.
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
 * @brief Return the session-owned DER captured by tl_handshake() and write its
 * size to len (0 and NULL until a certificate is captured).
 */
static const uint8_t *
tl_peer_der (void * self, size_t * len)
{
    struct tls_sess * sess = self;
    *len                   = sess->peer_len;
    return sess->peer_der;
}

/**
 * @brief Call SSL_export_keying_material() with use_context = 0, so ctx is
 * accepted for the interface but never mixed in.
 * The relay binding uses the label "EXPORTER FOR TOR TLS CLIENT BINDING
 * AUTH0003".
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
 * @brief Free the SSL handle and its BIOs, the captured peer DER, and the
 * wrapper.
 * The underlying socket and borrowed context are not closed or freed here.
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
