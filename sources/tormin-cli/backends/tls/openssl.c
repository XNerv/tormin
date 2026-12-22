/**
 * @file
 * @brief tormin reference TLS backend: the tormin_tls table over the OpenSSL
 * ssl library.
 * Implements the backend interface declared at include/tormin/tormin.h:728.
 * Relay identity is proven in-protocol by the CERTS/AUTH cells, never by the
 * TLS chain (docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells),
 * so SSL_VERIFY_NONE on the client is spec-correct here and not a hole: a
 * caller that expects chain validation from this file will not get it, and must
 * not ask for it.
 * What to know before reading a prototype: a session is born in state 1,
 * tl_handshake is called until it reports 0, and both tl_read and tl_write
 * refuse to touch a session that is not open - 0 from them means "the socket
 * must move first", never "the transfer is over".
 * @par Invariants
 * - No file-scope mutable state: the only file-scope object is the const
 *   dispatch table at sources/tormin-cli/backends/tls/openssl.c:277, filled
 *   once at load and read-only afterwards.
 * - Session state is the tls_sess.state field: tl_session writes 1 at birth,
 *   tl_handshake writes 0 on completion and -1 on any failure, and tl_read,
 *   tl_write and tl_state only read it. Once -1, nothing recovers the session.
 * - tls_sess.peer_der stays NULL until a handshake completes and exports the
 *   certificate; tl_peer_der may be read before then and reports NULL, and
 *   tl_free releases the buffer with OPENSSL_free because i2d_X509 allocated
 *   it on the OpenSSL heap. */
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>

struct tls_ctx
{
    SSL_CTX * ctx;
};
struct tls_sess
{
    SSL *     ssl;
    int       is_server;
    int       state; /* 1 handshake, 0 open, -1 err */
    uint8_t * peer_der;
    size_t    peer_len;
};

/** @brief Build the SSL_CTX both sides share: TLS 1.2 floor, no compression,
 * renegotiation or session tickets, partial writes allowed.
 * @param is_server 1 builds a server context, 0 a client one (in).
 * @return The context, or NULL when OpenSSL could not create it. */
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

/** @brief Make the reusable client context the TLS table hands out.
 * Shares base_ctx and turns certificate verification off: relay identity is
 * proven in-protocol by CERTS/AUTH cells, never by the chain, so an untrusted
 * peer certificate is the normal case here.
 * NULL when the wrapper or the underlying SSL_CTX cannot be made.
 * @return Non-NULL client context on success; NULL when the wrapper or the
 * underlying SSL_CTX cannot be made. */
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
                       NULL); /* validated in-protocol */
    return ctx;
}

/** @brief Make a server context on a fresh self-signed certificate and hand its
 * DER to the caller.
 * The key is a new P-256 pair, the certificate X.509 v3 with CN=tormin-mock,
 * self-signed with SHA-256 and valid for a year - it exists so a mock relay can
 * complete a handshake, and no peer is meant to trust it.
 * @param der_out Where to store the certificate (out: caller-owned, and
 * allocated on the OpenSSL heap by i2d_X509, so release it with
 * OPENSSL_free, not free; may be NULL, which skips the export
 * entirely).
 * @param len_out Where to store its size (out: written only when der_out is not
 * NULL and the export succeeded).
 * NULL when the key, the certificate or the context cannot be built; a
 * context that came back is usable even when der_out was NULL.
 * @return Non-NULL server context on success; NULL when the key, the
 * certificate or the context cannot be built. */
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

/** @brief Release a context made by tl_ctx_client or tl_ctx_server_selfsigned.
 * @param self The context (in; may be NULL, and is unusable afterwards). */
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

/** @brief Wrap an established transport handle as a TLS session, client or
 * server side.
 * @param ctx A context from ctx_client or ctx_server_selfsigned (in: kept by
 * the session and released with it).
 * @param sock The transport handle (in: taken as a descriptor straight into
 * SSL_set_fd).
 * @param is_server 1 waits for a client Hello, 0 sends one (in).
 * @param sni TLS SNI name (in: may be NULL or empty, which sends no extension;
 * ignored on the server side).
 * The session is born in state 1, so tl_handshake must run before any read
 * or write. NULL only when the session allocation failed: a failed SSL_new
 * is not detected here.
 * @return Non-NULL session handle on success; NULL only when the session
 * allocation failed; a failed SSL_new is not detected here. */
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

/** @brief Advance the handshake one step; call again while the session still
 * reports pending.
 * @param self The session (in/out: state advances, and the peer certificate is
 *             captured on completion).
 * @return 0 complete (and the peer DER captured when the peer sent a
 * certificate); 1 still pending, call again once the socket moves; -1
 * failed, or the session had already failed - state latches to -1 on every
 * failure path. */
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

/** @brief Read the session's handshake state without touching OpenSSL.
 * @param self The session (in).
 * @return 1 handshake pending, 0 open, -1 failed - whatever tl_handshake
 * last left, with no failure of its own. */
static int
tl_state (void * self)
{
    struct tls_sess * sess = self;
    return sess->state;
}

/** @brief Name of the TLS protocol in use, e.g. \"TLSv1.3\".
 * @param self The session (in).
 * @return The static string SSL_get_version() returns for this session: the
 * negotiated protocol name after a handshake completes, the method's version
 * name before one; never freed by the caller. */
static const char *
tl_version (void * self)
{
    struct tls_sess * sess = self;
    return SSL_get_version(sess->ssl);
}

/** @brief Encrypt src and hand as much of it to the socket as OpenSSL takes.
 * @param self The session (in/out: its state is consulted, and the pending
 *             bytes are OpenSSL's).
 * @param src Bytes to send (in: n of them).
 * @param n Count (in).
 * @return Bytes accepted, which may be fewer than n (offer the rest again);
 * 0 nothing was accepted for now (handshake pending, or OpenSSL wants the
 * socket to move); -1 a failed session or a fatal SSL_write error. */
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

/** @brief Decrypt whatever application data is already available into buf, at
 * most cap bytes.
 * @param self The session (in/out: its state is consulted; application data is
 *             consumed).
 * @param buf Destination (out: at most cap bytes).
 * @param cap Its size (in).
 * @return Bytes delivered (> 0); 0 nothing available now (handshake pending,
 * or the socket must move first); -1 any failure, including a closed peer -
 * this build reports no separate end-of-file code. */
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

/** @brief The peer certificate this session captured, still owned by the
 * session.
 * @param self The session (in).
 * @param len Its size (out: written unconditionally, 0 when there is no
 *            certificate).
 * @return The DER, valid until tl_free and never to be freed by the caller;
 * NULL when no peer certificate was captured. */
static const uint8_t *
tl_peer_der (void * self, size_t * len)
{
    struct tls_sess * sess = self;
    *len                   = sess->peer_len;
    return sess->peer_der;
}

/** @brief TLS keying-material exporter - the channel binding the CERTS/AUTH
 * handshake feeds.
 * @param self The session (in).
 * @param label Exporter label (in: NUL-terminated, "EXPORTER FOR TOR TLS CLIENT
 *              BINDING AUTH0003" for the relay binding).
 * @param ctx Context string (in: clen bytes, carried for the interface; OpenSSL
 *            sees useContext 0 and does not mix it in).
 * @param clen Its size (in).
 * @param want Bytes wanted (in).
 * @param out Destination (out: want bytes).
 * @return 0 material written; -1 the export failed, which includes calling
 * before the handshake completed. */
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

/** @brief Close and release a session: the SSL handle (which frees the BIOs
 * attached to the descriptor) and the captured peer certificate.
 * @param self The session (in; may be NULL, and is unusable afterwards). */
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

/** @brief The TLS bundle this backend publishes: every tormin_tls member
 * wired to the tl_ statics above, in declaration order. */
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
