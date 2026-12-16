/* tormin reference TLS backend: OpenSSL ssl library.
 * Implements tormin_tls (include/tormin/tormin.h section 2). Relay identity is
 * proven in-protocol by CERTS/AUTH cells, never by the TLS chain
 * (docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells), so
 * SSL_VERIFY_NONE is spec-correct here. */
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

static int
tl_state (void * self)
{
    struct tls_sess * sess = self;
    return sess->state;
}

static const char *
tl_version (void * self)
{
    struct tls_sess * sess = self;
    return SSL_get_version(sess->ssl);
}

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

static const uint8_t *
tl_peer_der (void * self, size_t * len)
{
    struct tls_sess * sess = self;
    *len                   = sess->peer_len;
    return sess->peer_der;
}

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
