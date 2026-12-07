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
    SSL_CTX * c;
};
struct tls_sess
{
    SSL *     s;
    int       is_server;
    int       st; /* 1 handshake, 0 open, -1 err */
    uint8_t * peer_der;
    size_t    peer_len;
};

static SSL_CTX *
base_ctx (int server)
{
    SSL_CTX * c =
        SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!c)
        return NULL;
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_options(c, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                               SSL_OP_NO_TICKET);
    SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE |
                            SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return c;
}

static void *
tl_ctx_client (void)
{
    struct tls_ctx * x = calloc(1, sizeof *x);
    if (!x)
        return NULL;
    x->c = base_ctx(0);
    if (!x->c)
    {
        free(x);
        return NULL;
    }
    SSL_CTX_set_verify(x->c, SSL_VERIFY_NONE, NULL); /* validated in-protocol */
    return x;
}

static void *
tl_ctx_server_selfsigned (uint8_t ** der_out, size_t * len_out)
{
    EVP_PKEY *     pk = NULL;
    EVP_PKEY_CTX * kc = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kc)
        return NULL;
    if (EVP_PKEY_keygen_init(kc) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kc, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(kc, &pk) <= 0)
    {
        EVP_PKEY_CTX_free(kc);
        return NULL;
    }
    EVP_PKEY_CTX_free(kc);

    X509 * x = X509_new();
    if (!x)
    {
        EVP_PKEY_free(pk);
        return NULL;
    }
    X509_set_version(x, 2); /* encodes as X.509 v3 */
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60 * 24 * 365); /* 1 year */
    X509_set_pubkey(x, pk);
    X509_NAME * nm = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
                               (const unsigned char *) "tormin-mock", -1, -1,
                               0);
    X509_set_issuer_name(x, nm);
    if (!X509_sign(x, pk, EVP_sha256()))
    {
        X509_free(x);
        EVP_PKEY_free(pk);
        return NULL;
    }

    struct tls_ctx * ctx = calloc(1, sizeof *ctx);
    if (!ctx)
    {
        X509_free(x);
        EVP_PKEY_free(pk);
        return NULL;
    }
    ctx->c = base_ctx(1);
    if (!ctx->c || SSL_CTX_use_certificate(ctx->c, x) != 1 ||
        SSL_CTX_use_PrivateKey(ctx->c, pk) != 1)
    {
        X509_free(x);
        EVP_PKEY_free(pk);
        SSL_CTX_free(ctx->c);
        free(ctx);
        return NULL;
    }
    if (der_out)
    {
        unsigned char * d = NULL;
        int             l = i2d_X509(x, &d);
        if (l > 0)
        {
            *der_out = d;
            *len_out = (size_t) l;
        }
    }
    X509_free(x);
    EVP_PKEY_free(pk);
    return ctx;
}

static void
tl_ctx_free (void * c)
{
    struct tls_ctx * x = c;
    if (!x)
        return;
    if (x->c)
        SSL_CTX_free(x->c);
    free(x);
}

static void *
tl_session (void * ctx, tormin_handle sock, int is_server, const char * sni)
{
    struct tls_sess * t = calloc(1, sizeof *t);
    if (!t)
        return NULL;
    t->s         = SSL_new(((struct tls_ctx *) ctx)->c);
    t->is_server = is_server;
    t->st        = 1;
    SSL_set_fd(t->s,
               (int) (uintptr_t) sock); /* same handle space as transport */
    if (is_server)
        SSL_set_accept_state(t->s);
    else
    {
        SSL_set_connect_state(t->s);
        if (sni && *sni)
            SSL_set_tlsext_host_name(t->s, sni);
    }
    return t;
}

static int
tl_handshake (void * v)
{
    struct tls_sess * t = v;
    if (t->st == 0)
        return 0;
    if (t->st < 0)
        return -1;
    ERR_clear_error();
    int r = t->is_server ? SSL_accept(t->s) : SSL_connect(t->s);
    if (r == 1)
    {
        t->st     = 0;
        X509 * pe = SSL_get_peer_certificate(t->s);
        if (pe)
        {
            unsigned char * d = NULL;
            int             l = i2d_X509(pe, &d);
            if (l > 0)
            {
                t->peer_der = d;
                t->peer_len = (size_t) l;
            }
            X509_free(pe);
        }
        return 0;
    }
    int e = SSL_get_error(t->s, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
        return 1;
    t->st = -1;
    return -1;
}

static int
tl_state (void * v)
{
    struct tls_sess * t = v;
    return t->st;
}

static const char *
tl_version (void * v)
{
    struct tls_sess * t = v;
    return SSL_get_version(t->s);
}

static int
tl_write (void * v, const void * p, size_t n)
{
    struct tls_sess * t = v;
    if (t->st != 0)
        return t->st < 0 ? -1 : 0;
    ERR_clear_error();
    int w = SSL_write(t->s, p, (int) n);
    if (w > 0)
        return w;
    return SSL_get_error(t->s, w) == SSL_ERROR_WANT_WRITE ||
                   SSL_get_error(t->s, w) == SSL_ERROR_WANT_READ
               ? 0
               : -1;
}

static int
tl_read (void * v, void * buf, int cap)
{
    struct tls_sess * t = v;
    if (t->st != 0)
        return t->st < 0 ? -1 : 0;
    ERR_clear_error();
    int r = SSL_read(t->s, buf, cap);
    if (r > 0)
        return r;
    int e = SSL_get_error(t->s, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
        return 0;
    return -1;
}

static const uint8_t *
tl_peer_der (void * v, size_t * len)
{
    struct tls_sess * t = v;
    *len                = t->peer_len;
    return t->peer_der;
}

static int
tl_exporter (void * v, const char * label, const uint8_t * ctx, size_t clen,
             size_t want, uint8_t * out)
{
    struct tls_sess * t = v;
    ERR_clear_error();
    int r = SSL_export_keying_material(t->s, out, want, label, strlen(label),
                                       ctx, clen, 0);
    return r == 1 ? 0 : -1;
}

static void
tl_free (void * v)
{
    struct tls_sess * t = v;
    if (!t)
        return;
    if (t->s)
        SSL_free(t->s); /* frees the internal BIOs too */
    if (t->peer_der)
        OPENSSL_free(t->peer_der); /* i2d_X509: OpenSSL heap */
    free(t);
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
