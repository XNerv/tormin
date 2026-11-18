#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tormin/tls.h"
#include "tormin/util.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

struct tm_tlsctx {
    SSL_CTX *c;
};
struct tm_tls {
    SSL *s;
    tm_sock fd;
    int is_server;
    int st; /* 1 handshake, 0 open, -1 err */
    uint8_t *peer_der;
    size_t peer_len;
};

static SSL_CTX *base_ctx(int server) {
    SSL_CTX *c = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!c) return NULL;
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_options(c, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
    SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return c;
}

tm_tlsctx *tm_tls_client_ctx(void) {
    tm_tlsctx *x = tm_calloc(sizeof *x);
    if (!x) return NULL;
    x->c = base_ctx(0);
    if (!x->c) {
        free(x);
        return NULL;
    }
    /* relay identity is proven by CERTS cells, not the TLS chain:
       docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells */
    SSL_CTX_set_verify(x->c, SSL_VERIFY_NONE, NULL); /* validated in-protocol */
    return x;
}

tm_tlsctx *tm_tls_server_ctx_selfsigned(uint8_t **cert_der_out, size_t *len_out) {
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kc) return NULL;
    if (EVP_PKEY_keygen_init(kc) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kc, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(kc, &pk) <= 0) {
        EVP_PKEY_CTX_free(kc);
        return NULL;
    }
    EVP_PKEY_CTX_free(kc);

    X509 *x = X509_new();
    if (!x) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    X509_set_version(x, 2); /* encodes as X.509 v3 */
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60 * 24 * 365); /* 1 year */
    X509_set_pubkey(x, pk);
    X509_NAME *nm = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)"tormin-mock", -1,
                               -1, 0);
    X509_set_issuer_name(x, nm);
    if (!X509_sign(x, pk, EVP_sha256())) {
        X509_free(x);
        EVP_PKEY_free(pk);
        return NULL;
    }

    tm_tlsctx *ctx = tm_calloc(sizeof *ctx);
    if (!ctx) {
        X509_free(x);
        EVP_PKEY_free(pk);
        return NULL;
    }
    ctx->c = base_ctx(1);
    if (!ctx->c || SSL_CTX_use_certificate(ctx->c, x) != 1 ||
        SSL_CTX_use_PrivateKey(ctx->c, pk) != 1) {
        X509_free(x);
        EVP_PKEY_free(pk);
        SSL_CTX_free(ctx->c);
        free(ctx);
        return NULL;
    }
    if (cert_der_out) {
        unsigned char *d = NULL;
        int l = i2d_X509(x, &d);
        if (l > 0) {
            *cert_der_out = d;
            *len_out = (size_t)l;
        }
    }
    X509_free(x);
    EVP_PKEY_free(pk);
    return ctx;
}

void tm_tlsctx_free(tm_tlsctx *x) {
    if (!x) return;
    if (x->c) SSL_CTX_free(x->c);
    free(x);
}

tm_tls *tm_tls_new(tm_tlsctx *ctx, tm_sock fd, int is_server, const char *sni) {
    tm_tls *t = tm_calloc(sizeof *t);
    if (!t) return NULL;
    t->s = SSL_new(ctx->c);
    t->fd = fd;
    t->is_server = is_server;
    t->st = 1;
    SSL_set_fd(t->s, (int)fd);
    if (is_server)
        SSL_set_accept_state(t->s);
    else {
        SSL_set_connect_state(t->s);
        if (sni && *sni) SSL_set_tlsext_host_name(t->s, sni);
    }
    return t;
}

int tm_tls_handshake(tm_tls *t) {
    if (t->st == 0) return TM_TLS_OK;
    if (t->st < 0) return TM_TLS_ERR;
    ERR_clear_error();
    int r = t->is_server ? SSL_accept(t->s) : SSL_connect(t->s);
    if (r == 1) {
        t->st = 0;
        /* capture the peer DER */
        X509 *pe = SSL_get_peer_certificate(t->s);
        if (pe) {
            unsigned char *d = NULL;
            int l = i2d_X509(pe, &d);
            if (l > 0) {
                t->peer_der = d;
                t->peer_len = (size_t)l;
            }
            X509_free(pe);
        }
        return TM_TLS_OK;
    }
    int e = SSL_get_error(t->s, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return TM_TLS_AGAIN;
    t->st = -1;
    return TM_TLS_ERR;
}

int tm_tls_state(tm_tls *t) {
    return t->st;
}
tm_sock tm_tls_fd(tm_tls *t) {
    return t->fd;
}
const char *tm_tls_version(tm_tls *t) {
    return SSL_get_version(t->s);
}

int tm_tls_write(tm_tls *t, const void *p, size_t n) {
    if (t->st != 0) return t->st < 0 ? TM_TLS_ERR : TM_TLS_AGAIN;
    ERR_clear_error();
    int w = SSL_write(t->s, p, (int)n);
    if (w > 0) {
        if (tm_trace & TM_TRACE_WIRE) tm_log(TM_LOG_D, "wire out %d bytes", w);
        return w;
    }
    int e = SSL_get_error(t->s, w);
    if (tm_trace & TM_TRACE_WIRE) tm_log(TM_LOG_D, "wire write err=%d", e);
    if (e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_WANT_READ) return TM_TLS_AGAIN;
    if (e == SSL_ERROR_ZERO_RETURN || w <= 0) return TM_TLS_ERR;
    return TM_TLS_ERR;
}

int tm_tls_read(tm_tls *t, tm_buf *out) {
    if (t->st != 0) return t->st < 0 ? TM_TLS_ERR : TM_TLS_AGAIN;
    uint8_t tmp[8192];
    for (;;) {
        ERR_clear_error();
        int r = SSL_read(t->s, tmp, sizeof tmp);
        if (r > 0) {
            if (tm_trace & TM_TRACE_WIRE) tm_log(TM_LOG_D, "wire in %d bytes", r);
            if (tm_buf_put(out, tmp, (size_t)r)) return -1;
            if ((size_t)r < sizeof tmp) return r;
            continue; /* drain more */
        }
        int e = SSL_get_error(t->s, r);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return TM_TLS_AGAIN;
        return TM_TLS_ERR;
    }
}

const uint8_t *tm_tls_peer_cert_der(tm_tls *t, size_t *len) {
    *len = t->peer_len;
    return t->peer_der;
}

int tm_tls_exporter(tm_tls *t, const char *label, const uint8_t *ctx, size_t clen, size_t want,
                    uint8_t *out) {
    ERR_clear_error();
    int r = SSL_export_keying_material(t->s, out, want, label, strlen(label), ctx, clen, 0);
    return r == 1 ? 0 : -1;
}

void tm_tls_free(tm_tls *t) {
    if (!t) return;
    if (t->s) SSL_free(t->s);                   /* frees the internal BIOs too */
    if (t->peer_der) OPENSSL_free(t->peer_der); /* i2d_X509: OpenSSL heap */
    free(t);
}
