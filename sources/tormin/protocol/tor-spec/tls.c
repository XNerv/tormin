/* tormin — TLS session seam.
 * Pure dispatch to the tls interface (include/tormin/tormin.h section 2,
 * ADR-013): the channel state machine, in-protocol handshake sequencing and
 * wire tracing are protocol (tor-spec/negotiating-channels.md) and live in
 * channel.c / here; every SSL_* call belongs to a backend
 * (sources/tormin-cli/backends/tls/openssl.c is the reference). */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tls.h"
#include "../common/util.h"
#include "../common/ifaces.h"

#define TL() (tm_if && tm_if->tls ? tm_if->tls : NULL)

struct tm_tlsctx
{
    void * c;
};
struct tm_tls
{
    void *  s;
    tm_sock fd;
};

tm_tlsctx *
tm_tls_client_ctx (void)
{
    const tormin_tls * t = TL();
    tm_tlsctx *        x;
    if (!t)
        return NULL;
    x = tm_calloc(sizeof *x);
    if (!x)
        return NULL;
    x->c = t->ctx_client();
    if (!x->c)
    {
        free(x);
        return NULL;
    }
    return x;
}

tm_tlsctx *
tm_tls_server_ctx_selfsigned (uint8_t ** cert_der_out, size_t * len_out)
{
    const tormin_tls * t = TL();
    tm_tlsctx *        x;
    if (!t)
        return NULL;
    x = tm_calloc(sizeof *x);
    if (!x)
        return NULL;
    x->c = t->ctx_server_selfsigned(cert_der_out, len_out);
    if (!x->c)
    {
        free(x);
        return NULL;
    }
    return x;
}

void
tm_tlsctx_free (tm_tlsctx * x)
{
    const tormin_tls * t = TL();
    if (!x)
        return;
    if (t)
        t->ctx_free(x->c);
    free(x);
}

tm_tls *
tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server, const char * sni)
{
    const tormin_tls * t = TL();
    tm_tls *           s;
    if (!t || !ctx)
        return NULL;
    s = tm_calloc(sizeof *s);
    if (!s)
        return NULL;
    s->s = t->session(ctx->c, (tormin_handle) fd, is_server, sni);
    if (!s->s)
    {
        free(s);
        return NULL;
    }
    s->fd = fd;
    return s;
}

int
tm_tls_handshake (tm_tls * t)
{
    const tormin_tls * tl = TL();
    if (!tl)
        return TM_TLS_ERR;
    return tl->handshake(t->s); /* 0 ok, 1 again, -1 err — same coding */
}

int
tm_tls_state (tm_tls * t)
{
    const tormin_tls * tl = TL();
    return tl ? tl->state(t->s) : -1;
}
tm_sock
tm_tls_fd (tm_tls * t)
{
    return t->fd;
}
const char *
tm_tls_version (tm_tls * t)
{
    const tormin_tls * tl = TL();
    return tl ? tl->version(t->s) : NULL;
}

int
tm_tls_write (tm_tls * t, const void * p, size_t n)
{
    const tormin_tls * tl = TL();
    int                w;
    if (!tl)
        return TM_TLS_ERR;
    w = tl->write(t->s, p, n); /* >0 bytes, 0 again, -1 err */
    if (w > 0 && (tm_trace & TM_TRACE_WIRE))
        tm_log(TM_LOG_D, "wire out %d bytes", w);
    if (w == 0)
        return TM_TLS_AGAIN;
    if (w < 0 && (tm_trace & TM_TRACE_WIRE))
        tm_log(TM_LOG_D, "wire write err=%d", w);
    return w;
}

int
tm_tls_read (tm_tls * t, tm_buf * out)
{
    const tormin_tls * tl = TL();
    uint8_t            tmp[8192];
    if (!tl)
        return TM_TLS_ERR;
    for (;;)
    {
        int r = tl->read(t->s, tmp, sizeof tmp);
        if (r > 0)
        {
            if (tm_trace & TM_TRACE_WIRE)
                tm_log(TM_LOG_D, "wire in %d bytes", r);
            if (tm_buf_put(out, tmp, (size_t) r))
                return -1;
            if ((size_t) r < sizeof tmp)
                return r;
            continue; /* drain more */
        }
        if (r == 0)
            return TM_TLS_AGAIN;
        return TM_TLS_ERR;
    }
}

const uint8_t *
tm_tls_peer_cert_der (tm_tls * t, size_t * len)
{
    const tormin_tls * tl = TL();
    if (!tl)
    {
        *len = 0;
        return NULL;
    }
    return tl->peer_der(t->s, len);
}

int
tm_tls_exporter (tm_tls * t, const char * label, const uint8_t * ctx,
                 size_t clen, size_t want, uint8_t * out)
{
    const tormin_tls * tl = TL();
    return tl ? tl->exporter(t->s, label, ctx, clen, want, out) : -1;
}

void
tm_tls_free (tm_tls * t)
{
    const tormin_tls * tl = TL();
    if (!t)
        return;
    if (tl)
        tl->free(t->s);
    free(t);
}
