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
    void * ctx;
};
struct tm_tls
{
    void *  session;
    tm_sock fd;
};

tm_tlsctx *
tm_tls_client_ctx (void)
{
    const tormin_tls * tl = TL();
    tm_tlsctx *        ctx;
    if (!tl)
        return NULL;
    ctx = tm_calloc(sizeof *ctx);
    if (!ctx)
        return NULL;
    ctx->ctx = tl->ctx_client();
    if (!ctx->ctx)
    {
        free(ctx);
        return NULL;
    }
    return ctx;
}

tm_tlsctx *
tm_tls_server_ctx_selfsigned (uint8_t ** cert_der_out, size_t * len_out)
{
    const tormin_tls * tl = TL();
    tm_tlsctx *        ctx;
    if (!tl)
        return NULL;
    ctx = tm_calloc(sizeof *ctx);
    if (!ctx)
        return NULL;
    ctx->ctx = tl->ctx_server_selfsigned(cert_der_out, len_out);
    if (!ctx->ctx)
    {
        free(ctx);
        return NULL;
    }
    return ctx;
}

void
tm_tlsctx_free (tm_tlsctx * ctx)
{
    const tormin_tls * tl = TL();
    if (!ctx)
        return;
    if (tl)
        tl->ctx_free(ctx->ctx);
    free(ctx);
}

tm_tls *
tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server, const char * sni)
{
    const tormin_tls * tl = TL();
    tm_tls *           tls;
    if (!tl || !ctx)
        return NULL;
    tls = tm_calloc(sizeof *tls);
    if (!tls)
        return NULL;
    tls->session = tl->session(ctx->ctx, (tormin_handle) fd, is_server, sni);
    if (!tls->session)
    {
        free(tls);
        return NULL;
    }
    tls->fd = fd;
    return tls;
}

int
tm_tls_handshake (tm_tls * tls)
{
    const tormin_tls * tl = TL();
    if (!tl)
        return TM_TLS_ERR;
    /* 0 ok, 1 again, -1 err — same coding */
    return tl->handshake(tls->session);
}

int
tm_tls_state (tm_tls * tls)
{
    const tormin_tls * tl = TL();
    return tl ? tl->state(tls->session) : -1;
}
tm_sock
tm_tls_fd (tm_tls * tls)
{
    return tls->fd;
}

int
tm_tls_write (tm_tls * tls, const void * src, size_t n)
{
    const tormin_tls * tl = TL();
    int                written;
    if (!tl)
        return TM_TLS_ERR;
    written = tl->write(tls->session, src, n); /* >0 bytes, 0 again, -1 err */
    if (written > 0 && (tm_trace & TM_TRACE_WIRE))
        tm_log(TM_LOG_D, "wire out %d bytes", written);
    if (written == 0)
        return TM_TLS_AGAIN;
    if (written < 0 && (tm_trace & TM_TRACE_WIRE))
        tm_log(TM_LOG_D, "wire write err=%d", written);
    return written;
}

int
tm_tls_read (tm_tls * tls, tm_buf * out)
{
    const tormin_tls * tl = TL();
    uint8_t            tmp[8192];
    if (!tl)
        return TM_TLS_ERR;
    for (;;)
    {
        int rc = tl->read(tls->session, tmp, sizeof tmp);
        if (rc > 0)
        {
            if (tm_trace & TM_TRACE_WIRE)
                tm_log(TM_LOG_D, "wire in %d bytes", rc);
            if (tm_buf_put(out, tmp, (size_t) rc))
                return -1;
            if ((size_t) rc < sizeof tmp)
                return rc;
            continue; /* drain more */
        }
        if (rc == 0)
            return TM_TLS_AGAIN;
        return TM_TLS_ERR;
    }
}

const uint8_t *
tm_tls_peer_cert_der (tm_tls * tls, size_t * len)
{
    const tormin_tls * tl = TL();
    if (!tl)
    {
        *len = 0;
        return NULL;
    }
    return tl->peer_der(tls->session, len);
}

int
tm_tls_exporter (tm_tls * tls, const char * label, const uint8_t * ctx,
                 size_t clen, size_t want, uint8_t * out)
{
    const tormin_tls * tl = TL();
    return tl ? tl->exporter(tls->session, label, ctx, clen, want, out) : -1;
}

void
tm_tls_free (tm_tls * tls)
{
    const tormin_tls * tl = TL();
    if (!tls)
        return;
    if (tl)
        tl->free(tls->session);
    free(tls);
}
