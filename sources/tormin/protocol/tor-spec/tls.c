/**
 * @file
 * @brief TLS session seam: pure dispatch to the embedder's tls backend table.
 * No SSL_* call happens here (ADR-013): each entry point routes to the
 * registered tormin_tls table (include/tormin/tormin.h section 2), remaps the
 * backend's 0-would-block to TM_TLS_AGAIN and adds the wire trace. In-protocol
 * handshake sequencing and channel state are protocol and live in channel.c
 * (docs/torspec/spec/tor-spec/negotiating-channels.md); the OpenSSL reference
 * lives in sources/tormin-cli/backends/tls/openssl.c. With no tls backend
 * registered every dispatcher fails closed: NULL for handles, TM_TLS_ERR for
 * calls.
 * @par Spec
 * docs/torspec/spec/tor-spec/negotiating-channels.md */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tls.h"
#include "../common/util.h"
#include "../common/ifaces.h"

/** @brief Decide whether the tls backend is usable: its table when both the
 * interface table and the tls slot are present, else NULL - and every
 * dispatcher in this file then fails closed. */
#define TLS_DISPATCH() (tm_if && tm_if->tls ? tm_if->tls : NULL)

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
    const tormin_tls * disp = TLS_DISPATCH();
    tm_tlsctx *        ctx;
    if (!disp)
        return NULL;
    ctx = tm_calloc(sizeof *ctx);
    if (!ctx)
        return NULL;
    ctx->ctx = disp->ctx_client();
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
    const tormin_tls * disp = TLS_DISPATCH();
    tm_tlsctx *        ctx;
    if (!disp)
        return NULL;
    ctx = tm_calloc(sizeof *ctx);
    if (!ctx)
        return NULL;
    ctx->ctx = disp->ctx_server_selfsigned(cert_der_out, len_out);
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
    const tormin_tls * disp = TLS_DISPATCH();
    if (!ctx)
        return;
    if (disp)
        disp->ctx_free(ctx->ctx);
    free(ctx);
}

tm_tls *
tm_tls_new (tm_tlsctx * ctx, tm_sock fd, int is_server, const char * sni)
{
    const tormin_tls * disp = TLS_DISPATCH();
    tm_tls *           tls;
    if (!disp || !ctx)
        return NULL;
    tls = tm_calloc(sizeof *tls);
    if (!tls)
        return NULL;
    tls->session = disp->session(ctx->ctx, (tormin_handle) fd, is_server, sni);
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
    const tormin_tls * disp = TLS_DISPATCH();
    if (!disp)
        return TM_TLS_ERR;
    /* 0 ok, 1 again, -1 err — same coding */
    return disp->handshake(tls->session);
}

int
tm_tls_state (tm_tls * tls)
{
    const tormin_tls * disp = TLS_DISPATCH();
    return disp ? disp->state(tls->session) : -1;
}
tm_sock
tm_tls_fd (tm_tls * tls)
{
    return tls->fd;
}

int
tm_tls_write (tm_tls * tls, const void * src, size_t n)
{
    const tormin_tls * disp = TLS_DISPATCH();
    int                written;
    if (!disp)
        return TM_TLS_ERR;
    written = disp->write(tls->session, src, n); /* >0 bytes, 0 again, -1 err */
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
    const tormin_tls * disp = TLS_DISPATCH();
    uint8_t            chunk[8192];
    if (!disp)
        return TM_TLS_ERR;
    for (;;)
    {
        int rc = disp->read(tls->session, chunk, sizeof chunk);
        if (rc > 0)
        {
            if (tm_trace & TM_TRACE_WIRE)
                tm_log(TM_LOG_D, "wire in %d bytes", rc);
            if (tm_buf_put(out, chunk, (size_t) rc))
                return -1;
            if ((size_t) rc < sizeof chunk)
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
    const tormin_tls * disp = TLS_DISPATCH();
    if (!disp)
    {
        *len = 0;
        return NULL;
    }
    return disp->peer_der(tls->session, len);
}

int
tm_tls_exporter (tm_tls * tls, const char * label, const uint8_t * ctx,
                 size_t clen, size_t want, uint8_t * out)
{
    const tormin_tls * disp = TLS_DISPATCH();
    return disp ? disp->exporter(tls->session, label, ctx, clen, want, out)
                : -1;
}

void
tm_tls_free (tm_tls * tls)
{
    const tormin_tls * disp = TLS_DISPATCH();
    if (!tls)
        return;
    if (disp)
        disp->free(tls->session);
    free(tls);
}
