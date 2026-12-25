/**
 * @file
 * @brief Dispatch TLS session operations to the embedder's backend table.
 *
 * No SSL_* call happens here (ADR-013). Operations that need a backend route
 * through the registered tormin_tls table (include/tormin/tormin.h section 2);
 * tm_tls_write() and tm_tls_read() map a backend 0 result to TM_TLS_AGAIN and
 * emit wire traces when enabled. tm_tls_fd() only returns the saved socket
 * handle. Handshake sequencing and channel state live in
 * sources/tormin/protocol/tor-spec/channel.c; the OpenSSL reference
 * implementation lives in sources/tormin-cli/backends/tls/openssl.c.
 *
 * With no TLS backend registered, handle creation returns NULL and operations
 * requiring a backend fail with TM_TLS_ERR (the peer-certificate query returns
 * NULL and sets *len to 0). The free functions still release their wrapper
 * objects.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells: certificate
 *   exchange and relay authentication.
 * - docs/torspec/spec/tor-spec/negotiating-channels.md#Ed25519-SHA256-RFC5705:
 *   the TLS key exporter used for link authentication.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tls.h"
#include "../common/util.h"
#include "../common/ifaces.h"

/**
 * @brief Return the registered TLS backend table when both tm_if and
 * tm_if->tls are non-NULL; otherwise return NULL.
 *
 * Backend-dependent dispatchers fail closed on NULL; the free functions still
 * release their wrapper objects.
 */
#define TLS_DISPATCH() (tm_if && tm_if->tls ? tm_if->tls : NULL)

/**
 * @brief Wrapper owning one backend TLS context.
 */
struct tm_tlsctx
{
    /**
     * @brief Backend context created by ctx_client or ctx_server_selfsigned;
     * released through the registered backend by tm_tlsctx_free() when
     * available.
     */
    void * ctx;
};

/**
 * @brief Wrapper owning one backend session and its borrowed socket handle.
 */
struct tm_tls
{
    /**
     * @brief Backend session handle passed to the TLS callbacks; released
     * through the registered backend by tm_tls_free() when available.
     */
    void * session;

    /**
     * @brief Socket handle saved from tm_tls_new(); borrowed and not closed by
     * this module.
     */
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
    /* Backend handshake coding: 0 complete, 1 pending, -1 error. */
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
