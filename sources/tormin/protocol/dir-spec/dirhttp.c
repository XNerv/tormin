/* tormin - directory transport: minimal HTTP/1.0 GET on dir ports and
 * HTTPS GET on ORPorts (fallback dirs), with directory overrides.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/dir-spec/standards-compliance.md
 *   docs/torspec/spec/dir-spec/general-use-http-urls.md
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "dirhttp.h"
#include "../common/net.h"
#include "../tor-spec/tls.h"
#include "../common/proto.h"

/* sentinel: body length unknown, read until the connection closes */
#define HTTP_READ_UNTIL_EOF 0x7FFFFFFF

static const tm_dir * g_ovr;
static int            g_novr;
void
tm_dir_set_overrides (const tm_dir * dirs, int n)
{
    g_ovr  = dirs;
    g_novr = n;
}
const tm_dir *
tm_dir_get_overrides (int * n)
{
    *n = g_novr;
    return g_ovr;
}

/* memmem for byte buffers (C99 has no memmem): returns the first
 * occurrence of the nl-byte needle in the hl-byte hay, or NULL.
 * needle in: bytes to find (may contain NUL) */
static const uint8_t *
dh_memmem (const uint8_t * hay, size_t hl, const char * needle, size_t nl)
{
    if (nl > hl)
        return NULL;
    for (size_t i = 0; i + nl <= hl; i++)
        if (hay[i] == (uint8_t) needle[0] && !memcmp(hay + i, needle, nl))
            return hay + i;
    return NULL;
}

/* parse headers once the blank line shows up; 0 = done or not yet,
 * -1 = malformed (fail closed: a junk status line or Content-Length aborts
 * the fetch instead of guessing a length) */
static int
http_headers (tm_buf * raw, size_t * hdr_end, int * content_len, int * st,
              int * header_done, int assume_close_delimited)
{
    if (*header_done)
        return 0;
    const uint8_t * sep = dh_memmem(raw->bytes, raw->len, "\r\n\r\n", 4);
    if (!sep)
        return 0;
    *hdr_end       = (size_t) (sep - raw->bytes) + 4;
    char * headers = tm_calloc(*hdr_end + 1);
    if (!headers)
        return -1;
    memcpy(headers, raw->bytes, *hdr_end);
    char proto[16] = {0};
    *header_done   = 1;
    if (sscanf(headers, "HTTP/%15s %d", proto, st) != 2 || *st < 100 ||
        *st > 999)
    {
        free(headers);
        return -1; /* status line is not "<proto> <3-digit code>" */
    }
    char * cl = strstr(headers, "\r\nContent-Length:");
    if (cl)
    {
        const char * vs = cl + sizeof "\r\nContent-Length:" - 1;
        uint64_t     value;
        if (tm_parse_num(vs, strcspn(vs, "\r\n"), 0, DIR_BODY_MAX, &value))
        {
            free(headers);
            return -1; /* junk or oversized body promise: read nothing */
        }
        *content_len = (int) value;
    }
    char * cc = strstr(headers, "\r\nConnection:");
    if (cc && strstr(cc, "close"))
        *content_len = HTTP_READ_UNTIL_EOF;
    if (*content_len < 0 &&
        (assume_close_delimited || !strncmp(proto, "1.0", 3)))
        *content_len = HTTP_READ_UNTIL_EOF; /* HTTP/1.0 w/o CL: read to EOF */
    free(headers);
    return 0;
}

int
tm_http_get (const char * ip, uint16_t port, const char * path, tm_buf * body,
             int * status, int timeout_ms)
{
    tm_conn conn;
    memset(&conn, 0, sizeof conn);
    if (tm_conn_connect_nb(&conn, ip, port) < 0)
        return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&conn) == 0)
    {
        if (tm_mono_ms() - t0 > timeout_ms)
        {
            tm_sock_close(conn.fd);
            return -1;
        }
        tm_sock_pending_data(conn.fd, 20);
    }
    if (tm_conn_connect_poll(&conn) < 0)
    {
        tm_sock_close(conn.fd);
        return -1;
    }

    char req[HTTP_REQ_BUF]; /* batched microdesc URLs (64x43 b64 chars) beat
                             * 512 */
    /* Tor dirports are minimal: GET + Host
     * docs/torspec/spec/dir-spec/standards-compliance.md (HTTP/1.0, GET);
     * URLs: docs/torspec/spec/dir-spec/general-use-http-urls.md */
    int rl = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s:%u\r\n\r\n",
                      path, ip, port);
    int64_t deadline = tm_mono_ms() + timeout_ms;
    int     sent     = 0;
    while (sent < rl)
    {
        if (tm_mono_ms() > deadline)
        {
            tm_sock_close(conn.fd);
            return -1;
        }
        int n = tm_send_nb(conn.fd, req + sent, rl - sent);
        if (n > 0)
            sent += n;
        else if (n < 0)
        {
            tm_sock_close(conn.fd);
            return -1;
        }
        else
            tm_sock_pending_data(conn.fd, 10); /* short spin; deadline rules */
    }

    tm_buf raw;
    tm_buf_init(&raw);
    int    header_done = 0;
    size_t hdr_end     = 0;
    int    content_len = -1;
    int    st          = 0;
    int    eof         = 0;
    for (;;)
    {
        if (tm_mono_ms() > deadline)
        {
            tm_buf_free(&raw);
            tm_sock_close(conn.fd);
            return -1;
        }
        int rdy = tm_sock_pending_data(conn.fd, 50);
        if (rdy < 0)
            break;
        if (rdy == 0)
        {
            if (!header_done)
                continue;
            if (content_len >= 0 && content_len != HTTP_READ_UNTIL_EOF &&
                (int) (raw.len - hdr_end) >= content_len)
                break;
            if (eof)
                break;
            continue;
        }
        uint8_t tmp[16384];
        int     n = tm_recv_nb(conn.fd, tmp, sizeof tmp);
        if (n == 0)
            continue; /* would-block */
        if (n == -2)
        { /* orderly EOF */
            eof = 1;
            if (!header_done)
                break;
        }
        else if (n < 0)
            break;
        else
            tm_buf_put(&raw, tmp, (size_t) n);
        if (http_headers(&raw, &hdr_end, &content_len, &st, &header_done, 0))
        {
            tm_buf_free(&raw);
            tm_sock_close(conn.fd);
            return -1;
        }
        if (header_done &&
            (eof || (content_len != HTTP_READ_UNTIL_EOF && content_len >= 0 &&
                     (int) (raw.len - hdr_end) >= content_len)))
            break;
    }
    tm_sock_close(conn.fd);
    if (!header_done)
    {
        tm_buf_free(&raw);
        return -1;
    }
    if (status)
        *status = st;
    if (body && raw.len > hdr_end)
        tm_buf_put(body, raw.bytes + hdr_end, raw.len - hdr_end);
    tm_buf_free(&raw);
    if (st < 200 || st >= 300)
        return st;
    return 0;
}

/* plain HTTPS for mirrored fallbacks (ORPort speaks TLS+HTTP).
   No chain verification: integrity comes from signed documents.
   Fallback list (orport): docs/torspec/spec/dir-list-spec.md */
int
tm_https_get (const char * ip, uint16_t port, const char * path, tm_buf * body,
              int * status, int timeout_ms)
{
    tm_conn conn;
    memset(&conn, 0, sizeof conn);
    if (tm_conn_connect_nb(&conn, ip, port) < 0)
        return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&conn) == 0)
    {
        if (tm_mono_ms() - t0 > timeout_ms)
        {
            tm_sock_close(conn.fd);
            return -1;
        }
        tm_sock_pending_data(conn.fd, 20);
    }
    if (tm_conn_connect_poll(&conn) < 0)
    {
        tm_sock_close(conn.fd);
        return -1;
    }
    tm_tlsctx * ctx      = tm_tls_client_ctx();
    tm_tls *    tls      = tm_tls_new(ctx, conn.fd, 0, NULL);
    int64_t     deadline = tm_mono_ms() + timeout_ms;
    int         hs;
    while ((hs = tm_tls_handshake(tls)) == TM_TLS_AGAIN)
    {
        if (tm_mono_ms() > deadline)
        {
            tm_tls_free(tls);
            tm_tlsctx_free(ctx);
            tm_sock_close(conn.fd);
            return -1;
        }
        tm_sock_pending_data(conn.fd, 20);
    }
    if (hs != TM_TLS_OK)
    {
        tm_tls_free(tls);
        tm_tlsctx_free(ctx);
        tm_sock_close(conn.fd);
        return -1;
    }
    char req[HTTP_REQ_BUF];
    int  rl =
        snprintf(req, sizeof req,
                 "GET %s HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
                 path, ip, port);
    int sent = 0;
    while (sent < rl)
    {
        int written = tm_tls_write(tls, req + sent, (size_t) (rl - sent));
        if (written > 0)
            sent += written;
        else if (written == TM_TLS_AGAIN)
            tm_sock_pending_data(conn.fd, 20);
        else
            break;
        if (tm_mono_ms() > deadline)
        {
            tm_tls_free(tls);
            tm_tlsctx_free(ctx);
            tm_sock_close(conn.fd);
            return -1;
        }
    }
    tm_buf raw;
    tm_buf_init(&raw);
    int    header_done = 0;
    size_t hdr_end     = 0;
    int    content_len = -1;
    int    st          = 0;
    int    eof         = 0;
    for (;;)
    {
        if (tm_mono_ms() > deadline)
            break;
        int rc = tm_tls_read(tls, &raw);
        if (rc == TM_TLS_AGAIN)
        {
            tm_sock_pending_data(conn.fd, 20);
            continue;
        }
        if (rc < 0)
            eof = 1;
        if (http_headers(&raw, &hdr_end, &content_len, &st, &header_done, 1))
        {
            tm_tls_free(tls);
            tm_tlsctx_free(ctx);
            tm_sock_close(conn.fd);
            return -1;
        }
        if (header_done && (eof || (content_len != HTTP_READ_UNTIL_EOF &&
                                    (int) (raw.len - hdr_end) >= content_len)))
            break;
    }
    tm_tls_free(tls);
    tm_tlsctx_free(ctx);
    tm_sock_close(conn.fd);
    if (!header_done)
    {
        tm_buf_free(&raw);
        return -1;
    }
    if (status)
        *status = st;
    if (body && raw.len > hdr_end)
        tm_buf_put(body, raw.bytes + hdr_end, raw.len - hdr_end);
    tm_buf_free(&raw);
    if (st < 200 || st >= 300)
        return st;
    return 0;
}
