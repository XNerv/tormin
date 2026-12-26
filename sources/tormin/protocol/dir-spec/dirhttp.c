/**
 * @file
 * @brief Directory transport: HTTP/1.0 (Hypertext Transfer Protocol version
 * 1.0) GET on directory ports, Transport Layer Security (TLS) plus HTTP GET
 * on fallback ORPort (onion router port) endpoints, and test overrides.
 *
 * Requests use HTTP/1.0 GET with Host (and Connection: close for HTTPS). The
 * TLS path performs no certificate-chain verification; document authenticity
 * is expected from signed directory documents, not from this transport.
 * @par Spec
 * - docs/torspec/spec/dir-spec/standards-compliance.md: HTTP/1.0 directory
 *   protocol.
 * - docs/torspec/spec/dir-list-spec.md: fallback directory entry format
 *   (TLS+HTTP is a local transport choice).
 *
 * @par Invariants
 * g_ovr and g_n_overrides form one pair, the installed test-directory set:
 * written only by tm_dir_set_overrides and read through
 * tm_dir_get_overrides by fetch paths choosing a directory. They start NULL/0
 * (production authorities), so readers with a valid count pointer are safe
 * before any setter call. n == 0 restores production for fetch paths, yet the
 * array pointer stays visible through get; the caller owns the array and its
 * strings and must keep them alive while they can be returned. The pair is
 * not synchronized for concurrent access.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "dirhttp.h"
#include "../common/net.h"
#include "../tor-spec/tls.h"
#include "../common/proto.h"

/**
 * @brief Internal sentinel (0x7FFFFFFF) for a response body delimited by
 * connection close rather than by Content-Length (the HTTP body-length header).
 */
#define HTTP_READ_UNTIL_EOF 0x7FFFFFFF

/**
 * @brief Borrowed installed test-directory array and its strings; may be NULL.
 *
 * Production selection is determined by g_n_overrides, not by this pointer.
 * Neither the array nor its strings are copied.
 */
static const tm_dir * g_ovr;

/**
 * @brief Element count of the installed override array; expected nonnegative.
 * 0 selects production authorities in fetch paths.
 */
static int g_n_overrides;
void
tm_dir_set_overrides (const tm_dir * dirs, int n)
{
    g_ovr         = dirs;
    g_n_overrides = n;
}
const tm_dir *
tm_dir_get_overrides (int * n)
{
    *n = g_n_overrides;
    return g_ovr;
}

/**
 * @brief Find the first occurrence of a byte needle that may contain NUL (C99
 * has no memmem).
 * @param hay Buffer to scan (in).
 * @param hay_len Byte count (in).
 * @param needle Bytes to find (in; may contain NUL - no strlen).
 * @param needle_len Byte count (in; must be nonzero; longer than hay_len never
 *                   matches).
 * @return Pointer into hay at the first full match; NULL when absent.
 */
static const uint8_t *
dh_memmem (const uint8_t * hay, size_t hay_len, const char * needle,
           size_t needle_len)
{
    if (needle_len > hay_len)
        return NULL;
    for (size_t i = 0; i + needle_len <= hay_len; i++)
        if (hay[i] == (uint8_t) needle[0] &&
            !memcmp(hay + i, needle, needle_len))
            return hay + i;
    return NULL;
}

/**
 * @brief Parse response headers once the blank line arrives and decide how the
 * body terminates.
 * @param raw Buffered response bytes (in; raw->bytes and raw->len are scanned
 *                for the header block).
 * @param hdr_end Body start (out; set to the offset just past the blank line
 *                when the separator is found, before header validation).
 * @param content_len Body length (in/out; caller seeds -1; set from
 *                    Content-Length when present; Connection: close or the
 *                    missing-length rules may select the EOF sentinel).
 * @param http_status Status-code destination (out; the parser may write it before
 *                    validation; accepted values are 100..999).
 * @param header_done Parse latch (in/out; set once header processing starts;
 *                    later calls are no-ops).
 * @param assume_close_delimited TLS-mode hint (in; nonzero treats a missing
 *                               Content-Length as close-delimited; HTTP/1.0
 *                               does so regardless).
 * @return 0 when the headers are accepted (header_done set), the header block
 *         is absent or incomplete, or it was already consumed; -1 on allocation
 *         failure, a status line rejected by the parser or outside 100..999, or an
 *         unparseable or oversized Content-Length - the caller aborts instead
 *         of guessing a length (fail closed).
 */
static int
http_headers (tm_buf * raw, size_t * hdr_end, int * content_len,
              int * http_status, int * header_done, int assume_close_delimited)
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
    if (tm_http_status_parse(headers, proto, sizeof proto, http_status) != 0)
    {
        free(headers);
        return -1; /* invalid status line or status outside 100..999 */
    }
    char * content_len_hdr = strstr(headers, "\r\nContent-Length:");
    if (content_len_hdr)
    {
        const char * value_start =
            content_len_hdr + sizeof "\r\nContent-Length:" - 1;
        uint64_t value;
        if (tm_parse_num(value_start, strcspn(value_start, "\r\n"), 0,
                         DIR_BODY_MAX, &value))
        {
            free(headers);
            return -1; /* junk or oversized body promise: read nothing */
        }
        *content_len = (int) value;
    }
    char * connection_hdr = strstr(headers, "\r\nConnection:");
    if (connection_hdr && strstr(connection_hdr, "close"))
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

    /* Request-line and Host staging, sized for batched microdesc URLs. */
    char req[HTTP_REQ_BUF];
    /* Tor dirports are minimal: GET + Host
     * docs/torspec/spec/dir-spec/standards-compliance.md (HTTP/1.0, GET);
     * URLs: docs/torspec/spec/dir-spec/general-use-http-urls.md */
    int req_len =
        snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s:%u\r\n\r\n",
                 path, ip, port);
    if (req_len < 0 || req_len >= (int) sizeof req)
    {
        tm_sock_close(conn.fd);
        return -1;
    }
    int64_t deadline = tm_mono_ms() + timeout_ms;
    int     sent     = 0;
    while (sent < req_len)
    {
        if (tm_mono_ms() > deadline)
        {
            tm_sock_close(conn.fd);
            return -1;
        }
        int n = tm_send_nb(conn.fd, req + sent, req_len - sent);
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
    int    http_status = 0;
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
        uint8_t chunk[16384];
        int     n = tm_recv_nb(conn.fd, chunk, sizeof chunk);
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
            tm_buf_put(&raw, chunk, (size_t) n);
        if (http_headers(&raw, &hdr_end, &content_len, &http_status,
                         &header_done, 0))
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
        *status = http_status;
    if (body && raw.len > hdr_end)
        tm_buf_put(body, raw.bytes + hdr_end, raw.len - hdr_end);
    tm_buf_free(&raw);
    if (http_status < 200 || http_status >= 300)
        return http_status;
    return 0;
}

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
    int         hs_result;
    while ((hs_result = tm_tls_handshake(tls)) == TM_TLS_AGAIN)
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
    if (hs_result != TM_TLS_OK)
    {
        tm_tls_free(tls);
        tm_tlsctx_free(ctx);
        tm_sock_close(conn.fd);
        return -1;
    }
    char req[HTTP_REQ_BUF];
    int  req_len =
        snprintf(req, sizeof req,
                 "GET %s HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
                 path, ip, port);
    if (req_len < 0 || req_len >= (int) sizeof req)
    {
        tm_tls_free(tls);
        tm_tlsctx_free(ctx);
        tm_sock_close(conn.fd);
        return -1;
    }
    int sent = 0;
    while (sent < req_len)
    {
        int written = tm_tls_write(tls, req + sent, (size_t) (req_len - sent));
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
    int    http_status = 0;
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
        if (http_headers(&raw, &hdr_end, &content_len, &http_status,
                         &header_done, 1))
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
        *status = http_status;
    if (body && raw.len > hdr_end)
        tm_buf_put(body, raw.bytes + hdr_end, raw.len - hdr_end);
    tm_buf_free(&raw);
    if (http_status < 200 || http_status >= 300)
        return http_status;
    return 0;
}
