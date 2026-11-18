#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "tormin/dirhttp.h"
#include "tormin/net.h"
#include "tormin/tls.h"
#include "tormin/proto.h"
#ifdef _WIN32
#include <winsock2.h>
#endif

/* sentinel: body length unknown, read until the connection closes */
#define HTTP_READ_UNTIL_EOF 0x7FFFFFFF

static const tm_dir *g_ovr;
static int g_novr;
void tm_dir_set_overrides(const tm_dir *dirs, int n) {
    g_ovr = dirs;
    g_novr = n;
}
const tm_dir *tm_dir_get_overrides(int *n) {
    *n = g_novr;
    return g_ovr;
}

static const uint8_t *dh_memmem(const uint8_t *h, size_t hl, const char *n, size_t nl) {
    if (nl > hl) return NULL;
    for (size_t i = 0; i + nl <= hl; i++)
        if (h[i] == (uint8_t)n[0] && !memcmp(h + i, n, nl)) return h + i;
    return NULL;
}

/* parse headers once the blank line shows up */
static void http_headers(tm_buf *raw, size_t *hdr_end, int *content_len, int *st,
                         int *header_done, int assume_close_delimited) {
    if (*header_done) return;
    const uint8_t *e = dh_memmem(raw->b, raw->len, "\r\n\r\n", 4);
    if (!e) return;
    *header_done = 1;
    *hdr_end = (size_t)(e - raw->b) + 4;
    char *h = tm_calloc(*hdr_end + 1);
    memcpy(h, raw->b, *hdr_end);
    char proto[16] = {0};
    sscanf(h, "HTTP/%15s %d", proto, st);
    char *cl = strstr(h, "\r\nContent-Length:");
    if (cl) *content_len = atoi(cl + sizeof "\r\nContent-Length:" - 1);
    char *cc = strstr(h, "\r\nConnection:");
    if (cc && strstr(cc, "close")) *content_len = HTTP_READ_UNTIL_EOF;
    if (*content_len < 0 && (assume_close_delimited || !strncmp(proto, "1.0", 3)))
        *content_len = HTTP_READ_UNTIL_EOF; /* HTTP/1.0 w/o CL: read to EOF */
    free(h);
}

int tm_http_get(const char *ip, uint16_t port, const char *path, tm_buf *body, int *status,
                int timeout_ms) {
    tm_conn c;
    memset(&c, 0, sizeof c);
    if (tm_conn_connect_nb(&c, ip, port) < 0) return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&c) == 0) {
        if (tm_mono_ms() - t0 > timeout_ms) {
            tm_sock_close(c.fd);
            return -1;
        }
        tm_sock_pending_data(c.fd, 20);
    }
    if (tm_conn_connect_poll(&c) < 0) {
        tm_sock_close(c.fd);
        return -1;
    }

    char req[HTTP_REQ_BUF]; /* batched microdesc URLs (20x43 b64 chars) beat 512 */
    /* Tor dirports are minimal: GET + Host
     * docs/torspec/spec/dir-spec/standards-compliance.md (HTTP/1.0, GET);
     * URLs: docs/torspec/spec/dir-spec/general-use-http-urls.md */
    int rl =
        snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s:%u\r\n\r\n", path, ip, port);
    int64_t deadline = tm_mono_ms() + timeout_ms;
    int sent = 0;
    while (sent < rl) {
        if (tm_mono_ms() > deadline) {
            tm_sock_close(c.fd);
            return -1;
        }
        int n = send((SOCKET)c.fd, req + sent, rl - sent, 0);
        if (n > 0)
            sent += n;
        else if (n < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
            tm_sock_close(c.fd);
            return -1;
        } else
            tm_sock_pending_data(c.fd, 10); /* short spin; deadline rules */
    }

    tm_buf raw;
    tm_buf_init(&raw);
    int header_done = 0;
    size_t hdr_end = 0;
    int content_len = -1;
    int st = 0;
    int eof = 0;
    for (;;) {
        if (tm_mono_ms() > deadline) {
            tm_buf_free(&raw);
            tm_sock_close(c.fd);
            return -1;
        }
        int rdy = tm_sock_pending_data(c.fd, 50);
        if (rdy < 0) break;
        if (rdy == 0) {
            if (!header_done) continue;
            if (content_len >= 0 && content_len != HTTP_READ_UNTIL_EOF &&
                (int)(raw.len - hdr_end) >= content_len)
                break;
            if (eof) break;
            continue;
        }
        uint8_t tmp[16384];
        int n = recv((SOCKET)c.fd, (char *)tmp, sizeof tmp, 0);
        if (n < 0) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            break;
        }
        if (n == 0) {
            eof = 1;
            if (!header_done) break;
        } else
            tm_buf_put(&raw, tmp, (size_t)n);
        http_headers(&raw, &hdr_end, &content_len, &st, &header_done, 0);
        if (header_done && (eof || (content_len != HTTP_READ_UNTIL_EOF && content_len >= 0 &&
                                    (int)(raw.len - hdr_end) >= content_len)))
            break;
    }
    tm_sock_close(c.fd);
    if (!header_done) {
        tm_buf_free(&raw);
        return -1;
    }
    if (status) *status = st;
    if (body && raw.len > hdr_end) tm_buf_put(body, raw.b + hdr_end, raw.len - hdr_end);
    tm_buf_free(&raw);
    if (st < 200 || st >= 300) return st;
    return 0;
}

/* plain HTTPS for mirrored fallbacks (ORPort speaks TLS+HTTP).
   No chain verification: integrity comes from signed documents.
   Fallback list (orport): docs/torspec/spec/dir-list-spec.md */
int tm_https_get(const char *ip, uint16_t port, const char *path, tm_buf *body, int *status,
                 int timeout_ms) {
    tm_conn c;
    memset(&c, 0, sizeof c);
    if (tm_conn_connect_nb(&c, ip, port) < 0) return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&c) == 0) {
        if (tm_mono_ms() - t0 > timeout_ms) {
            tm_sock_close(c.fd);
            return -1;
        }
        tm_sock_pending_data(c.fd, 20);
    }
    if (tm_conn_connect_poll(&c) < 0) {
        tm_sock_close(c.fd);
        return -1;
    }
    tm_tlsctx *ctx = tm_tls_client_ctx();
    tm_tls *t = tm_tls_new(ctx, c.fd, 0, NULL);
    int64_t deadline = tm_mono_ms() + timeout_ms;
    int hs;
    while ((hs = tm_tls_handshake(t)) == TM_TLS_AGAIN) {
        if (tm_mono_ms() > deadline) {
            tm_tls_free(t);
            tm_tlsctx_free(ctx);
            tm_sock_close(c.fd);
            return -1;
        }
        tm_sock_pending_data(c.fd, 20);
    }
    if (hs != TM_TLS_OK) {
        tm_tls_free(t);
        tm_tlsctx_free(ctx);
        tm_sock_close(c.fd);
        return -1;
    }
    char req[HTTP_REQ_BUF];
    int rl =
        snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
                 path, ip, port);
    int sent = 0;
    while (sent < rl) {
        int w = tm_tls_write(t, req + sent, (size_t)(rl - sent));
        if (w > 0)
            sent += w;
        else if (w == TM_TLS_AGAIN)
            tm_sock_pending_data(c.fd, 20);
        else
            break;
        if (tm_mono_ms() > deadline) {
            tm_tls_free(t);
            tm_tlsctx_free(ctx);
            tm_sock_close(c.fd);
            return -1;
        }
    }
    tm_buf raw;
    tm_buf_init(&raw);
    int header_done = 0;
    size_t hdr_end = 0;
    int content_len = -1;
    int st = 0;
    int eof = 0;
    for (;;) {
        if (tm_mono_ms() > deadline) break;
        int r = tm_tls_read(t, &raw);
        if (r == TM_TLS_AGAIN) {
            tm_sock_pending_data(c.fd, 20);
            continue;
        }
        if (r < 0) eof = 1;
        http_headers(&raw, &hdr_end, &content_len, &st, &header_done, 1);
        if (header_done && (eof || (content_len != HTTP_READ_UNTIL_EOF &&
                                    (int)(raw.len - hdr_end) >= content_len)))
            break;
    }
    tm_tls_free(t);
    tm_tlsctx_free(ctx);
    tm_sock_close(c.fd);
    if (!header_done) {
        tm_buf_free(&raw);
        return -1;
    }
    if (status) *status = st;
    if (body && raw.len > hdr_end) tm_buf_put(body, raw.b + hdr_end, raw.len - hdr_end);
    tm_buf_free(&raw);
    if (st < 200 || st >= 300) return st;
    return 0;
}
