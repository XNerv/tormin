/* tormin - public API implementation.
 *
 * This is the only bridge between the one public header (tormin/tormin.h)
 * and the internal modules; it adapts types (size_t <-> int) and owns the
 * "on demand" convenience behaviors documented there. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"
#include "tormin/client.h"
#include "tormin/bootstrap.h"
#include "tormin/socks.h"
#include "tormin/rend_client.h"
#include "tormin/net.h"
#include "tormin/util.h"
#include "tormin/proto.h"

struct tormin {
    tm_bootstrap boot;
    tm_client *cl;
    int booted;
    char err[200];
};

int tormin_init(void) {
    return tm_net_init();
}

void tormin_cleanup(void) {
    /* winsock reference counting ends with the process; nothing to do */
}

const char *tormin_version(void) {
    return "tormin 0.2";
}

void tormin_set_log_level(int level) {
    tm_log_level = level;
}

void tormin_set_trace(int bits) {
    tm_trace |= bits;
}

static void fail(tormin *t, const char *msg) {
    if (!t) return;
    strncpy(t->err, msg, sizeof t->err - 1);
    t->err[sizeof t->err - 1] = 0;
}

/* bridge for src/app/onion.c: the bootstrap state and the error setter */
tm_bootstrap *tormin_boot_ref(tormin *t) {
    return t ? &t->boot : NULL;
}

void tormin_fail(tormin *t, const char *msg) {
    fail(t, msg);
}

const char *tormin_last_error(const tormin *t) {
    return (t && t->err[0]) ? t->err : NULL;
}

tormin *tormin_new(void) {
    tormin *t = (tormin *)calloc(1, sizeof *t);
    if (!t) return NULL;
    t->cl = tm_client_new(&t->boot);
    if (!t->cl) {
        free(t);
        return NULL;
    }
    return t;
}

void tormin_free(tormin *t) {
    if (!t) return;
    tm_client_free(t->cl);
    if (t->booted) tm_boot_free(&t->boot);
    free(t);
}

int tormin_bootstrap(tormin *t, int timeout_ms) {
    if (!t) return -1;
    if (t->booted) return 0;
    if (tm_boot_init(&t->boot)) {
        fail(t, "directory authority key-certificate fetch failed");
        return -1;
    }
    int sigs = 0;
    if (tm_boot_load_consensus(&t->boot, timeout_ms, &sigs)) {
        tm_boot_free(&t->boot);
        fail(t, "consensus fetch or signature quorum failed");
        return -1;
    }
    t->booted = 1;
    return 0;
}

int tormin_build_circuit(tormin *t, uint16_t want_port, int timeout_ms) {
    if (!t) return -1;
    if (tormin_bootstrap(t, timeout_ms > 30000 ? timeout_ms : 30000)) return -1;
    int64_t deadline = tm_mono_ms() + timeout_ms;
    if (tm_client_build(t->cl, want_port, timeout_ms)) {
        fail(t, "circuit construction failed");
        return -1;
    }
    (void)deadline;
    return 0;
}

int tormin_is_ready(const tormin *t) {
    return t && t->booted && tm_client_up(t->cl);
}

void tormin_destroy_circuit(tormin *t) {
    if (t) tm_client_destroy_circuit(t->cl);
}

tormin_stream *tormin_connect(tormin *t, const char *host, uint16_t port, int timeout_ms) {
    if (!t || !host) return NULL;
    if (!tm_client_up(t->cl) && tormin_build_circuit(t, port, timeout_ms)) return NULL;
    size_t n = 0;
    (void)n;
    tm_stream *s = tm_stream_open(t->cl, host, port, timeout_ms);
    if (!s) fail(t, "stream open failed or exit policy denied");
    return (tormin_stream *)s;
}

int tormin_stream_write(tormin_stream *s, const void *data, int len, int *written,
                        int timeout_ms) {
    if (!s || len < 0) return -1;
    size_t n = 0;
    int rc = tm_hsstream_is(s)
                 ? tm_hsstream_write((tm_hsstream *)s, data, (size_t)len, &n, timeout_ms)
                 : tm_stream_write((tm_stream *)s, data, (size_t)len, &n, timeout_ms);
    if (written) *written = (int)n;
    return rc;
}

int tormin_stream_read(tormin_stream *s, void *buf, int cap, int *n, int timeout_ms) {
    if (!s || cap < 0) return -1;
    size_t got = 0;
    int rc = tm_hsstream_is(s)
                 ? tm_hsstream_read((tm_hsstream *)s, buf, (size_t)cap, &got, timeout_ms)
                 : tm_stream_read((tm_stream *)s, buf, (size_t)cap, &got, timeout_ms);
    if (n) *n = (int)got;
    return rc;
}

void tormin_stream_close(tormin_stream *s) {
    if (!s) return;
    if (tm_hsstream_is(s))
        tm_hsstream_close((tm_hsstream *)s);
    else
        tm_stream_close((tm_stream *)s);
}

int tormin_resolve(tormin *t, const char *host, char *out, int out_cap, int timeout_ms) {
    if (!t || !host || !out || out_cap < 16) return -1;
    if (!tormin_is_ready(t) && tormin_build_circuit(t, 0, timeout_ms)) return -1;
    uint8_t ip4[4];
    if (tm_client_resolve(t->cl, host, ip4, timeout_ms)) {
        fail(t, "resolve failed or timed out");
        return -1;
    }
    uint32_t be =
        ((uint32_t)ip4[0] << 24) | ((uint32_t)ip4[1] << 16) | ((uint32_t)ip4[2] << 8) | ip4[3];
    if (tm_ip4_format(be, out, (size_t)out_cap)) return -1;
    return 0;
}

int tormin_resolve_reverse(tormin *t, const char *ipv4, char *out, int out_cap,
                           int timeout_ms) {
    if (!t || !ipv4 || !out || out_cap < 32) return -1;
    uint32_t be = 0;
    if (tm_ip4_parse(ipv4, &be)) {
        fail(t, "not a dotted-quad");
        return -1;
    }
    char arpa[64];
    snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa", (unsigned)(be & 255),
             (unsigned)((be >> 8) & 255), (unsigned)((be >> 16) & 255),
             (unsigned)((be >> 24) & 255));
    if (!tormin_is_ready(t) && tormin_build_circuit(t, 0, timeout_ms)) return -1;
    if (tm_client_resolve_ptr(t->cl, arpa, out, (size_t)out_cap, timeout_ms)) {
        fail(t, "reverse resolve failed");
        return -1;
    }
    return 0;
}

int tormin_http_get(tormin *t, const char *url, char *buf, int buf_cap, int *status,
                    int timeout_ms) {
    if (!t || !url || !buf || buf_cap < 1) return -1;
    if (status) *status = 0;
    if (strncmp(url, "http://", 7)) {
        fail(t, "only http:// URLs are supported");
        return -1;
    }
    char host[256];
    uint16_t port = 80;
    char path[1024];
    const char *p = url + 7;
    const char *sl = strchr(p, '/');
    const char *end = sl ? sl : p + strlen(p);
    const char *col = (const char *)memchr(p, ':', (size_t)(end - p));
    size_t hlen = (size_t)(col ? col : end) - (size_t)p;
    if (hlen == 0 || hlen >= sizeof host) {
        fail(t, "malformed URL host");
        return -1;
    }
    memcpy(host, p, hlen);
    host[hlen] = 0;
    if (col) port = (uint16_t)atoi(col + 1);
    snprintf(path, sizeof path, "%s", sl ? sl : "/");

    tormin_stream *s = tormin_connect(t, host, port, timeout_ms);
    if (!s) return -1;
    char req[1500];
    int rl = snprintf(req, sizeof req,
                      "GET %s HTTP/1.0\r\nHost: %s\r\n"
                      "User-Agent: tormin\r\nConnection: close\r\n\r\n",
                      path, host);
    if (rl < 0 || rl >= (int)sizeof req) {
        tormin_stream_close(s);
        fail(t, "URL too long for a request line");
        return -1;
    }
    int n = 0;
    if (tormin_stream_write(s, req, rl, &n, timeout_ms)) {
        tormin_stream_close(s);
        return -1;
    }
    int total = 0;
    for (;;) {
        int got = 0;
        int rc = tormin_stream_read(s, buf + total, buf_cap - 1 - total, &got, timeout_ms);
        if (got > 0) total += got;
        if (rc || got == 0) break;
        if (total >= buf_cap - 1) break;
    }
    tormin_stream_close(s);
    buf[total] = 0;
    int head = 0;
    int st = 0;
    while (head + 1 < total && !(buf[head] == '\n' && buf[head + 1] == '\n')) {
        if (head + 1 < total && buf[head] == '\r' && buf[head + 1] == '\n')
            head += 2;
        else
            head++;
    }
    if (strncmp(buf, "HTTP/1.", 7) == 0) st = atoi(buf + 9);
    if (status) *status = st;
    int body = (head < total && buf[head] == '\n') ? head + 2 : head;
    if (body > 0 && body < total) {
        memmove(buf, buf + body, (size_t)(total - body));
        total -= body;
        buf[total] = 0;
    } else if (body >= total) {
        total = 0;
        buf[0] = 0;
    }
    if (st < 200 || st >= 300) fail(t, "non-2xx HTTP status");
    return (st >= 200 && st < 300) ? 0 : -1;
}

int tormin_serve_socks(tormin *t, const char *addr, uint16_t port) {
    if (!t || !addr) return -1;
    uint16_t got = 0;
    tm_sock l = tm_listen(addr, port, &got);
    if (l == TM_SOCK_BAD) {
        fail(t, "SOCKS listen bind failed");
        return -1;
    }
    tm_socks *sk = tm_socks_new(t->cl);
    if (!sk) {
        tm_sock_close(l);
        fail(t, "socks allocation failed");
        return -1;
    }
    tm_log(TM_LOG_N, "SOCKS5 on %s:%u (Ctrl-C to quit)", addr, (unsigned)got);
    for (;;) {
        int r = tm_socks_serve_once(sk, l, 1000);
        if (r < 0) break; /* listen socket died */
    }
    tm_socks_free(sk);
    tm_sock_close(l);
    return 0;
}
