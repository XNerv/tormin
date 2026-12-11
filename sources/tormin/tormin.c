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
#include "protocol/common/ifaces.h"
#include "protocol/tor-spec/client.h"
#include "protocol/dir-spec/bootstrap.h"
#include "protocol/ext-spec/socks.h"
#include "protocol/rend-spec/rend_client.h"
#include "protocol/common/net.h"
#include "protocol/common/util.h"
#include "protocol/common/proto.h"

struct tormin
{
    tm_bootstrap boot;
    tm_client *  cl;
    int          booted;
    char         err[200];
};

/* the registered backend tables (declared in protocol/common/ifaces.h) */
const tormin_interfaces * tm_if;

int
tormin_set_interfaces (const tormin_interfaces * backends)
{
    if (!backends || !backends->transport || !backends->clock ||
        !backends->store || !backends->crypto || !backends->tls)
        return -1;
    tm_if = backends;
    return 0;
}

int
tormin_init (void)
{
    return tm_net_init();
}

void
tormin_cleanup (void)
{
    /* winsock reference counting ends with the process; nothing to do */
}

const char *
tormin_version (void)
{
    return "tormin 0.2";
}

void
tormin_set_log_level (int level)
{
    tm_log_level = level;
}

void
tormin_set_trace (int bits)
{
    tm_trace |= bits;
}

static void
fail (tormin * t, const char * msg)
{
    if (!t)
        return;
    strncpy(t->err, msg, sizeof t->err - 1);
    t->err[sizeof t->err - 1] = 0;
}

const char *
tormin_last_error (const tormin * t)
{
    return (t && t->err[0]) ? t->err : NULL;
}

tormin *
tormin_new (void)
{
    tormin * t = (tormin *) tm_calloc(sizeof *t);
    if (!t)
        return NULL;
    t->cl = tm_client_new(&t->boot);
    if (!t->cl)
    {
        free(t);
        return NULL;
    }
    return t;
}

void
tormin_free (tormin * t)
{
    if (!t)
        return;
    tm_client_free(t->cl);
    if (t->booted)
        tm_boot_free(&t->boot);
    free(t);
}

int
tormin_bootstrap (tormin * t, int timeout_ms)
{
    if (!t)
        return -1;
    if (t->booted)
        return 0;
    if (tm_boot_init(&t->boot))
    {
        fail(t, "directory authority key-certificate fetch failed");
        return -1;
    }
    int sigs = 0;
    if (tm_boot_load_consensus(&t->boot, timeout_ms, &sigs))
    {
        tm_boot_free(&t->boot);
        fail(t, "consensus fetch or signature quorum failed");
        return -1;
    }
    t->booted = 1;
    return 0;
}

int
tormin_build_circuit (tormin * t, uint16_t want_port, int timeout_ms)
{
    if (!t)
        return -1;
    if (tormin_bootstrap(t, timeout_ms > 30000 ? timeout_ms : 30000))
        return -1;
    int64_t deadline = tm_mono_ms() + timeout_ms;
    if (tm_client_build(t->cl, want_port, timeout_ms))
    {
        fail(t, "circuit construction failed");
        return -1;
    }
    (void) deadline;
    return 0;
}

int
tormin_is_ready (const tormin * t)
{
    return t && t->booted && tm_client_up(t->cl);
}

void
tormin_destroy_circuit (tormin * t)
{
    if (t)
        tm_client_destroy_circuit(t->cl);
}

tormin_stream *
tormin_connect (tormin * t, const char * host, uint16_t port, int timeout_ms)
{
    if (!t || !host)
        return NULL;
    if (!tm_client_up(t->cl) && tormin_build_circuit(t, port, timeout_ms))
        return NULL;
    size_t n = 0;
    (void) n;
    tm_stream * s = tm_stream_open(t->cl, host, port, timeout_ms);
    if (!s)
        fail(t, "stream open failed or exit policy denied");
    return (tormin_stream *) s;
}

int
tormin_stream_write (tormin_stream * s, const void * data, int len,
                     int * written, int timeout_ms)
{
    if (!s || len < 0)
        return -1;
    size_t n  = 0;
    int    rc = tm_hsstream_is(s) ? tm_hsstream_write((tm_hsstream *) s, data,
                                                      (size_t) len, &n, timeout_ms)
                                  : tm_stream_write((tm_stream *) s, data,
                                                    (size_t) len, &n, timeout_ms);
    if (written)
        *written = (int) n;
    return rc;
}

int
tormin_stream_read (tormin_stream * s, void * buf, int cap, int * n,
                    int timeout_ms)
{
    if (!s || cap < 0)
        return -1;
    size_t got = 0;
    int    rc  = tm_hsstream_is(s)
                     ? tm_hsstream_read((tm_hsstream *) s, buf, (size_t) cap, &got,
                                        timeout_ms)
                     : tm_stream_read((tm_stream *) s, buf, (size_t) cap, &got,
                                      timeout_ms);
    if (n)
        *n = (int) got;
    return rc;
}

void
tormin_stream_close (tormin_stream * s)
{
    if (!s)
        return;
    if (tm_hsstream_is(s))
        tm_hsstream_close((tm_hsstream *) s);
    else
        tm_stream_close((tm_stream *) s);
}

int
tormin_resolve (tormin * t, const char * host, char * out, int out_cap,
                int timeout_ms)
{
    if (!t || !host || !out || out_cap < 16)
        return -1;
    if (!tormin_is_ready(t) && tormin_build_circuit(t, 0, timeout_ms))
        return -1;
    uint8_t ip4[4];
    if (tm_client_resolve(t->cl, host, ip4, timeout_ms))
    {
        fail(t, "resolve failed or timed out");
        return -1;
    }
    uint32_t be = ((uint32_t) ip4[0] << 24) | ((uint32_t) ip4[1] << 16) |
                  ((uint32_t) ip4[2] << 8) | ip4[3];
    /* tm_ip4_format reports characters written (snprintf convention), not a
     * 0-ok code: only a negative is failure (bug found by the 2026-12-11
     * params pass - tormin_resolve used to read >0 as error and always
     * failed; live --resolve is now the guard) */
    if (tm_ip4_format(be, out, (size_t) out_cap) < 0)
        return -1;
    return 0;
}

int
tormin_resolve_reverse (tormin * t, const char * ipv4, char * out, int out_cap,
                        int timeout_ms)
{
    if (!t || !ipv4 || !out || out_cap < 32)
        return -1;
    uint32_t be = 0;
    if (tm_ip4_parse(ipv4, &be))
    {
        fail(t, "not a dotted-quad");
        return -1;
    }
    char arpa[64];
    snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa",
             (unsigned) (be & 255), (unsigned) ((be >> 8) & 255),
             (unsigned) ((be >> 16) & 255), (unsigned) ((be >> 24) & 255));
    if (!tormin_is_ready(t) && tormin_build_circuit(t, 0, timeout_ms))
        return -1;
    if (tm_client_resolve_ptr(t->cl, arpa, out, (size_t) out_cap, timeout_ms))
    {
        fail(t, "reverse resolve failed");
        return -1;
    }
    return 0;
}

int
tormin_http_get (tormin * t, const char * url, char * buf, int buf_cap,
                 int * status, int timeout_ms)
{
    if (!t || !url || !buf || buf_cap < 1)
        return -1;
    if (status)
        *status = 0;
    if (strncmp(url, "http://", 7))
    {
        fail(t, "only http:// URLs are supported");
        return -1;
    }
    char         host[256];
    uint16_t     port = 80;
    char         path[1024];
    const char * p    = url + 7;
    const char * sl   = strchr(p, '/');
    const char * end  = sl ? sl : p + strlen(p);
    const char * col  = (const char *) memchr(p, ':', (size_t) (end - p));
    size_t       hlen = (size_t) (col ? col : end) - (size_t) p;
    if (hlen == 0 || hlen >= sizeof host)
    {
        fail(t, "malformed URL host");
        return -1;
    }
    memcpy(host, p, hlen);
    host[hlen] = 0;
    if (col)
    {
        uint64_t pv;
        if (tm_parse_num(col + 1, (size_t) (end - col - 1), 1, TOR_PORT_MAX,
                         &pv))
        {
            fail(t, "malformed URL port");
            return -1;
        }
        port = (uint16_t) pv;
    }
    snprintf(path, sizeof path, "%s", sl ? sl : "/");

    tormin_stream * s = tormin_connect(t, host, port, timeout_ms);
    if (!s)
        return -1;
    char req[1500];
    int  rl = snprintf(req, sizeof req,
                       "GET %s HTTP/1.0\r\nHost: %s\r\n"
                        "User-Agent: tormin\r\nConnection: close\r\n\r\n",
                       path, host);
    if (rl < 0 || rl >= (int) sizeof req)
    {
        tormin_stream_close(s);
        fail(t, "URL too long for a request line");
        return -1;
    }
    int n = 0;
    if (tormin_stream_write(s, req, rl, &n, timeout_ms))
    {
        tormin_stream_close(s);
        return -1;
    }
    int total = 0;
    for (;;)
    {
        int got = 0;
        int rc  = tormin_stream_read(s, buf + total, buf_cap - 1 - total, &got,
                                     timeout_ms);
        if (got > 0)
            total += got;
        if (rc || got == 0)
            break;
        if (total >= buf_cap - 1)
            break;
    }
    tormin_stream_close(s);
    buf[total] = 0;
    int st     = 0;
    /* HTTP lines end CRLF (docs/torspec/spec/dir-spec/standards-compliance.md:
     * requests/replies use CRLF terminators; RFC 9112 2.2): the header block
     * ends at the first CR LF CR LF. A bare LF LF terminator is tolerated
     * too (some servers/echoes send LF-only); whichever comes first wins.
     * Scanning for only "\n\n" here silently dropped whole CRLF responses. */
    int body = -1;
    for (int k = 0; body < 0 && k + 1 < total; k++)
    {
        if (buf[k] == '\n' && buf[k + 1] == '\n')
            body = k + 2; /* LF LF */
        else if (buf[k] == '\r' && buf[k + 1] == '\n' && k + 3 < total &&
                 buf[k + 2] == '\r' && buf[k + 3] == '\n')
            body = k + 4; /* CRLF CRLF */
    }
    if (strncmp(buf, "HTTP/1.", 7) == 0)
    {
        const char * sp = buf + 9;
        uint64_t     sv = 0;
        (void) tm_parse_num(sp, strcspn(sp, "\r\n "), 100, 999, &sv);
        st = (int) sv; /* a parse failure keeps 0 and falls to non-2xx below */
    }
    if (status)
        *status = st;
    if (body > 0 && body < total)
    {
        memmove(buf, buf + body, (size_t) (total - body));
        total -= body;
        buf[total] = 0;
    }
    else if (body >= total && body >= 0)
    {
        total  = 0; /* the response was headers only */
        buf[0] = 0;
    }
    /* body < 0: no delimiter seen - keep the buffer as-is (statusless/raw
     * responses); the status rule below still decides success */
    if (st < 200 || st >= 300)
        fail(t, "non-2xx HTTP status");
    return (st >= 200 && st < 300) ? 0 : -1;
}

int
tormin_serve_socks (tormin * t, const char * addr, uint16_t port)
{
    if (!t || !addr)
        return -1;
    uint16_t got = 0;
    tm_sock  l   = tm_listen(addr, port, &got);
    if (l == TM_SOCK_BAD)
    {
        fail(t, "SOCKS listen bind failed");
        return -1;
    }
    tm_socks * sk = tm_socks_new(t->cl);
    if (!sk)
    {
        tm_sock_close(l);
        fail(t, "socks allocation failed");
        return -1;
    }
    tm_log(TM_LOG_N, "SOCKS5 on %s:%u (Ctrl-C to quit)", addr, (unsigned) got);
    for (;;)
    {
        int r = tm_socks_serve_once(sk, l, 1000);
        if (r < 0)
            break; /* listen socket died */
    }
    tm_socks_free(sk);
    tm_sock_close(l);
    return 0;
}

/* --- onion services (public API family) ------------------------------------
 * Adapts the internal v3 engine to the opaque surface; the pipeline and its
 * citations live in sources/tormin/protocol/rend-spec/rend_client.c /
 * rend_intro.c / rend.c. (Formerly src/app/onion.c.) */
struct tormin_onion
{
    tormin *      t;
    tm_hsclient * cli;
};

tormin_onion *
tormin_onion_open (tormin * t, const char * onion_addr, int timeout_ms)
{
    tormin_onion * o;
    if (!t || !onion_addr)
        return NULL;
    if (tormin_bootstrap(t, timeout_ms > 30000 ? timeout_ms : 30000))
        return NULL;
    o = (tormin_onion *) tm_calloc(sizeof *o);
    if (!o)
        return NULL;
    o->t   = t;
    o->cli = tm_hsclient_new(&t->boot);
    if (!o->cli)
    {
        free(o);
        return NULL;
    }
    if (tm_hsclient_open(o->cli, onion_addr, timeout_ms))
    {
        char msg[260];
        snprintf(msg, sizeof msg, "onion %s: stage=%s: %s",
                 tm_hsclient_service_id(o->cli),
                 tm_hsclient_stage_name(tm_hsclient_stage(o->cli)),
                 tm_hsclient_stage_msg(o->cli));
        tm_hsclient_free(o->cli);
        free(o);
        fail(t, msg);
        return NULL;
    }
    return o;
}

int
tormin_onion_close (tormin_onion * o)
{
    if (!o)
        return 0;
    tm_hsclient_free(o->cli);
    free(o);
    return 0;
}

tormin_stream *
tormin_onion_connect (tormin_onion * o, uint16_t port, int timeout_ms)
{
    tm_hsstream * s;
    if (!o)
        return NULL;
    s = tm_hsclient_connect(o->cli, port, timeout_ms > 0 ? timeout_ms : 60000);
    if (!s)
        fail(o->t, tm_hsclient_stage_msg(o->cli));
    return (tormin_stream *) s;
}

const char *
tormin_onion_service_id (const tormin_onion * o)
{
    return o ? tm_hsclient_service_id(o->cli) : NULL;
}
