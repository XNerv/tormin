/**
 * @file
 * @brief Public API implementation: the only bridge from
 * include/tormin/tormin.h to the internal protocol modules.
 * Adapts the public int/size_t conventions to the internal calls and owns the
 * 'on demand' convenience behaviors documented in the public header; the
 * product libraries ship no backend implementations -- the embedder must
 * register them (ADR-013).
 * @par Invariants
 * tm_if holds the registered backend tables. Its only writer is
 * tormin_set_interfaces(), which stores the table only after all five subtables
 * (transport, clock, store, crypto, tls) are present. Each accepted call
 * replaces tm_if with the supplied bundle; there is no reset hook.
 * Several protocol modules use NULL-safe dispatch helpers, but each entry
 * point defines its own missing-backend behavior. The public header still
 * requires registration before backend-using calls. The library spawns no
 * threads: read and write tm_if from the single thread that drives the client.
 */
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
    tm_client *  owner;
    int          booted;
    char         err[200];
};

/**
 * @brief The registered backend tables bundle: NULL until registration;
 * written only by tormin_set_interfaces() and read through NULL-safe dispatch
 * macros across the protocol modules. The bundle and its tables are borrowed.
 */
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

/**
 * @brief Record a failure message for tormin_last_error() to hand back.
 * @param client Client whose err buffer is written (in/out; NULL is ignored).
 * @param msg Failure message (in; non-NULL and NUL-terminated, truncated to
 *            199 bytes plus a terminating NUL).
 */
static void
fail (tormin * client, const char * msg)
{
    if (!client)
        return;
    strncpy(client->err, msg, sizeof client->err - 1);
    client->err[sizeof client->err - 1] = 0;
}

const char *
tormin_last_error (const tormin * client)
{
    return (client && client->err[0]) ? client->err : NULL;
}

tormin *
tormin_new (void)
{
    tormin * client = (tormin *) tm_calloc(sizeof *client);
    if (!client)
        return NULL;
    client->owner = tm_client_new(&client->boot);
    if (!client->owner)
    {
        free(client);
        return NULL;
    }
    return client;
}

void
tormin_free (tormin * client)
{
    if (!client)
        return;
    tm_client_free(client->owner);
    if (client->booted)
        tm_boot_free(&client->boot);
    free(client);
}

int
tormin_bootstrap (tormin * client, int timeout_ms)
{
    if (!client)
        return -1;
    if (client->booted)
        return 0;
    if (tm_boot_init(&client->boot))
    {
        fail(client, "directory authority key-certificate fetch failed");
        return -1;
    }
    int sigs = 0;
    if (tm_boot_load_consensus(&client->boot, timeout_ms, &sigs))
    {
        tm_boot_free(&client->boot);
        fail(client, "consensus fetch or signature quorum failed");
        return -1;
    }
    client->booted = 1;
    return 0;
}

int
tormin_build_circuit (tormin * client, uint16_t want_port, int timeout_ms)
{
    if (!client)
        return -1;
    if (tormin_bootstrap(client, timeout_ms > 30000 ? timeout_ms : 30000))
        return -1;
    int64_t deadline = tm_mono_ms() + timeout_ms;
    if (tm_client_build(client->owner, want_port, timeout_ms))
    {
        fail(client, "circuit construction failed");
        return -1;
    }
    (void) deadline;
    return 0;
}

int
tormin_is_ready (const tormin * client)
{
    return client && client->booted && tm_client_up(client->owner);
}

void
tormin_destroy_circuit (tormin * client)
{
    if (client)
        tm_client_destroy_circuit(client->owner);
}

tormin_stream *
tormin_connect (tormin * client, const char * host, uint16_t port,
                int timeout_ms)
{
    if (!client || !host)
        return NULL;
    if (!tm_client_up(client->owner) &&
        tormin_build_circuit(client, port, timeout_ms))
        return NULL;
    size_t n = 0;
    (void) n;
    tm_stream * stream = tm_stream_open(client->owner, host, port, timeout_ms);
    if (!stream)
        fail(client, "stream open failed or exit policy denied");
    return (tormin_stream *) stream;
}

int
tormin_stream_write (tormin_stream * stream, const void * data, int len,
                     int * written, int timeout_ms)
{
    if (!stream || len < 0)
        return -1;
    size_t n  = 0;
    int    rc = tm_hsstream_is(stream)
                    ? tm_hsstream_write((tm_hsstream *) stream, data, (size_t) len,
                                        &n, timeout_ms)
                    : tm_stream_write((tm_stream *) stream, data, (size_t) len, &n,
                                      timeout_ms);
    if (written)
        *written = (int) n;
    return rc;
}

int
tormin_stream_read (tormin_stream * stream, void * buf, int cap, int * n,
                    int timeout_ms)
{
    if (!stream || cap < 0)
        return -1;
    size_t got = 0;
    int    rc  = tm_hsstream_is(stream)
                     ? tm_hsstream_read((tm_hsstream *) stream, buf, (size_t) cap,
                                        &got, timeout_ms)
                     : tm_stream_read((tm_stream *) stream, buf, (size_t) cap, &got,
                                      timeout_ms);
    if (n)
        *n = (int) got;
    return rc;
}

void
tormin_stream_close (tormin_stream * stream)
{
    if (!stream)
        return;
    if (tm_hsstream_is(stream))
        tm_hsstream_close((tm_hsstream *) stream);
    else
        tm_stream_close((tm_stream *) stream);
}

int
tormin_resolve (tormin * client, const char * host, char * out, int out_cap,
                int timeout_ms)
{
    if (!client || !host || !out || out_cap < 16)
        return -1;
    if (!tormin_is_ready(client) && tormin_build_circuit(client, 0, timeout_ms))
        return -1;
    uint8_t ip4[4];
    if (tm_client_resolve(client->owner, host, ip4, timeout_ms))
    {
        fail(client, "resolve failed or timed out");
        return -1;
    }
    uint32_t ip4_be = ((uint32_t) ip4[0] << 24) | ((uint32_t) ip4[1] << 16) |
                      ((uint32_t) ip4[2] << 8) | ip4[3];
    /*
     * tm_ip4_format returns the snprintf length that would have been written,
     * not a 0-ok code: only a negative is failure (bug found by the 2026-12-11
     * params pass - tormin_resolve used to read >0 as error and always failed;
     * live --resolve is now the guard)
     */
    if (tm_ip4_format(ip4_be, out, (size_t) out_cap) < 0)
        return -1;
    return 0;
}

int
tormin_resolve_reverse (tormin * client, const char * ipv4, char * out,
                        int out_cap, int timeout_ms)
{
    if (!client || !ipv4 || !out || out_cap < 32)
        return -1;
    uint32_t ip4_be = 0;
    if (tm_ip4_parse(ipv4, &ip4_be))
    {
        fail(client, "not a dotted-quad");
        return -1;
    }
    char arpa[64];
    snprintf(arpa, sizeof arpa, "%u.%u.%u.%u.in-addr.arpa",
             (unsigned) (ip4_be & 255), (unsigned) ((ip4_be >> 8) & 255),
             (unsigned) ((ip4_be >> 16) & 255),
             (unsigned) ((ip4_be >> 24) & 255));
    if (!tormin_is_ready(client) && tormin_build_circuit(client, 0, timeout_ms))
        return -1;
    if (tm_client_resolve_ptr(client->owner, arpa, out, (size_t) out_cap,
                              timeout_ms))
    {
        fail(client, "reverse resolve failed");
        return -1;
    }
    return 0;
}

int
tormin_http_get (tormin * client, const char * url, char * buf, int buf_cap,
                 int * status, int timeout_ms)
{
    if (!client || !url || !buf || buf_cap < 1)
        return -1;
    if (status)
        *status = 0;
    if (strncmp(url, "http://", 7))
    {
        fail(client, "only http:// URLs are supported");
        return -1;
    }
    char         host[256];
    uint16_t     port = 80;
    char         path[1024];
    const char * pos   = url + 7;
    const char * slash = strchr(pos, '/');
    const char * end   = slash ? slash : pos + strlen(pos);
    const char * colon = (const char *) memchr(pos, ':', (size_t) (end - pos));
    size_t       hlen  = (size_t) (colon ? colon : end) - (size_t) pos;
    if (hlen == 0 || hlen >= sizeof host)
    {
        fail(client, "malformed URL host");
        return -1;
    }
    memcpy(host, pos, hlen);
    host[hlen] = 0;
    if (colon)
    {
        uint64_t port_value;
        if (tm_parse_num(colon + 1, (size_t) (end - colon - 1), 1, TOR_PORT_MAX,
                         &port_value))
        {
            fail(client, "malformed URL port");
            return -1;
        }
        port = (uint16_t) port_value;
    }
    snprintf(path, sizeof path, "%s", slash ? slash : "/");

    tormin_stream * stream = tormin_connect(client, host, port, timeout_ms);
    if (!stream)
        return -1;
    char req[1500];
    int  req_len = snprintf(req, sizeof req,
                            "GET %s HTTP/1.0\r\nHost: %s\r\n"
                             "User-Agent: tormin\r\nConnection: close\r\n\r\n",
                            path, host);
    if (req_len < 0 || req_len >= (int) sizeof req)
    {
        tormin_stream_close(stream);
        fail(client, "URL too long for a request line");
        return -1;
    }
    int n = 0;
    if (tormin_stream_write(stream, req, req_len, &n, timeout_ms))
    {
        tormin_stream_close(stream);
        return -1;
    }
    int total = 0;
    for (;;)
    {
        int got = 0;
        int rc  = tormin_stream_read(stream, buf + total, buf_cap - 1 - total,
                                     &got, timeout_ms);
        if (got > 0)
            total += got;
        if (rc || got == 0)
            break;
        if (total >= buf_cap - 1)
            break;
    }
    tormin_stream_close(stream);
    buf[total]      = 0;
    int status_code = 0;
    /* HTTP lines end CRLF (docs/torspec/spec/dir-spec/standards-compliance.md:
     * requests/replies use CRLF terminators; RFC 9112 2.2): the header block
     * ends at the first CR LF CR LF. A bare LF LF terminator is tolerated
     * too (some servers/echoes send LF-only); whichever comes first wins.
     * Scanning for only "\n\n" here silently dropped whole CRLF responses. */
    int body_pos = -1;
    for (int k = 0; body_pos < 0 && k + 1 < total; k++)
    {
        if (buf[k] == '\n' && buf[k + 1] == '\n')
            body_pos = k + 2; /* LF LF */
        else if (buf[k] == '\r' && buf[k + 1] == '\n' && k + 3 < total &&
                 buf[k + 2] == '\r' && buf[k + 3] == '\n')
            body_pos = k + 4; /* CRLF CRLF */
    }
    if (strncmp(buf, "HTTP/1.", 7) == 0)
    {
        const char * status_pos   = buf + 9;
        uint64_t     status_value = 0;
        (void) tm_parse_num(status_pos, strcspn(status_pos, "\r\n "), 100, 999,
                            &status_value);
        status_code = (int) status_value; /* a parse failure keeps 0 and falls
                                             to non-2xx below */
    }
    if (status)
        *status = status_code;
    if (body_pos > 0 && body_pos < total)
    {
        memmove(buf, buf + body_pos, (size_t) (total - body_pos));
        total -= body_pos;
        buf[total] = 0;
    }
    else if (body_pos >= total && body_pos >= 0)
    {
        total  = 0; /* the response was headers only */
        buf[0] = 0;
    }
    /* body < 0: no delimiter seen - keep the buffer as-is (statusless/raw
     * responses); the status rule below still decides success */
    if (status_code < 200 || status_code >= 300)
        fail(client, "non-2xx HTTP status");
    return (status_code >= 200 && status_code < 300) ? 0 : -1;
}

int
tormin_serve_socks (tormin * client, const char * addr, uint16_t port)
{
    if (!client || !addr)
        return -1;
    uint16_t bound_port = 0;
    tm_sock  listener   = tm_listen(addr, port, &bound_port);
    if (listener == TM_SOCK_BAD)
    {
        fail(client, "SOCKS listen bind failed");
        return -1;
    }
    tm_socks * socks = tm_socks_new(client->owner);
    if (!socks)
    {
        tm_sock_close(listener);
        fail(client, "socks allocation failed");
        return -1;
    }
    tm_log(TM_LOG_N, "SOCKS5 on %s:%u (Ctrl-C to quit)", addr,
           (unsigned) bound_port);
    for (;;)
    {
        int rc = tm_socks_serve_once(socks, listener, 1000);
        if (rc < 0)
            break; /* listen socket died */
    }
    tm_socks_free(socks);
    tm_sock_close(listener);
    return 0;
}

/* --- onion services (public API family) ------------------------------------
 * Adapts the internal v3 engine to the opaque surface; the pipeline and its
 * citations live in sources/tormin/protocol/rend-spec/rend_client.c /
 * rend_intro.c / rend.c. (Formerly src/app/onion.c.) */
struct tormin_onion
{
    tormin *      client;
    tm_hsclient * cli;
};

tormin_onion *
tormin_onion_open (tormin * client, const char * onion_addr_with_dotonion,
                   int timeout_ms)
{
    tormin_onion * rend;
    if (!client || !onion_addr_with_dotonion)
        return NULL;
    if (tormin_bootstrap(client, timeout_ms > 30000 ? timeout_ms : 30000))
        return NULL;
    rend = (tormin_onion *) tm_calloc(sizeof *rend);
    if (!rend)
        return NULL;
    rend->client = client;
    rend->cli    = tm_hsclient_new(&client->boot);
    if (!rend->cli)
    {
        free(rend);
        return NULL;
    }
    if (tm_hsclient_open(rend->cli, onion_addr_with_dotonion, timeout_ms))
    {
        char msg[260];
        snprintf(msg, sizeof msg, "onion %s: stage=%s: %s",
                 tm_hsclient_service_id(rend->cli),
                 tm_hsclient_stage_name(tm_hsclient_stage(rend->cli)),
                 tm_hsclient_stage_msg(rend->cli));
        tm_hsclient_free(rend->cli);
        free(rend);
        fail(client, msg);
        return NULL;
    }
    return rend;
}

int
tormin_onion_close (tormin_onion * rend)
{
    if (!rend)
        return 0;
    tm_hsclient_free(rend->cli);
    free(rend);
    return 0;
}

tormin_stream *
tormin_onion_connect (tormin_onion * rend, uint16_t port, int timeout_ms)
{
    tm_hsstream * stream;
    if (!rend)
        return NULL;
    stream = tm_hsclient_connect(rend->cli, port,
                                 timeout_ms > 0 ? timeout_ms : 60000);
    if (!stream)
        fail(rend->client, tm_hsclient_stage_msg(rend->cli));
    return (tormin_stream *) stream;
}

const char *
tormin_onion_service_id (const tormin_onion * rend)
{
    return rend ? tm_hsclient_service_id(rend->cli) : NULL;
}
