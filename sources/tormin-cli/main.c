/* tormin - CLI front-end. Uses ONLY the public API (tormin/tormin.h). */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "tormin/tormin.h"

/* strict unsigned decimal for argv knobs: digits only, no sign, bounded.
 * The core's tm_parse_num is not visible here (public-API-only consumer). */
static int
cli_num (const char * text, long max, long * out)
{
    char * endp;
    long   value;
    if (*text < '0' || *text > '9')
        return -1;
    errno = 0;
    value = strtol(text, &endp, 10);
    if (errno || *endp || value < 0 || value > max)
        return -1;
    *out = value;
    return 0;
}

/* split http://host[:port][/path]; port defaults to 80, empty path -> "/".
 * Returns 0 on ok. (ADR-013: the CLI parses its own arguments; the public
 * surface is the stream/onion calls below.) */
static int
url_split (const char * url, char * host, size_t hcap, uint16_t * port,
           char * path, size_t pcap)
{
    if (strncmp(url, "http://", 7))
        return -1;
    const char * pos = url + 7;
    const char * sl  = strchr(pos, '/');
    const char * end = sl ? sl : pos + strlen(pos);
    const char * col = (const char *) memchr(pos, ':', (size_t) (end - pos));
    size_t hl = (size_t) (col ? (size_t) (col - pos) : (size_t) (end - pos));
    if (hl == 0 || hl >= hcap)
        return -1;
    memcpy(host, pos, hl);
    host[hl] = 0;
    *port    = 80;
    if (col)
    {
        long pv;
        if (cli_num(col + 1, 65535, &pv) || pv == 0)
            return -1;
        *port = (uint16_t) pv;
    }
    snprintf(path, pcap, "%s", sl ? sl : "/");
    return 0;
}

/* drop the HTTP header block: terminated CRLF CRLF, bare LF LF tolerated
 * (docs/torspec/spec/dir-spec/standards-compliance.md; same rule the facade
 * applies to clearnet GETs) */
static void
strip_headers (char * buf, size_t * len)
{
    for (size_t k = 0; k + 1 < *len; k++)
    {
        size_t cut = 0;
        if (buf[k] == '\n' && buf[k + 1] == '\n')
            cut = k + 2;
        else if (buf[k] == '\r' && k + 3 < *len && buf[k + 1] == '\n' &&
                 buf[k + 2] == '\r' && buf[k + 3] == '\n')
            cut = k + 4;
        if (cut)
        {
            memmove(buf, buf + cut, *len - cut);
            *len -= cut;
            return;
        }
    }
}

static void
usage (void)
{
    fprintf(stderr,
            "usage: tormin [options]\n"
            "  --socks IP:PORT   serve SOCKS5 (default 127.0.0.1:9150)\n"
            "  --fetch URL       GET http://host[:port][/path] via Tor, print\n"
            "                    the page; an http://<name>.onion[/path] URL\n"
            "                    is fetched through the v3 onion client\n"
            "  --resolve HOST    print IPv4 resolved by the exit via Tor\n"
            "  --build-only      bootstrap + circuit, then stay alive\n"
            "  --timeout MS      global timeout (ms, default 120000)\n"
            "  --trace cells|wire   protocol tracing (stderr, debug level)\n"
            "  -q / -v           quiet / verbose\n");
}

int
main (int argc, char ** argv)
{
    tormin_set_interfaces(&tormin_interfaces_reference);
    int         build_only = 0, timeout = 120000, rc = 1;
    const char *socks_ep = NULL, *fetch_url = NULL, *resolve_host = NULL;
    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "--socks"))
            socks_ep = (i + 1 < argc) ? argv[++i] : "127.0.0.1:9150";
        else if (!strcmp(argv[i], "--fetch"))
            fetch_url = (i + 1 < argc) ? argv[++i] : NULL;
        else if (!strcmp(argv[i], "--resolve"))
            resolve_host = (i + 1 < argc) ? argv[++i] : NULL;
        else if (!strcmp(argv[i], "--build-only"))
            build_only = 1;
        else if (!strcmp(argv[i], "--timeout"))
        {
            long tv;
            if (i + 1 >= argc || cli_num(argv[i + 1], 600000, &tv))
            {
                fprintf(stderr, "bad --timeout value\n");
                return 2;
            }
            timeout = (int) tv;
            i++;
        }
        else if (!strcmp(argv[i], "--trace"))
        {
            const char * word = (i + 1 < argc) ? argv[++i] : NULL;
            if (word && !strcmp(word, "cells"))
                tormin_set_trace(TORMIN_TRACE_CELLS);
            else if (word && !strcmp(word, "wire"))
                tormin_set_trace(TORMIN_TRACE_WIRE);
            else
            {
                usage();
                return 2;
            }
        }
        else if (!strcmp(argv[i], "-q"))
            tormin_set_log_level(TORMIN_LOG_SILENT);
        else if (!strcmp(argv[i], "-v"))
            tormin_set_log_level(TORMIN_LOG_DEBUG);
        else
        {
            usage();
            return 2;
        }
    }
    if (!socks_ep && !fetch_url && !resolve_host && !build_only)
        socks_ep = "127.0.0.1:9150";

    if (tormin_init())
    {
        fprintf(stderr, "tormin_init failed\n");
        return 1;
    }
    fprintf(stderr, "%s bootstrapping...\n", tormin_version());
    tormin * client = tormin_new();
    if (!client)
    {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    /* Option dispatch. A failed step breaks out of the block and falls
       through to the shared cleanup below (the old jump-to-done label). */
    do
    {
        if (fetch_url || resolve_host)
        {
            if (tormin_bootstrap(client, timeout))
            {
                fprintf(stderr, "bootstrap failed: %s\n",
                        tormin_last_error(client) ? tormin_last_error(client)
                                                  : "?");
                break;
            }
        }
        if (fetch_url)
        {
            char     host[256], path[1024];
            uint16_t port = 80;
            char     body[65536];
            int      status = 0;
            if (url_split(fetch_url, host, sizeof host, &port, path,
                          sizeof path))
            {
                fprintf(stderr, "malformed --fetch URL (http://host[/path])\n");
                rc = 2;
                break;
            }
            size_t hlen  = strlen(host);
            int    onion = hlen > 6 && !strcmp(host + hlen - 6, ".onion");
            if (onion)
            {
                /* v3 onion service end to end (ADR-012; the tor-spec book
                 * for circuits/streams, rend-spec for the introduction and
                 * rendezvous handshakes): blinded HSDir fetch, hs-ntor,
                 * then the same stream API as clearnet. */
                tormin_onion * rend = tormin_onion_open(client, host, timeout);
                if (!rend)
                {
                    fprintf(stderr, "onion open failed: %s\n",
                            tormin_last_error(client)
                                ? tormin_last_error(client)
                                : "?");
                    break;
                }
                tormin_stream * stream =
                    tormin_onion_connect(rend, port, timeout);
                if (!stream)
                {
                    fprintf(stderr, "onion connect failed: %s\n",
                            tormin_last_error(client)
                                ? tormin_last_error(client)
                                : "?");
                    tormin_onion_close(rend);
                    break;
                }
                char req[1500];
                int  rl  = snprintf(req, sizeof req,
                                    "GET %s HTTP/1.0\r\nHost: %s\r\n"
                                      "User-Agent: tormin\r\n"
                                      "Connection: close\r\n\r\n",
                                    path, host);
                int  err = rl < 0 || rl >= (int) sizeof req;
                int  n   = 0;
                if (!err && tormin_stream_write(stream, req, rl, &n, timeout))
                    err = 1;
                size_t total = 0;
                while (!err && total < sizeof body - 1)
                {
                    int got = 0;
                    if (tormin_stream_read(stream, body + total,
                                           (int) (sizeof body - 1 - total),
                                           &got, timeout))
                        break; /* read error: print what arrived */
                    if (got <= 0)
                        break; /* EOF */
                    total += (size_t) got;
                }
                body[total] = 0;
                if (err)
                    fprintf(stderr, "onion fetch failed: %s\n",
                            tormin_last_error(client)
                                ? tormin_last_error(client)
                                : "stream write");
                else
                {
                    strip_headers(body, &total);
                    fwrite(body, 1, total, stdout);
                    fflush(stdout);
                    rc = 0;
                }
                tormin_stream_close(stream);
                tormin_onion_close(rend);
            }
            else
            {
                if (tormin_http_get(client, fetch_url, body, (int) sizeof body,
                                    &status, timeout))
                {
                    fprintf(stderr, "fetch failed (status %d): %s\n", status,
                            tormin_last_error(client)
                                ? tormin_last_error(client)
                                : "?");
                    break;
                }
                fputs(body, stdout);
                fflush(stdout);
                rc = 0; /* the fetch/resolve success paths must report 0
                         * (audit fix 1a: rc stayed 1 even on a good page) */
            }
        }
        else if (resolve_host)
        {
            char ip[16];
            if (tormin_resolve(client, resolve_host, ip, (int) sizeof ip,
                               timeout))
            {
                fprintf(stderr, "resolve failed: %s\n",
                        tormin_last_error(client) ? tormin_last_error(client)
                                                  : "?");
                break;
            }
            printf("%s\n", ip);
            rc = 0; /* resolve success reports 0 (audit fix 1a) */
        }
        else if (build_only)
        {
            if (tormin_build_circuit(client, 0, timeout))
            {
                fprintf(stderr, "circuit build failed\n");
                break;
            }
            fprintf(stderr, "circuit ready; Ctrl-C to exit\n");
            for (;;)
                Sleep(1000);
        }
        if (socks_ep)
        {
            char         ip[64];
            uint16_t     port  = 9150;
            const char * colon = strrchr(socks_ep, ':');
            if (colon)
            {
                size_t il = (size_t) (colon - socks_ep);
                if (il >= sizeof ip)
                    il = sizeof ip - 1;
                memcpy(ip, socks_ep, il);
                ip[il] = 0;
                long pv;
                if (cli_num(colon + 1, 0xFFFF /* max uint16 port */, &pv))
                {
                    fprintf(stderr, "bad --socks port\n");
                    rc = 2;
                    break;
                }
                port = (uint16_t) pv;
            }
            else
            {
                size_t el = strlen(socks_ep);
                if (el >= sizeof ip)
                    el = sizeof ip - 1;
                memcpy(ip, socks_ep, el);
                ip[el] = 0;
            }
            rc = tormin_serve_socks(client, ip, port) ? 1 : 0;
        }
    } while (0);
    tormin_free(client);
    return rc;
}
