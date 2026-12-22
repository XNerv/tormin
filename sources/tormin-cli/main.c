/**
 * @file
 * @brief tormin command line: SOCKS5 server, page fetch, name resolve, circuit
 * probe.
 * An embedder view of the library: it includes only tormin/tormin.h and
 * registers the reference bundle before creating the client (line 154,
 * ADR-013). With no mode flag it serves SOCKS5 on 127.0.0.1:9150 (line
 * 201-202). --fetch, --resolve and --build-only are mutually exclusive;
 * --socks is independent and runs after any of them. A successful
 * --build-only loops forever and never frees the client; every other path
 * that leaves the dispatch block frees it once (line 385). */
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

/** @brief Strict unsigned decimal for argv knobs: digits only, no sign,
 * bounded.
 * The core parser is not visible to a public-API-only consumer
 * (line 13-14, docs/decisions/ADR-013), so the CLI keeps its own.
 * @param text The token to read (in; must begin with a digit).
 * @param max Largest value accepted, such as 65535 for a port (in).
 * @param out The value (out; written only on success).
 * @return 0 when out holds a value in range; -1 on a non-digit first
 * character, a strtol overflow, trailing characters, a negative value,
 * or anything above max (line 20-25). */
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

/** @brief Split an http://host[:port][/path] URL into its parts.
 * The rules the file already stated, unchanged: the scheme must be exactly
 * http://, the port defaults to 80, and a missing path becomes the root
 * (line 37-57).
 * @param url The URL as typed (in; anything not starting with http:// fails).
 * @param host Host portion (out; NUL-terminated, a .onion suffix left for
 * the caller to notice).
 * @param host_cap Size of the host buffer (in; a host of host_cap
 * characters or longer is refused).
 * @param port Port (out; 80 when the URL carries none, never 0).
 * @param path Path with its leading slash (out; the root when absent).
 * @param path_cap Size of the path buffer (in; a longer path is truncated
 * by snprintf, never reported).
 * @return 0 on success; -1 when the scheme is missing, the host is empty or
 * too long, or an explicit port is not a decimal between 1 and 65535
 * (line 37-55). */
static int
url_split (const char * url, char * host, size_t host_cap, uint16_t * port,
           char * path, size_t path_cap)
{
    if (strncmp(url, "http://", 7))
        return -1;
    const char * pos   = url + 7;
    const char * slash = strchr(pos, '/');
    const char * end   = slash ? slash : pos + strlen(pos);
    const char * colon = (const char *) memchr(pos, ':', (size_t) (end - pos));
    size_t       host_len =
        (size_t) (colon ? (size_t) (colon - pos) : (size_t) (end - pos));
    if (host_len == 0 || host_len >= host_cap)
        return -1;
    memcpy(host, pos, host_len);
    host[host_len] = 0;
    *port          = 80;
    if (colon)
    {
        long port_value;
        if (cli_num(colon + 1, 65535, &port_value) || port_value == 0)
            return -1;
        *port = (uint16_t) port_value;
    }
    snprintf(path, path_cap, "%s", slash ? slash : "/");
    return 0;
}

/** @brief Drop the HTTP header block from a response, in place.
 * The block ends at the first bare LF LF or at CRLF CRLF, whichever comes
 * first (line 67-74); the body is moved over it and the length shrinks by
 * what was dropped (line 77-78). With no terminator at all the buffer is
 * left exactly as read. The facade applies the same rule to its own
 * clearnet GETs.
 * @param buf Response buffer (in/out; body moved to its start).
 * @param len Buffer length (in/out; shortened by the bytes dropped). */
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

/** @brief Print the flag summary to stderr.
 * Names only options main() actually parses, including the onion form of
 * - and the 120000 ms default (line 88-97 against line 106-149);
 * called for an unknown flag or a bad --trace word (line 136, 146). */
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

/** @brief Entry point: parse the flags, bootstrap, run one mode, then an
 * optional SOCKS5 server, report.
 * Registers the reference bundle (line 154), parses the flags (line 157-200),
 * defaults to SOCKS5 when no mode was named (line 201-202), bootstraps first
 * for --fetch and --resolve (line 220-229), then runs --fetch - the .onion
 * branch at line 230-309, the clearnet one at line 310-325 - --resolve (line
 * 327-340), or --build-only (line 341-351), which never returns if the circuit
 * builds, and then the SOCKS5 server (line 352-383) when --socks was given or
 * defaulted; a path that leaves the dispatch block frees the client (line 385).
 * @param argc Count of arguments (in).
 * @param argv Arguments (in; valued flags take the next slot).
 * @return 0 when the chosen mode finished cleanly; 1 when init, client
 * allocation, bootstrap, or serve_socks failed; 2 for a bad --timeout or
 * --trace value, an unknown flag, a malformed --fetch URL, or a bad --socks
 * port (line 167-198, 236-242, 364-371). */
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
            long timeout_value;
            if (i + 1 >= argc || cli_num(argv[i + 1], 600000, &timeout_value))
            {
                fprintf(stderr, "bad --timeout value\n");
                return 2;
            }
            timeout = (int) timeout_value;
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
            size_t host_len = strlen(host);
            int onion = host_len > 6 && !strcmp(host + host_len - 6, ".onion");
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
                int  req_len = snprintf(req, sizeof req,
                                        "GET %s HTTP/1.0\r\nHost: %s\r\n"
                                         "User-Agent: tormin\r\n"
                                         "Connection: close\r\n\r\n",
                                        path, host);
                int  err     = req_len < 0 || req_len >= (int) sizeof req;
                int  n       = 0;
                if (!err &&
                    tormin_stream_write(stream, req, req_len, &n, timeout))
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
                size_t ip_len = (size_t) (colon - socks_ep);
                if (ip_len >= sizeof ip)
                    ip_len = sizeof ip - 1;
                memcpy(ip, socks_ep, ip_len);
                ip[ip_len] = 0;
                long port_value;
                if (cli_num(colon + 1, 0xFFFF /* max uint16 port */,
                            &port_value))
                {
                    fprintf(stderr, "bad --socks port\n");
                    rc = 2;
                    break;
                }
                port = (uint16_t) port_value;
            }
            else
            {
                size_t ip_len = strlen(socks_ep);
                if (ip_len >= sizeof ip)
                    ip_len = sizeof ip - 1;
                memcpy(ip, socks_ep, ip_len);
                ip[ip_len] = 0;
            }
            rc = tormin_serve_socks(client, ip, port) ? 1 : 0;
        }
    } while (0);
    tormin_free(client);
    return rc;
}
