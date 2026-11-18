/* tormin — CLI: bootstrap + circuit + SOCKS5 or HTTP fetch via Tor */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <crtdbg.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/util.h"
#include "tormin/proto.h"
#include "tormin/bootstrap.h"
#include "tormin/client.h"
#include "tormin/socks.h"
#include "tormin/net.h"

static void usage(void) {
    fprintf(stderr, "usage: tormin [options]\n"
                    "  --socks IP:PORT   serve SOCKS5 (default 127.0.0.1:9150)\n"
                    "  --fetch URL       GET http://host[:port][/path] via Tor, print\n"
                    "  --resolve HOST    print IPv4 resolved by the exit via Tor\n"
                    "  --build-only      bootstrap + circuit, then stay alive\n"
                    "  --timeout MS      global timeout (ms, default "
                    "120000)\n"
                    "  --trace cells|wire   protocol tracing (stderr, debug level)\n"
                    "  -q / -v           quiet / verbose\n");
}

static int parse_http_url(const char *url, char *host, size_t hcap, uint16_t *port, char *path,
                          size_t pcap) {
    if (strncmp(url, "http://", 7)) {
        fprintf(stderr, "only http:// supported\n");
        return -1;
    }
    const char *p = url + 7;
    const char *sl = strchr(p, '/');
    const char *end = sl ? sl : p + strlen(p);
    const char *col = memchr(p, ':', (size_t)(end - p));
    size_t hlen = (size_t)(col ? col : end) - (size_t)p;
    if (hlen == 0 || hlen >= hcap) return -1;
    memcpy(host, p, hlen);
    host[hlen] = 0;
    *port = col ? (uint16_t)atoi(col + 1) : 80;
    snprintf(path, pcap, "%s", sl ? sl : "/");
    return 0;
}

static int fetch_via_tor(tm_client *cl, const char *host, uint16_t port, const char *path) {
    tm_stream *st = tm_stream_open(cl, host, port, OPEN_STREAM_WAIT_MS);
    if (!st) {
        fprintf(stderr, "failed to open stream to %s:%u\n", host, port);
        return -1;
    }
    char req[1024];
    int rl = snprintf(req, sizeof req,
                      "GET %s HTTP/1.0\r\nHost: %s\r\n"
                      "User-Agent: tormin-mvp\r\nConnection: close\r\n\r\n",
                      path, host);
    size_t n;
    if (tm_stream_write(st, req, (size_t)rl, &n, STREAM_WRITE_WAIT_MS)) {
        fprintf(stderr, "write failed\n");
        tm_stream_close(st);
        return -1;
    }
    uint8_t buf[RECV_BUF];
    size_t total = 0;
    for (;;) {
        if (tm_stream_read(st, buf, sizeof buf, &n, STREAM_READ_WAIT_MS)) {
            fprintf(stderr, "read timeout\n");
            tm_stream_close(st);
            return -1;
        }
        if (!n) break;
        fwrite(buf, 1, n, stdout);
        total += n;
    }
    tm_stream_close(st);
    fprintf(stderr, "(%zu bytes via Tor)\n", total);
    return 0;
}

static void tm_nocrashui(void) {
#if defined(_MSC_VER)
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    _set_abort_behavior(0, _WRITE_ABORT_MSG);
#endif
}

int main(int argc, char **argv) {
    tm_nocrashui();
    const char *socks_ep = NULL, *fetch_url = NULL, *resolve_host = NULL;
    int build_only = 0, timeout = CLI_DEFAULT_TIMEOUT_MS;
    tm_log_level = 2;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--socks"))
            socks_ep = argv[++i];
        else if (!strcmp(argv[i], "--fetch"))
            fetch_url = argv[++i];
        else if (!strcmp(argv[i], "--resolve"))
            resolve_host = argv[++i];
        else if (!strcmp(argv[i], "--build-only"))
            build_only = 1;
        else if (!strcmp(argv[i], "--timeout"))
            timeout = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--trace")) {
            const char *w = (i + 1 < argc) ? argv[++i] : NULL;
            if (w && !strcmp(w, "cells"))
                tm_trace |= TM_TRACE_CELLS;
            else if (w && !strcmp(w, "wire"))
                tm_trace |= TM_TRACE_WIRE;
            else {
                usage();
                return 2;
            }
        } else if (!strcmp(argv[i], "-q"))
            tm_log_level = 1;
        else if (!strcmp(argv[i], "-v"))
            tm_log_level = 3;
        else {
            usage();
            return 2;
        }
    }
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    tm_bootstrap boot;
    fprintf(stderr, "bootstrap: fetching authority key-certs...\n");
    if (tm_boot_init(&boot)) {
        fprintf(stderr, "failed to fetch key-certificates\n");
        return 1;
    }
    int sigs = 0;
    fprintf(stderr, "bootstrap: fetching consensus...\n");
    if (tm_boot_load_consensus(&boot, timeout, &sigs)) {
        fprintf(stderr, "consensus failed (valid sigs=%d)\n", sigs);
        return 1;
    }
    fprintf(stderr, "consensus: %zu relays, %d valid signatures\n", boot.cons.n, sigs);

    tm_client *cl = tm_client_new(&boot);
    if (!fetch_url && !resolve_host) build_only = build_only || 1;
    int want = 80;
    if (fetch_url) {
        char h[ADDR_BUF], p[URL_BUF];
        uint16_t pt;
        if (parse_http_url(fetch_url, h, sizeof h, &pt, p, sizeof p)) return 2;
        want = pt;
    }
    fprintf(stderr, "building 3-hop circuit (guard -> middle -> exit)...\n");
    if (tm_client_build(cl, (uint16_t)want, timeout)) {
        fprintf(stderr, "failed to build a circuit\n");
        return 1;
    }

    int rc = 0;
    if (resolve_host) {
        uint8_t ip[4];
        if (tm_client_resolve(cl, resolve_host, ip, RESOLVE_WAIT_MS)) {
            fprintf(stderr, "resolve failed\n");
            rc = 1;
        } else
            printf("%u.%u.%u.%u\n", ip[0], ip[1], ip[2], ip[3]);
    } else if (fetch_url) {
        char h[ADDR_BUF], p[URL_BUF];
        uint16_t pt;
        parse_http_url(fetch_url, h, sizeof h, &pt, p, sizeof p);
        rc = fetch_via_tor(cl, h, pt, p) ? 1 : 0;
    } else if (socks_ep) {
        char ipb[64];
        int sport = 9150; /* default endpoint, see usage() */
        const char *colon = strrchr(socks_ep, ':');
        if (colon) {
            size_t il = (size_t)(colon - socks_ep);
            if (il >= sizeof ipb) il = sizeof ipb - 1;
            memcpy(ipb, socks_ep, il);
            ipb[il] = 0;
            sport = atoi(colon + 1);
        } else {
            size_t el = strlen(socks_ep);
            if (el >= sizeof ipb) el = sizeof ipb - 1;
            memcpy(ipb, socks_ep, el);
            ipb[el] = 0;
        }
        uint16_t got = 0;
        tm_sock l = tm_listen(ipb, (uint16_t)sport, &got);
        if (l == TM_SOCK_BAD) {
            fprintf(stderr, "listen %s:%d failed\n", ipb, sport);
            return 1;
        }
        tm_socks *sk = tm_socks_new(cl);
        fprintf(stderr, "SOCKS5 on %s:%u (Ctrl-C to quit)\n", ipb, got);
        for (;;) {
            if (tm_socks_serve_once(sk, l, 1000) < 0) {
                fprintf(stderr, "socks loop error\n");
                break;
            }
        }
        tm_socks_free(sk);
        tm_sock_close(l);
    } else {
        fprintf(stderr, "circuit ready (destroy in 3s)\n");
        Sleep(3000);
    }
    tm_client_destroy_circuit(cl);
    tm_client_free(cl);
    tm_boot_free(&boot);
    return rc;
}
