/* tormin - CLI front-end. Uses ONLY the public API (tormin/tormin.h). */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"

static void usage(void) {
    fprintf(stderr, "usage: tormin [options]\n"
                    "  --socks IP:PORT   serve SOCKS5 (default 127.0.0.1:9150)\n"
                    "  --fetch URL       GET http://host[:port][/path] via Tor, print\n"
                    "  --resolve HOST    print IPv4 resolved by the exit via Tor\n"
                    "  --build-only      bootstrap + circuit, then stay alive\n"
                    "  --timeout MS      global timeout (ms, default 120000)\n"
                    "  --trace cells|wire   protocol tracing (stderr, debug level)\n"
                    "  -q / -v           quiet / verbose\n");
}

int main(int argc, char **argv) {
    int build_only = 0, timeout = 120000, rc = 1;
    const char *socks_ep = NULL, *fetch_url = NULL, *resolve_host = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--socks"))
            socks_ep = (i + 1 < argc) ? argv[++i] : "127.0.0.1:9150";
        else if (!strcmp(argv[i], "--fetch"))
            fetch_url = (i + 1 < argc) ? argv[++i] : NULL;
        else if (!strcmp(argv[i], "--resolve"))
            resolve_host = (i + 1 < argc) ? argv[++i] : NULL;
        else if (!strcmp(argv[i], "--build-only"))
            build_only = 1;
        else if (!strcmp(argv[i], "--timeout"))
            timeout = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--trace")) {
            const char *w = (i + 1 < argc) ? argv[++i] : NULL;
            if (w && !strcmp(w, "cells"))
                tormin_set_trace(TORMIN_TRACE_CELLS);
            else if (w && !strcmp(w, "wire"))
                tormin_set_trace(TORMIN_TRACE_WIRE);
            else {
                usage();
                return 2;
            }
        } else if (!strcmp(argv[i], "-q"))
            tormin_set_log_level(TORMIN_LOG_SILENT);
        else if (!strcmp(argv[i], "-v"))
            tormin_set_log_level(TORMIN_LOG_DEBUG);
        else {
            usage();
            return 2;
        }
    }
    if (!socks_ep && !fetch_url && !resolve_host && !build_only) socks_ep = "127.0.0.1:9150";

    if (tormin_init()) {
        fprintf(stderr, "tormin_init failed\n");
        return 1;
    }
    fprintf(stderr, "%s bootstrapping...\n", tormin_version());
    tormin *t = tormin_new();
    if (!t) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (fetch_url || resolve_host) {
        if (tormin_bootstrap(t, timeout)) {
            fprintf(stderr, "bootstrap failed: %s\n",
                    tormin_last_error(t) ? tormin_last_error(t) : "?");
            goto done;
        }
    }
    if (fetch_url) {
        char body[16384];
        int status = 0;
        if (tormin_http_get(t, fetch_url, body, (int)sizeof body, &status, timeout)) {
            fprintf(stderr, "fetch failed (status %d): %s\n", status,
                    tormin_last_error(t) ? tormin_last_error(t) : "?");
            goto done;
        }
        fputs(body, stdout);
        fflush(stdout);
    } else if (resolve_host) {
        char ip[16];
        if (tormin_resolve(t, resolve_host, ip, (int)sizeof ip, timeout)) {
            fprintf(stderr, "resolve failed: %s\n",
                    tormin_last_error(t) ? tormin_last_error(t) : "?");
            goto done;
        }
        printf("%s\n", ip);
    } else if (build_only) {
        if (tormin_build_circuit(t, 0, timeout)) {
            fprintf(stderr, "circuit build failed\n");
            goto done;
        }
        fprintf(stderr, "circuit ready; Ctrl-C to exit\n");
        for (;;)
            Sleep(1000);
    }
    if (socks_ep) {
        char ip[64];
        uint16_t port = 9150;
        const char *colon = strrchr(socks_ep, ':');
        if (colon) {
            size_t il = (size_t)(colon - socks_ep);
            if (il >= sizeof ip) il = sizeof ip - 1;
            memcpy(ip, socks_ep, il);
            ip[il] = 0;
            port = (uint16_t)atoi(colon + 1);
        } else {
            size_t el = strlen(socks_ep);
            if (el >= sizeof ip) el = sizeof ip - 1;
            memcpy(ip, socks_ep, el);
            ip[el] = 0;
        }
        rc = tormin_serve_socks(t, ip, port) ? 1 : 0;
    }
done:
    tormin_free(t);
    return rc;
}
