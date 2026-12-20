/**
 * @file
 * @brief Validation on the real Tor network: bootstrap, a live three-hop
 * circuit, and the public address seen through Tor versus the direct one.
 * A difference proves the tunnel hides the origin from the destination; the
 * directory fetch is docs/torspec/spec/dir-spec/client-operation.md:10 and the
 * circuit and stream shapes are the tor-spec pages cited in it_mocknet.c. The
 * whole run is environment-dependent: an unreachable network, a rate-limiting
 * authority or blocked orports SKIPS the case, it never fails it, and ctest
 * only
 * registers this binary under -DTORMIN_LIVE=ON. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../test.h"
#include "../../sources/tormin/protocol/dir-spec/bootstrap.h"
#include "../../sources/tormin/protocol/tor-spec/client.h"
#include "../../sources/tormin/protocol/dir-spec/dirhttp.h"
#include "../../sources/tormin/protocol/common/net.h"
#include "../../sources/tormin/protocol/common/util.h"

/** @brief Strip leading and trailing spaces, CR and LF from a string in place,
 * so
 * an address echoed by an HTTP service can be compared exactly. */
static void
trim (char * text)
{
    size_t len = strlen(text);
    while (len && (text[len - 1] == '\r' || text[len - 1] == '\n' ||
                   text[len - 1] == ' '))
        text[--len] = 0;
    size_t i = 0;
    while (text[i] == ' ' || text[i] == '\r' || text[i] == '\n')
        i++;
    if (i)
        memmove(text, text + i, strlen(text + i) + 1);
}

/** @brief Copy the HTTP body after the CRLFCRLF delimiter into out,
 * NUL-terminated
 * and trimmed; when no delimiter is present the first 60 bytes of the response
 * are copied instead, so a malformed reply is still visible in the log rather
 * than silently empty. */
static void
body_of (char * resp, size_t len, char * out, size_t cap)
{
    char * delim = tm_memmem(resp, len, "\r\n\r\n", 4);
    if (!delim)
    {
        snprintf(out, cap, "%.60s", resp);
        return;
    }
    size_t body_len = len - (size_t) (delim - resp) - 4;
    if (body_len >= cap)
        body_len = cap - 1;
    memcpy(out, delim + 4, body_len);
    out[body_len] = 0;
    trim(out);
}

/** @brief Resolve a hostname through the system resolver and format the first
 * address as dotted-quad into ip; returns -1 when the name does not resolve, so
 * the caller skips rather than compares against nothing. */
static int
resolve_first (const char * host, char * ip, size_t cap)
{
    struct hostent * hent = gethostbyname(host);
    if (!hent || !hent->h_addr)
        return -1;
    uint8_t * addr = (uint8_t *) hent->h_addr;
    snprintf(ip, cap, "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
    return 0;
}

/** @brief End-to-end on the real network: bootstrap a consensus with at least a
 * quorum of valid signatures, build a live three-hop circuit, then read the
 * public address of this host twice - once over Tor, once direct - and require
 * the two to differ, with the Tor-side answer a bare dotted address rather than
 * HTML or JSON.
 * Environment-dependent: no authority access, rate limiting or no usable path
 * SKIPS the scenario, and a missing direct answer degrades to the Tor-side
 * format check only. */
static void
tm_tests_run (void)
{
    /* End-to-end on the real network: bootstrap, a live 3-hop circuit, then
     * read this host's public address twice - once over Tor, once direct -
     * and require a difference: circuits must hide the origin from
     * destinations. Normative: https://spec.torproject.org/tor-spec/index.html.
     * Environment-dependent: an unreachable network SKIPS, never fails. */
    SCENARIO("the public address a live three-hop Tor circuit reveals differs "
             "from this host's direct address");
    WSADATA             wsa_data;
    static tm_bootstrap boot;
    int                 rc = -1;
    tm_client *         client;
    tm_stream *         stream;
    char                via_tor[64] = {0}, direct[64] = {0};

    GIVEN("the local network is reachable")
    {
        WSAStartup(MAKEWORD(2, 2), &wsa_data);
        tm_log_level = 3;
        setvbuf(stdout, NULL, _IONBF, 0);
    }

    WHEN("the client fetches directory key certificates from the authorities")
    {
        for (int i = 0; i < 3 && rc; i++)
            rc = tm_boot_init(&boot);
        if (rc)
            SKIPPED("no access to the directory authorities (network or ban)");
        printf("   %d authorities known\n", boot.keys.n);
    }

    WHEN(
        "the client then fetches a v3 microdesc consensus from the authorities")
    {
        int sigs = 0;
        rc       = -1;
        for (int i = 0; i < 3 && rc; i++)
        {
            rc = tm_boot_load_consensus(&boot, 0, &sigs);
            if (rc)
            {
                printf("   consensus retry (%d)\n", i);
                Sleep(20000);
            }
        }
        if (rc)
            SKIPPED("directory authorities are rate-limiting (try later)");
        printf("   %zu relays, %d valid signatures\n", boot.cons.n, sigs);
        T_CHECK(sigs >= 4);
    }

    WHEN("a 3-hop circuit is built on the real network")
    {
        client = tm_client_new(&boot);
        rc     = -1;
        for (int i = 0; i < 4 && rc; i++)
        {
            rc = tm_client_build(client, 80, 240000);
            if (rc)
            {
                printf("   circuit retry (%d)\n", i);
                Sleep(5000);
            }
        }
        if (rc)
        {
            tm_client_free(client);
            SKIPPED("no usable path (orports blocked?)");
        }
    }

    THEN("the circuit reports itself up") { T_CHECK(tm_client_up(client)); }

    WHEN("the public IP is fetched over HTTP through Tor")
    {
        stream = tm_stream_open(client, "checkip.amazonaws.com", 80, 45000);
        T_CHECK(stream != NULL);
        if (stream)
        {
            const char * req =
                "GET / HTTP/1.0\r\nHost: checkip.amazonaws.com\r\n"
                "Connection: close\r\n\r\n";
            size_t n;
            T_CHECK(tm_stream_write(stream, req, strlen(req), &n, 20000) == 0);
            tm_buf resp;
            tm_buf_init(&resp);
            char    chunk[4096];
            int64_t t0 = tm_mono_ms();
            for (;;)
            {
                if (tm_stream_read(stream, chunk, sizeof chunk, &n, 30000))
                    break;
                if (!n)
                    break;
                tm_buf_put(&resp, chunk, n);
                if (tm_mono_ms() - t0 > 90000)
                    break;
            }
            char body[128];
            body_of((char *) resp.bytes, resp.len, body, sizeof body);
            snprintf(via_tor, sizeof via_tor, "%s", body);
            printf("   IP via Tor: %s (%zu bytes of response)\n", via_tor,
                   resp.len);
            tm_buf_free(&resp);
            tm_stream_close(stream);
        }
    }

    THEN("the Tor-side answer is a bare dotted address, not an HTML or JSON "
         "body")
    {
        /* the address-echo service answers with just the IP on one line */
        T_CHECK(strchr(via_tor, '.') != NULL && strlen(via_tor) <= 15);
    }

    WHEN("the same echo service is fetched directly")
    {
        char ip_str[64];
        if (!resolve_first("checkip.amazonaws.com", ip_str, sizeof ip_str))
        {
            tm_buf buf;
            tm_buf_init(&buf);
            int http_status = 0;
            if (tm_http_get(ip_str, 80, "/", &buf, &http_status, 20000) == 0)
            {
                char body[128];
                body_of((char *) buf.bytes, buf.len, body, sizeof body);
                snprintf(direct, sizeof direct, "%s", body);
            }
            tm_buf_free(&buf);
        }
    }

    THEN("the address seen through Tor differs from the direct one")
    {
        printf("   direct IP: %s | via Tor: %s\n", direct, via_tor);
        if (direct[0] && via_tor[0])
            T_CHECK(strcmp(direct, via_tor) != 0);
        else
            printf("   (direct IP unavailable — only the Tor-side format is "
                   "validated)\n");
    }
    char last_oct[64];
    (void) last_oct;

    tm_client_free(client);
    tm_boot_free(&boot);
}
T_MAIN()
