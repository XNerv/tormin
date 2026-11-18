/* lt_onion - PHASE B live acceptance on the real Tor network: connect to
 * torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion port 80,
 * send "GET / HTTP/1.0" and require an HTTP response line plus a non-empty
 * body. Registered with ctest only under -DTORMIN_LIVE=ON (like lt_live).
 * Pipeline contract: include/tormin/tormin.h onion API; the failing stage
 * (fetch/decrypt/rendezvous/intro/handshake/stream) is printed verbatim. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"
#include "tormin/tormin.h"
#include "tormin/util.h" /* tm_argc via test.h */

#define ONION_ADDR "torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion"

static void tm_tests_run(void) {
    SCENARIO("a live client reaches the acceptance onion service over v3 rendezvous");
    static char buf[8192];
    WSADATA wd;
    tormin *t = NULL;
    tormin_onion *o = NULL;
    tormin_stream *s = NULL;
    size_t total = 0;
    int attempts = 0, ok = 0;

    GIVEN("the local network is reachable") {
        WSAStartup(MAKEWORD(2, 2), &wd);
        tormin_set_log_level(tm_argc > 1 ? 3 : 2); /* lt_onion.exe -v: debug */
        setvbuf(stdout, NULL, _IONBF, 0);
        T_EQINT(tormin_init(), 0);
    }
    WHEN("the client bootstraps a consensus") {
        t = tormin_new();
        T_CHECK(t != NULL);
        int rc = -1;
        for (int k = 0; k < 3 && rc; k++) {
            rc = tormin_bootstrap(t, 120000);
            if (rc) {
                printf("   bootstrap retry (%d): %s\n", k,
                       tormin_last_error(t) ? tormin_last_error(t) : "?");
                Sleep(15000);
            }
        }
        if (rc) SKIPPED("no access to the directory authorities (network or ban)");
    }
    for (attempts = 1; attempts <= 3 && !ok; attempts++) {
        int64_t t0 = GetTickCount64();
        printf("   --- onion attempt %d ---\n", attempts);
        o = tormin_onion_open(t, ONION_ADDR, 240000);
        if (!o) {
            printf("   OPEN FAILED: %s\n", tormin_last_error(t) ? tormin_last_error(t) : "?");
            if (attempts < 3) Sleep(5000);
            continue;
        }
        printf("   rendezvous established with %s in %lld ms\n", tormin_onion_service_id(o),
               (long long)(GetTickCount64() - t0));
        s = tormin_onion_connect(o, 80, 60000);
        if (!s) {
            printf("   CONNECT FAILED: %s\n",
                   tormin_last_error(t) ? tormin_last_error(t) : "?");
            tormin_onion_close(o);
            o = NULL;
            continue;
        }
        {
            const char *req = "GET / HTTP/1.0\r\nHost: " ONION_ADDR "\r\n\r\n";
            int w = 0, n = 0;
            if (tormin_stream_write(s, req, (int)strlen(req), &w, 30000) ||
                w != (int)strlen(req)) {
                printf("   WRITE FAILED: %s\n",
                       tormin_last_error(t) ? tormin_last_error(t) : "stream write");
                tormin_stream_close(s);
                s = NULL;
                tormin_onion_close(o);
                o = NULL;
                continue;
            }
            total = 0;
            while (total < sizeof buf - 1) {
                if (tormin_stream_read(s, buf + total, (int)(sizeof buf - 1 - total), &n,
                                       25000))
                    break;
                if (n <= 0) break;
                total += (size_t)n;
            }
            buf[total] = 0;
            tormin_stream_close(s);
            s = NULL;
        }
        tormin_onion_close(o);
        o = NULL;
        if (total) {
            ok = 1;
            printf("   response: %zu bytes, first 60:\n   ", total);
            fwrite(buf, 1, total < 60 ? total : 60, stdout);
            printf("\n");
        }
    }
    THEN("the HTTP response line and a non-empty body arrive (or the stage is reported)") {
        T_CHECK(ok);
        if (ok) {
            T_CHECK(strncmp(buf, "HTTP/", 5) == 0);
            T_CHECK(total > 6);
        } else {
            printf("   LAST FAILURE STAGE: %s\n",
                   tormin_last_error(t) ? tormin_last_error(t) : "(no error string)");
        }
    }
    if (t) tormin_free(t);
    tormin_cleanup();
    (void)0;
}

T_MAIN()
