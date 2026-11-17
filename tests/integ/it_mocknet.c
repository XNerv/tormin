/* it_mocknet — integration: bootstrap on the mock network, a 3-hop ntor
   circuit, DATA/END streams via SOCKS and the direct API, RESOLVE. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"
#include "tormin/mocknet.h"
#include "tormin/bootstrap.h"
#include "tormin/dirhttp.h"
#include "tormin/client.h"
#include "tormin/socks.h"
#include "tormin/net.h"

typedef struct { char req[64]; char expect[64]; tm_socks *s; tm_sock l; volatile int done; } socks_arg;

static DWORD WINAPI socks_thread(void *p) {
    socks_arg *a = p;
    for (int i = 0; i < 2000 && !a->done; i++) {
        int r = tm_socks_serve_once(a->s, a->l, 5);
        if (r == 1) a->done = 1;
    }
    return 0;
}

static void tm_tests_run(void) {
    tm_mocknet *m;
    static tm_dir ovr[1];
    tm_bootstrap b;
    int sigs = 0;
    tm_client *c;
    tm_stream *st;
    char portstr[8];
    uint8_t ip4[4] = {0};
    int rr;
    uint16_t sp = 0;
    tm_sock sl;
    tm_socks *sk;
    socks_arg sa = {0};
    HANDLE th;
    tm_conn cc;
    char rep[2] = {0}, br[12] = {0};
    int got = 0;
    char rb[256] = {0};
    size_t rn = 0;
    const char *http_req = "GET / HTTP/1.0\r\nHost: echo\r\n\r\n";

    /* dir-spec/general-use-http-urls.md */
    SCENARIO("the mock network starts and stands in for a directory");
    GIVEN("a mock network of three relays") {
        tm_mockcfg cfg = { NULL, 3 };
        m = tm_mocknet_start(&cfg);
        T_CHECK(m != NULL);
    }
    if (!m) return;
    WHEN("its directory address is installed as the client's override") {
        ovr[0].ip = tm_mocknet_dir_ip(m);
        ovr[0].port = tm_mocknet_dir_port(m);
        tm_dir_set_overrides(ovr, 1);
    }

    /* dir-spec/client-operation.md#download-ns */
    SCENARIO("bootstrap against the mock network directory");
    WHEN("the client fetches its keys and a consensus") {
        T_CHECK(tm_boot_init(&b) == 0);            /* keys via dir mock */
        T_CHECK(tm_boot_load_consensus(&b, 0, &sigs) == 0);
    }
    THEN("the mock consensus arrives with at least one valid signature") {
        T_CHECK(sigs >= 1);
        T_CHECK(b.cons.n == 3);
        printf("   relays=%zu signatures=%d echo=%u\n", b.cons.n, sigs, tm_mocknet_echo_port(m));
    }

    /* tor-spec/create-created-cells.md#ntor; tor-spec/create-created-cells.md#EXTEND */
    SCENARIO("a 3-hop ntor/EXTEND2 circuit builds");
    WHEN("the client extends through guard, middle and exit") {
        c = tm_client_new(&b);
        T_CHECK(tm_client_build(c, 80, 90000) == 0);
    }
    THEN("the circuit reports itself up") {
        T_CHECK(tm_client_up(c));
    }

    /* tor-spec/opening-streams.md */
    SCENARIO("a direct stream echoes bytes through the 3-hop circuit");
    WHEN("a stream is opened to the mock echo port") {
        snprintf(portstr, sizeof portstr, "%u", tm_mocknet_echo_port(m));
        st = tm_stream_open(c, "127.0.0.1", (uint16_t)atoi(portstr), 30000);
        T_CHECK(st != NULL);
    }
    THEN("the payload comes back byte for byte") {
        if (st) {
            const char *msg = "PING-ATRAVES-DO-TOR-MOCK\n";
            size_t n, w;
            T_CHECK(tm_stream_write(st, msg, strlen(msg), &w, 10000) == 0);
            char buf[64] = {0};
            T_CHECK(tm_stream_read(st, buf, sizeof buf - 1, &n, 15000) == 0);
            T_EQINT(n, strlen(msg));
            T_EQBIN(buf, msg, n);
            tm_stream_close(st);
        }
    }

    /* tor-spec/remote-hostname-lookup.md */
    SCENARIO("RESOLVE answers on the circuit (exit resolve)");
    WHEN("the exit resolves a hostname") {
        rr = tm_client_resolve(c, "localhost", ip4, 20000);
    }
    THEN("the resolution succeeds and the address is logged") {
        T_CHECK(rr == 0);
        if (rr == 0) printf("   localhost -> %u.%u.%u.%u\n", ip4[0], ip4[1], ip4[2], ip4[3]);
    }

    /* socks-extensions.md */
    SCENARIO("a SOCKS5 CONNECT works end to end");
    GIVEN("a SOCKS server on a local port with the circuit behind it") {
        sl = tm_listen("127.0.0.1", 0, &sp);
        T_CHECK(sl != TM_SOCK_BAD);
        sk = tm_socks_new(c);
        sa.s = sk; sa.l = sl;
        th = CreateThread(NULL, 0, socks_thread, &sa, 0, NULL);
        Sleep(20);
    }
    WHEN("a raw socket connects to it and sends the SOCKS greeting") {
        /* SOCKS client: CONNECT 127.0.0.1:echo */
        T_CHECK(tm_conn_connect_nb(&cc, "127.0.0.1", sp) == 0 || cc.fd != TM_SOCK_BAD);
        for (int i = 0; i < 100 && tm_conn_connect_poll(&cc) == 0; i++) Sleep(2);
        T_EQINT(tm_conn_connect_poll(&cc), 1);
        char greet[3] = {5, 1, 0};
        send((SOCKET)cc.fd, greet, 3, 0);
        for (int i = 0; i < 500 && recv((SOCKET)cc.fd, rep, 2, 0) <= 0; i++) Sleep(4);
    }
    THEN("the greeting is accepted with no authentication") {
        T_EQINT(rep[0], 5); T_EQINT(rep[1], 0);
    }
    WHEN("a CONNECT to the echo port is requested") {
        uint16_t ep = tm_mocknet_echo_port(m);
        char req[10] = {5, 1, 0, 1, 127, 0, 0, 1, (char)(ep >> 8), (char)ep};
        send((SOCKET)cc.fd, req, 10, 0);
        got = 0; int t0 = (int)tm_mono_ms();
        while (got < 10 && tm_mono_ms() - t0 < 30000) {
            int r = recv((SOCKET)cc.fd, br + got, (int)(sizeof br - 1 - got), 0);
            if (r > 0) got += r;
            else Sleep(5);
        }
    }
    THEN("the success reply arrives") {
        T_CHECK(got >= 10);
        T_EQINT(br[0], 5); T_EQINT(br[1], 0);
    }
    WHEN("an HTTP request is piped through the established connection") {
        if (got >= 10) {
            send((SOCKET)cc.fd, http_req, (int)strlen(http_req), 0);
            rn = 0;
            int64_t t1 = tm_mono_ms();
            while (rn < strlen(http_req) && tm_mono_ms() - t1 < 20000) {
                int r = recv((SOCKET)cc.fd, rb + rn, (int)(sizeof rb - 1 - rn), 0);
                if (r > 0) rn += (size_t)r;
                else Sleep(5);
            }
        }
    }
    THEN("the echo service returns the request verbatim") {
        if (got >= 10) {
            T_CHECK(rn == strlen(http_req));
            T_EQBIN(rb, http_req, rn);
        }
    }
    closesocket((SOCKET)cc.fd);
    sa.done = 1;
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    tm_sock_close(sl);
    tm_socks_free(sk);

    tm_client_free(c);
    tm_boot_free(&b);
    tm_mocknet_stop(m);
    tm_dir_set_overrides(NULL, 0);
}
T_MAIN()
