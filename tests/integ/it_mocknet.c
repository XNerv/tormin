/* it_mocknet — integração: bootstrap em mocknet, circuito 3-hop ntor,
   streams DATA/END via SOCKS e API direta, RESOLVE */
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
    T_CASE("mocknet: start");
    tm_mockcfg cfg = { NULL, 3 };
    tm_mocknet *m = tm_mocknet_start(&cfg);
    T_CHECK(m != NULL);
    if (!m) return;

    static tm_dir ovr[1];
    ovr[0].ip = tm_mocknet_dir_ip(m);
    ovr[0].port = tm_mocknet_dir_port(m);
    tm_dir_set_overrides(ovr, 1);

    T_CASE("bootstrap na mocknet");
    tm_bootstrap b;
    T_CHECK(tm_boot_init(&b) == 0);            /* keys via dir mock */
    int sigs = 0;
    T_CHECK(tm_boot_load_consensus(&b, 0, &sigs) == 0);
    T_CHECK(sigs >= 1);
    T_CHECK(b.cons.n == 3);
    printf("   relays=%zu assinaturas=%d echo=%u\n", b.cons.n, sigs, tm_mocknet_echo_port(m));

    T_CASE("circuito 3-hop ntor/EXTEND2");
    tm_client *c = tm_client_new(&b);
    T_CHECK(tm_client_build(c, 80, 90000) == 0);
    T_CHECK(tm_client_up(c));

    T_CASE("stream direta: eco de bytes via circuito 3-hop");
    char portstr[8];
    snprintf(portstr, sizeof portstr, "%u", tm_mocknet_echo_port(m));
    tm_stream *st = tm_stream_open(c, "127.0.0.1", (uint16_t)atoi(portstr), 30000);
    T_CHECK(st != NULL);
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

    T_CASE("RESOLVE no circuito (exit resolve)");
    uint8_t ip4[4] = {0};
    int rr = tm_client_resolve(c, "localhost", ip4, 20000);
    T_CHECK(rr == 0);
    if (rr == 0) printf("   localhost → %u.%u.%u.%u\n", ip4[0], ip4[1], ip4[2], ip4[3]);

    T_CASE("SOCKS5 CONNECT de ponta a ponta");
    uint16_t sp = 0;
    tm_sock sl = tm_listen("127.0.0.1", 0, &sp);
    T_CHECK(sl != TM_SOCK_BAD);
    tm_socks *sk = tm_socks_new(c);
    socks_arg sa = {0};
    sa.s = sk; sa.l = sl;
    HANDLE th = CreateThread(NULL, 0, socks_thread, &sa, 0, NULL);
    Sleep(20);
    /* cliente SOCKS: CONNECT 127.0.0.1:echo */
    tm_conn cc;
    T_CHECK(tm_conn_connect_nb(&cc, "127.0.0.1", sp) == 0 || cc.fd != TM_SOCK_BAD);
    for (int i = 0; i < 100 && tm_conn_connect_poll(&cc) == 0; i++) Sleep(2);
    T_EQINT(tm_conn_connect_poll(&cc), 1);
    char greet[3] = {5, 1, 0};
    send((SOCKET)cc.fd, greet, 3, 0);
    char rep[2] = {0};
    for (int i = 0; i < 500 && recv((SOCKET)cc.fd, rep, 2, 0) <= 0; i++) Sleep(4);
    T_EQINT(rep[0], 5); T_EQINT(rep[1], 0);
    uint16_t ep = tm_mocknet_echo_port(m);
    char req[10] = {5, 1, 0, 1, 127, 0, 0, 1, (char)(ep >> 8), (char)ep};
    send((SOCKET)cc.fd, req, 10, 0);
    char br[12] = {0};
    int got = 0, t0 = (int)tm_mono_ms();
    while (got < 10 && tm_mono_ms() - t0 < 30000) {
        int r = recv((SOCKET)cc.fd, br + got, (int)(sizeof br - 1 - got), 0);
        if (r > 0) got += r;
        else Sleep(5);
    }
    T_CHECK(got >= 10);
    T_EQINT(br[0], 5); T_EQINT(br[1], 0);
    if (got >= 10) {
        const char *http_req = "GET / HTTP/1.0\r\nHost: echo\r\n\r\n";
        send((SOCKET)cc.fd, http_req, (int)strlen(http_req), 0);
        char rb[256] = {0};
        size_t rn = 0;
        int64_t t1 = tm_mono_ms();
        while (rn < strlen(http_req) && tm_mono_ms() - t1 < 20000) {
            int r = recv((SOCKET)cc.fd, rb + rn, (int)(sizeof rb - 1 - rn), 0);
            if (r > 0) rn += (size_t)r;
            else Sleep(5);
        }
        T_CHECK(rn == strlen(http_req));
        T_EQBIN(rb, http_req, rn);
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
