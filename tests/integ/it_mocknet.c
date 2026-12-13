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
#include "../test.h"
#include "../../sources/tormin/protocol/common/util.h"
#include "../support/mocknet.h"
#include "../../sources/tormin/protocol/dir-spec/bootstrap.h"
#include "../../sources/tormin/protocol/dir-spec/dirhttp.h"
#include "../../sources/tormin/protocol/tor-spec/client.h"
#include "../../sources/tormin/protocol/ext-spec/socks.h"
#include "../../sources/tormin/protocol/common/net.h"

typedef struct
{
    char         req[64];
    char         expect[64];
    tm_socks *   socks;
    tm_sock      listener;
    volatile int done;
} socks_arg;

static DWORD WINAPI
socks_thread (void * arg)
{
    socks_arg * args = arg;
    for (int i = 0; i < 2000 && !args->done; i++)
    {
        int rc = tm_socks_serve_once(args->socks, args->listener, 5);
        if (rc == 1)
            args->done = 1;
    }
    return 0;
}

static void
tm_tests_run (void)
{
    tm_mocknet *  mock;
    static tm_dir ovr[1];
    tm_bootstrap  boot;
    int           sigs = 0;
    tm_client *   client;
    tm_stream *   st;
    char          portstr[8];
    uint8_t       ip4[4] = {0};
    int           rr;
    uint16_t      sp = 0;
    tm_sock       sl;
    tm_socks *    sk;
    socks_arg     sa = {0};
    HANDLE        th;
    tm_conn       cc;
    char          rep[2] = {0}, br[12] = {0};
    int           got      = 0;
    char          rb[256]  = {0};
    size_t        rn       = 0;
    const char *  http_req = "GET / HTTP/1.0\r\nHost: echo\r\n\r\n";
    uint8_t       wb[300];
    uint8_t       we[16];
    size_t        wbn = 0, wen = 0;
    char          wwant[300];

    /* The mocknet stands up three in-process relays plus a directory whose
     * address is installed as the client's only override, making every later
     * scenario deterministic and fully offline.
     * Normative:
     * https://spec.torproject.org/dir-spec/general-use-http-urls.html
     * (dir-spec/general-use-http-urls.md) for the directory's HTTP surface. */
    SCENARIO("the mock network starts three relays and stands in for the "
             "client's directory");

    GIVEN("a fresh mock network configuration naming three relays")
    {
        tm_mockcfg cfg = {NULL, 3};
        mock           = tm_mocknet_start(&cfg);
        T_CHECK(mock != NULL);
    }
    if (!mock)
        return;

    WHEN("that directory's address is installed as the client's only override")
    {
        ovr[0].ip   = tm_mocknet_dir_ip(mock);
        ovr[0].port = tm_mocknet_dir_port(mock);
        tm_dir_set_overrides(ovr, 1);
    }

    /* Bootstrap fetches the authority key certificates and then the consensus
     * from the directory over HTTP, checking a quorum of directory signatures
     * before trusting the document. Normative: https://spec.torproject.org/
     * dir-spec/client-operation.md#download-ns: a client that cannot parse
     * the mock document cannot parse the real one either. */
    SCENARIO("bootstrapping against the mock directory yields a consensus "
             "signed by at least one authority");

    GIVEN("the mock directory override installed by the scenario above")
    {
        /* tm_dir_set_overrides already points the client at the mock net */
    }

    WHEN("the client fetches its key certificates and a consensus")
    {
        T_CHECK(tm_boot_init(&boot) == 0); /* keys via dir mock */
        T_CHECK(tm_boot_load_consensus(&boot, 0, &sigs) == 0);
    }

    THEN("the mock consensus arrives with at least one valid signature")
    {
        T_CHECK(sigs >= 1);
        T_CHECK(boot.cons.n == 3);
        printf("   relays=%zu signatures=%d echo=%u\n", boot.cons.n, sigs,
               tm_mocknet_echo_port(mock));
    }

    /* The client extends guard -> middle -> exit: a CREATE2 on the first hop,
     * two RELAY_EARLY-wrapped EXTEND2 cells, an ntor handshake per hop.
     * Normative: https://spec.torproject.org/tor-spec/creating-circuits.html
     * + relay-early.md#relay-early (EXTEND2 per ADR-006): layering mistakes
     * only surface at hop >= 2. */
    SCENARIO("the client chains ntor handshakes and EXTEND2 cells into a "
             "working three-hop circuit");

    GIVEN(
        "a bootstrapped client whose view of the network is the mock consensus")
    {
        /* b and its relay set come from the bootstrap scenario above */
    }

    WHEN("the client extends through a guard, a middle and an exit")
    {
        client = tm_client_new(&boot);
        T_CHECK(tm_client_build(client, 80, 90000) == 0);
    }

    THEN("the circuit reports itself up") { T_CHECK(tm_client_up(client)); }

    /* A stream's payload must cross all three onion layers outward and
     * back: BEGIN opens it, DATA/echo returns carry the bytes verbatim.
     * Normative: https://spec.torproject.org/tor-spec/opening-streams.html
     * (tor-spec/opening-streams.md; stream cell shapes per ADR-009). A lost
     * or reordered byte here silently corrupts every user transfer. */
    SCENARIO("a stream opened on the three-hop circuit echoes its payload byte "
             "for byte");

    GIVEN("the live three-hop circuit built by the scenario above")
    {
        /* c reports itself up and the mock echo service is listening */
    }

    WHEN("a stream is opened to the mock echo port")
    {
        snprintf(portstr, sizeof portstr, "%u", tm_mocknet_echo_port(mock));
        st = tm_stream_open(client, "127.0.0.1", (uint16_t) atoi(portstr),
                            30000);
        T_CHECK(st != NULL);
    }

    THEN("the payload comes back byte for byte")
    {
        if (st)
        {
            const char * msg = "PING-VIA-TOR-MOCK\n";
            size_t       n, written;
            T_CHECK(tm_stream_write(st, msg, strlen(msg), &written, 10000) ==
                    0);
            char buf[64] = {0};
            T_CHECK(tm_stream_read(st, buf, sizeof buf - 1, &n, 15000) == 0);
            T_EQINT(n, strlen(msg));
            T_EQBIN(buf, msg, n);
            tm_stream_close(st);
        }
    }

    /* RESOLVE asks the exit to look a hostname up and must return the answer
     * correlated with the requesting stream id (ADR-009). Normative:
     * https://spec.torproject.org/tor-spec/remote-hostname-lookup.md and the
     * socks-extensions RESOLVE request: mismatched ids leak lookups into
     * unrelated streams. */
    SCENARIO("a RESOLVE issued on the circuit returns the exit's answer for "
             "the hostname");

    GIVEN("the same live circuit and stream machinery")
    {
        /* c is still up after the echo-stream scenario above */
    }

    WHEN("the client asks the exit to resolve a hostname")
    {
        rr = tm_client_resolve(client, "localhost", ip4, 20000);
    }

    THEN("the resolution succeeds and the answer is a usable IPv4 address")
    {
        T_CHECK(rr == 0);
        if (rr == 0)
            printf("   localhost -> %u.%u.%u.%u\n", ip4[0], ip4[1], ip4[2],
                   ip4[3]);
    }
    /* the mock's RESOLVED now carries a synthetic IPv6 record (type 0x06,
     * len 16 + TTL) BEFORE the IPv4 answer: the success asserted above is
     * also the ADR-009 walk test over Type|Len|Value|TTL skipping entries
     * it does not consume (remote-hostname-lookup.md answer list). */

    /* ADR-011: guess-then-learn, end to end and offline. The published md
     * summary lists port 53 (the client's guess passes), but the exit's own
     * ordered rules begin with an explicit reject of 8.8.8.8:53
     * (server-descriptor-format.md#item:accept - first match wins), so the
     * stream must meet REASON_EXITPOLICY on the wire
     * (closing-streams.md reason 4). */
    SCENARIO("an exit whose policy overrides the summary guess answers "
             "end-reason 4 (ADR-011)");
    WHEN("a stream opens toward 8.8.8.8:53 on the built circuit")
    {
        st = tm_stream_open(client, "8.8.8.8", 53, 20000);
    }
    THEN("no stream survives and the mock exit recorded the policy END")
    {
        T_CHECK(st == NULL);
        T_CHECK(tm_mocknet_exit_denies(mock) >= 1);
        printf("   exit policy round trips: %d\n",
               tm_mocknet_exit_denies(mock));
    }

    /* ADR-009's per-field byte promise: the shapes of BEGIN and END as
     * they crossed the mesh. Normative: opening-streams.md#opening (the
     * NUL-terminated "addr:port", FLAGS omitted when zero) and
     * closing-streams.md (the single reason byte). */
    SCENARIO("the BEGIN and END cell bodies carry the exact v3 shapes "
             "(ADR-009)");
    GIVEN("the rejected 8.8.8.8:53 attempt and the echo stream closed above")
    {
        /* both cells passed through an exit hop of the mock mesh */
    }
    WHEN("the mock reports the BEGIN body it parsed")
    {
        wbn = tm_mocknet_last_begin(mock, wb, sizeof wb);
        snprintf(wwant, sizeof wwant, "8.8.8.8:53");
        THEN("it is \"addr:port\" + one NUL, no FLAGS tail")
        {
            T_EQINT(wbn, strlen(wwant) + 1);
            if (wbn == strlen(wwant) + 1)
            {
                T_EQBIN(wb, wwant, strlen(wwant));
                T_EQINT(wb[wbn - 1], 0);
            }
        }
    }
    WHEN("the mock reports the END body it received")
    {
        wen = tm_mocknet_last_end(mock, we, sizeof we);
        THEN("it is exactly one reason byte")
        {
            T_EQINT(wen, 1);
            if (wen == 1)
                printf("   client END reason byte: %u\n", we[0]);
        }
    }

    /* The local SOCKS5 proxy must greet with no-auth, answer the CONNECT
     * with success and then tunnel application bytes through the circuit
     * unchanged. Normative: https://spec.torproject.org/socks-extensions/
     * (socks-extensions.md) over RFC 1928 framing. A misframed greeting or
     * reply hangs every client application pointed at the proxy. */
    SCENARIO("a SOCKS5 CONNECT served locally tunnels an HTTP request end to "
             "end through the circuit");
    GIVEN("a SOCKS server on a local port with the circuit behind it")
    {
        sl = tm_listen("127.0.0.1", 0, &sp);
        T_CHECK(sl != TM_SOCK_BAD);
        sk          = tm_socks_new(client);
        sa.socks    = sk;
        sa.listener = sl;
        th          = CreateThread(NULL, 0, socks_thread, &sa, 0, NULL);
        Sleep(20);
    }

    WHEN("a raw socket connects to it and sends the SOCKS greeting")
    {
        /* SOCKS client greeting: version 5, one method offered, no auth */
        T_CHECK(tm_conn_connect_nb(&cc, "127.0.0.1", sp) == 0 ||
                cc.fd != TM_SOCK_BAD);
        for (int i = 0; i < 100 && tm_conn_connect_poll(&cc) == 0; i++)
            Sleep(2);
        T_EQINT(tm_conn_connect_poll(&cc), 1);
        char greet[3] = {5, 1, 0};
        send((SOCKET) cc.fd, greet, 3, 0);
        for (int i = 0; i < 500 && recv((SOCKET) cc.fd, rep, 2, 0) <= 0; i++)
            Sleep(4);
    }

    THEN("the greeting is accepted with no authentication")
    {
        T_EQINT(rep[0], 5);
        T_EQINT(rep[1], 0);
    }

    WHEN("a CONNECT to the echo port is requested")
    {
        uint16_t ep  = tm_mocknet_echo_port(mock);
        char req[10] = {5, 1, 0, 1, 127, 0, 0, 1, (char) (ep >> 8), (char) ep};
        send((SOCKET) cc.fd, req, 10, 0);
        got    = 0;
        int t0 = (int) tm_mono_ms();
        while (got < 10 && tm_mono_ms() - t0 < 30000)
        {
            int rc =
                recv((SOCKET) cc.fd, br + got, (int) (sizeof br - 1 - got), 0);
            if (rc > 0)
                got += rc;
            else
                Sleep(5);
        }
    }

    THEN("the success reply arrives")
    {
        T_CHECK(got >= 10);
        T_EQINT(br[0], 5);
        T_EQINT(br[1], 0);
    }

    WHEN("an HTTP request is piped through the established connection")
    {
        if (got >= 10)
        {
            send((SOCKET) cc.fd, http_req, (int) strlen(http_req), 0);
            rn         = 0;
            int64_t t1 = tm_mono_ms();
            while (rn < strlen(http_req) && tm_mono_ms() - t1 < 20000)
            {
                int rc = recv((SOCKET) cc.fd, rb + rn,
                              (int) (sizeof rb - 1 - rn), 0);
                if (rc > 0)
                    rn += (size_t) rc;
                else
                    Sleep(5);
            }
        }
    }

    THEN("the echo service returns the request verbatim")
    {
        if (got >= 10)
        {
            T_CHECK(rn == strlen(http_req));
            T_EQBIN(rb, http_req, rn);
        }
    }
    closesocket((SOCKET) cc.fd);
    sa.done = 1;
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    tm_sock_close(sl);
    tm_socks_free(sk);

    tm_client_free(client);
    tm_boot_free(&boot);
    tm_mocknet_stop(mock);
    tm_dir_set_overrides(NULL, 0);
}
T_MAIN()
