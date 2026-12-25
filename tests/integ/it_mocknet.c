/**
 * @file
 * @brief Integration on the mock network: bootstrap, a 3-hop ntor circuit,
 * DATA/END streams over SOCKS and the direct API, and RESOLVE.
 * Three in-process relays plus a directory make the whole run deterministic and
 * offline, so a failure here is a protocol bug and never a network fault.
 * Normative: docs/torspec/spec/dir-spec/general-use-http-urls.md for the
 * directory HTTP surface,
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND
 * and docs/torspec/spec/tor-spec/relay-early.md#handling-relay-early-cells for
 * EXTEND2 and RELAY_EARLY (ADR-006),
 * docs/torspec/spec/tor-spec/opening-streams.md
 * and docs/torspec/spec/tor-spec/closing-streams.md for the stream shapes
 * (ADR-009), and docs/torspec/spec/socks-extensions.md over RFC 1928 for the
 * proxy. A caller must know first that the scenarios share one circuit: they
 * run in order and each depends on the state the previous one built.
 */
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

/**
 * @brief Arguments shared with the local SOCKS server thread.
 */
typedef struct
{
    /**
     * @brief Request text buffer; currently unused by this scenario.
     */
    char         req[64];
    /**
     * @brief Expected-response buffer; currently unused by this scenario.
     */
    char         expect[64];
    /**
     * @brief SOCKS server instance used by the thread; must outlive it.
     */
    tm_socks *   socks;
    /**
     * @brief Listening socket passed to tm_socks_serve_once().
     */
    tm_sock      listener;
    /**
     * @brief Stop flag; set by the thread after a request or by the test.
     */
    volatile int done;
} socks_arg;

/**
 * @brief Serve the local SOCKS proxy on its own thread.
 *
 * Serve one request at a time, for at most 2000 rounds of 5 ms each, stopping
 * as soon as the expected request has been answered so the scenario cannot hang
 * on a proxy nobody is talking to.
 * @param[in,out] arg Pointer to socks_arg; must not be NULL.
 * @return 0 when the polling budget is exhausted or done is set.
 */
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

/**
 * @brief Run the mock network integration scenarios in order.
 *
 * The scenarios cover three relays plus a directory override; bootstrap through
 * the mock directory with a valid signature; a guard/middle/exit circuit
 * chained from CREATE2 and two RELAY_EARLY EXTEND2 cells with an ntor handshake
 * per hop; an echo stream whose payload returns byte for byte; RESOLVE
 * returning the exit answer, with a synthetic IPv6 record skipped on the way;
 * the guess-then-learn exit-policy refusal (the stream is NULL and the mock exit
 * records a denial); the BEGIN body as addr:port plus one NUL and the END body
 * as exactly one byte; and a SOCKS5 CONNECT that tunnels an HTTP request end to
 * end.
 *
 * The shared state is deliberate - the circuit built early is the one every
 * later scenario uses.
 */
static void
tm_tests_run (void)
{
    tm_mocknet *  mock;
    static tm_dir overrides[1];
    tm_bootstrap  boot;
    int           sigs = 0;
    tm_client *   client;
    tm_stream *   stream;
    char          portstr[8];
    uint8_t       ip4[4] = {0};
    int           resolve_rc;
    uint16_t      bound_port = 0;
    tm_sock       listen_sock;
    tm_socks *    sk;
    socks_arg     thread_args = {0};
    HANDLE        thread;
    tm_conn       conn;
    char          reply[2] = {0}, reply_buf[12] = {0};
    int           reply_n       = 0;
    char          resp_buf[256] = {0};
    size_t        recv_n        = 0;
    const char *  http_req      = "GET / HTTP/1.0\r\nHost: echo\r\n\r\n";
    uint8_t       begin_body[300];
    uint8_t       end_body[16];
    size_t        begin_body_len = 0, end_body_len = 0;
    char          begin_expect[300];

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
        overrides[0].ip   = tm_mocknet_dir_ip(mock);
        overrides[0].port = tm_mocknet_dir_port(mock);
        tm_dir_set_overrides(overrides, 1);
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
        /* tm_dir_set_overrides installs the mock directory for the client
         * created below. */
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
        /* boot and its relay set come from the bootstrap scenario above */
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
        /* client reports itself up and the mock echo service is listening */
    }

    WHEN("a stream is opened to the mock echo port")
    {
        snprintf(portstr, sizeof portstr, "%u", tm_mocknet_echo_port(mock));
        stream = tm_stream_open(client, "127.0.0.1", (uint16_t) atoi(portstr),
                                30000);
        T_CHECK(stream != NULL);
    }

    THEN("the payload comes back byte for byte")
    {
        if (stream)
        {
            const char * msg = "PING-VIA-TOR-MOCK\n";
            size_t       n, written;
            T_CHECK(tm_stream_write(stream, msg, strlen(msg), &written,
                                    10000) == 0);
            char echo_buf[64] = {0};
            T_CHECK(tm_stream_read(stream, echo_buf, sizeof echo_buf - 1, &n,
                                   15000) == 0);
            T_EQINT(n, strlen(msg));
            T_EQBIN(echo_buf, msg, n);
            tm_stream_close(stream);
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
        /* client is still up after the echo-stream scenario above */
    }

    WHEN("the client asks the exit to resolve a hostname")
    {
        resolve_rc = tm_client_resolve(client, "localhost", ip4, 20000);
    }

    THEN("the resolution succeeds and the answer is a usable IPv4 address")
    {
        T_CHECK(resolve_rc == 0);
        if (resolve_rc == 0)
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
        stream = tm_stream_open(client, "8.8.8.8", 53, 20000);
    }
    THEN("no stream survives and the mock exit recorded the policy END")
    {
        T_CHECK(stream == NULL);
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
        begin_body_len =
            tm_mocknet_last_begin(mock, begin_body, sizeof begin_body);
        snprintf(begin_expect, sizeof begin_expect, "8.8.8.8:53");
        THEN("it is \"addr:port\" + one NUL, no FLAGS tail")
        {
            T_EQINT(begin_body_len, strlen(begin_expect) + 1);
            if (begin_body_len == strlen(begin_expect) + 1)
            {
                T_EQBIN(begin_body, begin_expect, strlen(begin_expect));
                T_EQINT(begin_body[begin_body_len - 1], 0);
            }
        }
    }
    WHEN("the mock reports the END body it received")
    {
        end_body_len = tm_mocknet_last_end(mock, end_body, sizeof end_body);
        THEN("it is exactly one reason byte")
        {
            T_EQINT(end_body_len, 1);
            if (end_body_len == 1)
                printf("   client END reason byte: %u\n", end_body[0]);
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
        listen_sock = tm_listen("127.0.0.1", 0, &bound_port);
        T_CHECK(listen_sock != TM_SOCK_BAD);
        sk                   = tm_socks_new(client);
        thread_args.socks    = sk;
        thread_args.listener = listen_sock;
        thread = CreateThread(NULL, 0, socks_thread, &thread_args, 0, NULL);
        Sleep(20);
    }

    WHEN("a raw socket connects to it and sends the SOCKS greeting")
    {
        /* SOCKS client greeting: version 5, one method offered, no auth */
        T_CHECK(tm_conn_connect_nb(&conn, "127.0.0.1", bound_port) == 0 ||
                conn.fd != TM_SOCK_BAD);
        for (int i = 0; i < 100 && tm_conn_connect_poll(&conn) == 0; i++)
            Sleep(2);
        T_EQINT(tm_conn_connect_poll(&conn), 1);
        char greeting[3] = {5, 1, 0};
        send((SOCKET) conn.fd, greeting, 3, 0);
        for (int i = 0; i < 500 && recv((SOCKET) conn.fd, reply, 2, 0) <= 0;
             i++)
            Sleep(4);
    }

    THEN("the greeting is accepted with no authentication")
    {
        T_EQINT(reply[0], 5);
        T_EQINT(reply[1], 0);
    }

    WHEN("a CONNECT to the echo port is requested")
    {
        uint16_t echo_port = tm_mocknet_echo_port(mock);
        char     req[10]   = {5,
                              1,
                              0,
                              1,
                              127,
                              0,
                              0,
                              1,
                              (char) (echo_port >> 8),
                              (char) echo_port};
        send((SOCKET) conn.fd, req, 10, 0);
        reply_n = 0;
        int t0  = (int) tm_mono_ms();
        while (reply_n < 10 && tm_mono_ms() - t0 < 30000)
        {
            int rc = recv((SOCKET) conn.fd, reply_buf + reply_n,
                          (int) (sizeof reply_buf - 1 - reply_n), 0);
            if (rc > 0)
                reply_n += rc;
            else
                Sleep(5);
        }
    }

    THEN("the success reply arrives")
    {
        T_CHECK(reply_n >= 10);
        T_EQINT(reply_buf[0], 5);
        T_EQINT(reply_buf[1], 0);
    }

    WHEN("an HTTP request is piped through the established connection")
    {
        if (reply_n >= 10)
        {
            send((SOCKET) conn.fd, http_req, (int) strlen(http_req), 0);
            recv_n     = 0;
            int64_t t1 = tm_mono_ms();
            while (recv_n < strlen(http_req) && tm_mono_ms() - t1 < 20000)
            {
                int rc = recv((SOCKET) conn.fd, resp_buf + recv_n,
                              (int) (sizeof resp_buf - 1 - recv_n), 0);
                if (rc > 0)
                    recv_n += (size_t) rc;
                else
                    Sleep(5);
            }
        }
    }

    THEN("the echo service returns the request verbatim")
    {
        if (reply_n >= 10)
        {
            T_CHECK(recv_n == strlen(http_req));
            T_EQBIN(resp_buf, http_req, recv_n);
        }
    }
    closesocket((SOCKET) conn.fd);
    thread_args.done = 1;
    WaitForSingleObject(thread, 3000);
    CloseHandle(thread);
    tm_sock_close(listen_sock);
    tm_socks_free(sk);

    tm_client_free(client);
    tm_boot_free(&boot);
    tm_mocknet_stop(mock);
    tm_dir_set_overrides(NULL, 0);
}
T_MAIN()
