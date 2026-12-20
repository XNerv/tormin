/**
 * @file
 * @brief Channel negotiation: VERSIONS, CERTS, AUTH_CHALLENGE, AUTHENTICATE and
 * NETINFO up to OPEN, and the cells that cross an open channel.
 * Both halves of a link-protocol-4 link run in-process against each other, so
 * the cases state what each side must send and what it must refuse
 * (docs/torspec/spec/tor-spec/negotiating-channels.md#negotiating,
 * docs/torspec/spec/tor-spec/channels.md#channels). A caller must know first
 * that reaching OPEN is not the same as trusting the peer: the identity checks
 * are separate scenarios here on purpose. NETINFO bodies follow ADR-001. */
#include "../test.h"
#include <stdlib.h>
#include "../../sources/tormin/protocol/tor-spec/channel.h"
#include "../../sources/tormin/protocol/tor-spec/cert.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/net.h"
#include "../../sources/tormin/protocol/tor-spec/tls.h"
#include <openssl/crypto.h> /* OPENSSL_free, a macro over CRYPTO_free */
#ifdef _WIN32
#include <winsock2.h>
#endif

/** @brief Drive VERSIONS, CERTS, AUTH_CHALLENGE and NETINFO until both sides
 * report OPEN on link protocol 4, then send a RELAY cell through the open
 * channel and round-trip a DESTROY.
 * Also pins that the initiator allocates circuit IDs with the high bit set
 * (docs/torspec/spec/tor-spec/create-created-cells.md#choosing-circid). */
static void
t_channel_handshake (void)
{
    /* Client and responder negotiate the channel over TLS with VERSIONS, CERTS,
     * AUTH_CHALLENGE and NETINFO, settle on the highest link version both
     * offer, and only then carry cells. Normative: https://spec.torproject.org/
     * tor-spec/negotiating-channels.html + tor-spec/channels.md#channels.
     * A channel stuck short of OPEN drops every circuit at hop 1. */
    SCENARIO("an in-protocol channel opens on the highest common link version "
             "and then carries cells both ways");

    uint8_t    id_seed[32], id_pub[32], sg_seed[32], sg_pub[32], thash[32];
    uint8_t *  tls_der = NULL;
    size_t     tls_len = 0;
    uint8_t    body[TM_CELL_BODY_LEN];
    tm_tlsctx *sctx, *cctx;
    tm_tls *   ctls, *stls;
    tm_buf     c4, c5, certs;
    tm_cert_wire_item items[2];
    tm_sock           listener;
    tm_conn           cli, srv;
    tm_cell           cell;
    tm_chan *         cchan, *schan;
    uint16_t          port  = 0;
    uint32_t          cid   = 0;
    int               spins = 0, parsed = 0;

    GIVEN("a relay identity, an online signing key, a self-signed TLS "
          "certificate, and the type 4 + type 5 CERTS cell by which the "
          "responder will prove that identity")
    {
        T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
        T_CHECK(tm_ed25519_keygen(sg_seed, sg_pub) == 0);
        sctx = tm_tls_server_ctx_selfsigned(&tls_der, &tls_len);
        T_CHECK(sctx != NULL && tls_der != NULL);
        cctx = tm_tls_client_ctx();
        T_CHECK(cctx != NULL);
        tm_sha256(tls_der, tls_len, thash);
        tm_buf_init(&c4);
        tm_buf_init(&c5);
        tm_buf_init(&certs);
        T_CHECK(tm_torcert_build(&c4, 0x04, 0x01, sg_pub, 0xFFFFFF00u, 1,
                                 id_pub, id_seed, id_pub) == 0);
        T_CHECK(tm_torcert_build(&c5, 0x05, 0x03, thash, 0xFFFFFF00u, 0, NULL,
                                 sg_seed, sg_pub) == 0);
        items[0].wire_type = 4;
        items[0].der       = c4.bytes;
        items[0].len       = c4.len;
        items[1].wire_type = 5;
        items[1].der       = c5.bytes;
        items[1].len       = c5.len;
        T_CHECK(tm_certs_cell_build(&certs, items, 2) == 0);
    }

    WHEN("an initiator that expects that identity opens a TLS session and "
         "pumps the handshake")
    {
        listener = tm_listen("127.0.0.1", 0, &port); /* loopback pair */
        T_CHECK(listener != TM_SOCK_BAD && port);
        memset(&cli, 0, sizeof cli);
        memset(&srv, 0, sizeof srv);
        cli.fd = TM_SOCK_BAD;
        srv.fd = TM_SOCK_BAD;
        T_CHECK(tm_conn_connect_nb(&cli, "127.0.0.1", port) >= 0);
        for (int i = 0; i < 500 && tm_accept_nb(listener, &srv) == 0; i++)
        {
#ifdef _WIN32
            Sleep(2);
#else
            Sleep(0);
#endif
        }
        T_EQINT(srv.fd != TM_SOCK_BAD && srv.fd != (tm_sock) ~(uintptr_t) 0 ? 1
                                                                            : 0,
                1);
        T_CHECK(tm_conn_connect_poll(&cli) == 1);

        ctls  = tm_tls_new(cctx, cli.fd, 0,
                           NULL); /* the peer address is not sent through SNI */
        stls  = tm_tls_new(sctx, srv.fd, 1, NULL);
        cchan = tm_chan_new_client(
            ctls, id_pub); /* expected identity, as from the consensus */
        schan = tm_chan_new_responder(stls, certs.bytes, certs.len);

        while (spins++ < 50000)
        {
            tm_sock_pending_data(cli.fd, 1);
            tm_chan_pump(cchan);
            tm_chan_pump(schan);
            if (tm_chan_state(cchan) == TM_CH_OPEN &&
                tm_chan_state(schan) == TM_CH_OPEN)
                break;
            if (tm_chan_state(cchan) == TM_CH_ERR ||
                tm_chan_state(schan) == TM_CH_ERR)
                break;
        }
    }

    THEN("VERSIONS, CERTS, AUTH_CHALLENGE and NETINFO leave both sides OPEN")
    {
        T_EQINT(tm_chan_state(cchan), TM_CH_OPEN);
        T_EQINT(tm_chan_state(schan), TM_CH_OPEN);
        T_EQINT(tm_chan_link_ver(cchan),
                4); /* highest version in both lists:
                       negotiating-channels.md#VERSIONS-cells */
    }

    WHEN("the initiator allocates a circuit ID and sends a RELAY cell")
    {
        cid = tm_chan_new_circid(cchan);
        /* link >= 4: the connection initiator MUST set the MSB
         * (create-created-cells.md#choosing-circid) */
        T_CHECK((cid & 0x80000000u) != 0);
        memset(body, 0x5A, sizeof body);
        T_CHECK(tm_chan_send_cell(cchan, cid, TM_CMD_RELAY, body,
                                  sizeof body) == 0);
    }

    THEN("the responder receives the same cell, on the same circuit")
    {
        for (int i = 0; i < 2000 && !parsed; i++)
        {
            tm_sock_pending_data(cli.fd, 2);
            tm_sock_pending_data(srv.fd, 0);
            tm_chan_pump(schan);
            int rc = tm_chan_next_cell(schan, &cell);
            if (rc == 1)
            {
                parsed = 1;
                break;
            }
        }
        T_EQINT(parsed, 1);
        if (parsed)
        {
            T_EQINT(cell.cmd, TM_CMD_RELAY);
            T_EQINT(cell.circid, cid);
            T_EQBIN(cell.body.bytes, body, 509);
            tm_cell_free(&cell);
        }
    }

    WHEN("the responder answers on that same circuit")
    {
        T_CHECK(tm_chan_send_cell(schan, cid, TM_CMD_DESTROY, NULL, 0) == 0);
        parsed = 0;
    }

    THEN("the initiator receives the DESTROY cell")
    {
        for (int i = 0; i < 2000 && !parsed; i++)
        {
            tm_sock_pending_data(srv.fd, 2);
            tm_sock_pending_data(cli.fd, 0);
            tm_chan_pump(schan);
            tm_chan_pump(cchan);
            int rc = tm_chan_next_cell(cchan, &cell);
            if (rc == 1)
            {
                parsed = 1;
                break;
            }
        }
        T_EQINT(parsed, 1);
        if (parsed)
        {
            T_EQINT(cell.cmd, TM_CMD_DESTROY);
            tm_cell_free(&cell);
        }
    }

    tm_chan_free(cchan);
    tm_chan_free(schan);
    tm_buf_free(&c4);
    tm_buf_free(&c5);
    tm_buf_free(&certs);
    OPENSSL_free(tls_der);
    tm_tlsctx_free(sctx);
    tm_tlsctx_free(cctx);
    tm_sock_close(listener);
    tm_sock_close(cli.fd);
    tm_sock_close(srv.fd);
}

/** @brief A peer presenting a certificate whose identity key is not the one the
 * client expects never reaches OPEN: the handshake ends in TM_CH_ERR.
 * The refusal must land before any RELAY cell is accepted - an open channel to
 * an unknown identity is precisely the failure this case exists to prevent. */
static void
t_bad_identity (void)
{
    /* If the CERTS chain proves an identity other than the one the client
     * expected from the consensus, the channel must be faulted at once (hand-
     * shake step 3 is fatal). Normative: https://spec.torproject.org/tor-spec/
     * negotiating-channels.html (auth-responder) and channels.md#channels: a
     * client that proceeds anyway is the in-protocol-trust MITM. */
    SCENARIO("a channel whose responder proves an identity other than the "
             "expected one never reaches OPEN");

    uint8_t id_seed[32], id_pub[32], sg_seed[32], sg_pub[32], x_seed[32],
        other_pub[32], thash[32];
    uint8_t *         tls_der = NULL;
    size_t            tls_len = 0;
    tm_tlsctx *       sctx, *cctx;
    tm_buf            c4, c5, certs;
    tm_cert_wire_item items[2];
    tm_sock           listener;
    tm_conn           cli, srv;
    tm_chan *         cchan, *schan;
    uint16_t          port = 0;

    GIVEN("a responder certifying id_pub while the client expects x_pub")
    {
        tm_ed25519_keygen(id_seed, id_pub);
        tm_ed25519_keygen(sg_seed, sg_pub);
        tm_ed25519_keygen(
            x_seed, other_pub); /* the identity the client will insist on */
        sctx = tm_tls_server_ctx_selfsigned(&tls_der, &tls_len);
        cctx = tm_tls_client_ctx();
        tm_sha256(tls_der, tls_len, thash);
        tm_buf_init(&c4);
        tm_buf_init(&c5);
        tm_buf_init(&certs);
        tm_torcert_build(&c4, 0x04, 0x01, sg_pub, 0xFFFFFF00u, 1, id_pub,
                         id_seed, id_pub);
        tm_torcert_build(&c5, 0x05, 0x03, thash, 0xFFFFFF00u, 0, NULL, sg_seed,
                         sg_pub);
        items[0].wire_type = 4;
        items[0].der       = c4.bytes;
        items[0].len       = c4.len;
        items[1].wire_type = 5;
        items[1].der       = c5.bytes;
        items[1].len       = c5.len;
        tm_certs_cell_build(&certs, items, 2);
    }

    WHEN("the handshake is pumped to completion")
    {
        listener = tm_listen("127.0.0.1", 0, &port);
        memset(&cli, 0, sizeof cli);
        memset(&srv, 0, sizeof srv);
        cli.fd = TM_SOCK_BAD;
        srv.fd = TM_SOCK_BAD;
        tm_conn_connect_nb(&cli, "127.0.0.1", port);
        for (int i = 0; i < 5000 && tm_accept_nb(listener, &srv) == 0; i++)
        {
            tm_sock_pending_data(listener, 2);
        }
        T_CHECK(srv.fd != TM_SOCK_BAD);
        tm_conn_connect_poll(&cli);
        cchan =
            tm_chan_new_client(tm_tls_new(cctx, cli.fd, 0, NULL), other_pub);
        schan = tm_chan_new_responder(tm_tls_new(sctx, srv.fd, 1, NULL),
                                      certs.bytes, certs.len);
        for (int i = 0; i < 5000; i++)
        {
            tm_chan_pump(cchan);
            tm_chan_pump(schan);
            if (tm_chan_state(cchan) == TM_CH_ERR)
                break;
            if (tm_chan_state(cchan) == TM_CH_OPEN ||
                tm_chan_state(schan) == TM_CH_ERR)
            {
                printf("   NOTE: handshake ended early at i=%d\n", i);
                fflush(stdout);
                break;
            }
            if ((i & 63) == 0)
                tm_sock_pending_data(cli.fd, 1);
        }
    }

    THEN("the client rejects the CERTS chain and faults the channel")
    {
        T_EQINT(tm_chan_state(cchan), TM_CH_ERR);
    }

    tm_chan_free(cchan);
    tm_chan_free(schan);
    tm_buf_free(&c4);
    tm_buf_free(&c5);
    tm_buf_free(&certs);
    OPENSSL_free(tls_der);
    tm_tlsctx_free(sctx);
    tm_tlsctx_free(cctx);
    tm_sock_close(listener);
}

/** @brief The NETINFO cell is exactly its 11-byte body: 4-byte TIME zeroed on
 * the client side, one byte each for address family and length, the 4-byte
 * address and a 2-byte n_other, plus the 7-byte empty form when no address is
 * known.
 * The server-side clock is checked too, so a body the peer cannot parse is not
 * mistaken for a working clock sync.
 * Normative: docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells
 * and ADR-001 for OTHER_ADDR. */
static void
t_netinfo_body (void)
{
    /* ADR-001 regression: the exact 11-byte NETINFO body. Layout:
     * TIME(4)|ATYPE(1)|ALEN(1)|ADDRESS(ALEN)|N_OTHER(1) —
     * docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells:
     * clients zero the TIME (anti-fingerprinting), other_addr carries the
     * real peer address, octets in textual order (the ADR's whole point:
     * a zeroed — or, as a tamper probe shows, a reordered — address
     * defeats the relay's canonical-connection check). */
    SCENARIO("the NETINFO body is the exact 11 bytes with the peer address "
             "in wire order (ADR-001)");
    uint8_t  out[11];
    uint8_t  want[11];
    uint32_t addr = 0;
    int      n;

    GIVEN("the connect-target address 128.31.0.39 parsed as tm_ip4_parse does")
    {
        T_CHECK(tm_ip4_parse("128.31.0.39", &addr) == 0);
    }

    WHEN("the client-side builder runs")
    {
        n = tm_netinfo_body(out, 0, 0x01020304u, addr);
        THEN("the body is TIME zeroed, then 04 04 128 31 0 39 00")
        {
            T_EQINT(n, 11);
            memset(want, 0, sizeof want);
            want[4]  = 4; /* ATYPE IPv4 */
            want[5]  = 4; /* ALEN */
            want[6]  = 128;
            want[7]  = 31;
            want[8]  = 0;
            want[9]  = 39;
            want[10] = 0; /* n_other */
            T_EQBIN(out, want, 11);
        }
    }

    WHEN("the server-side builder runs with the same address")
    {
        n = tm_netinfo_body(out, 1, 0x01020304u, addr);
        THEN("TIME is the epoch big-endian and the address keeps wire order")
        {
            T_EQINT(n, 11);
            T_EQINT(out[0], 1);
            T_EQINT(out[3], 4);
            T_EQINT(out[6], 128);
            T_EQINT(out[9], 39);
        }
    }

    WHEN("no peer address is known")
    {
        n = tm_netinfo_body(out, 0, 0, 0);
        THEN("the body is the 7-byte empty form")
        {
            T_EQINT(n, 7);
            memset(want, 0, sizeof want);
            T_EQBIN(out, want, 7);
        }
    }
}

/** @brief Run the three channel scenarios: the full handshake to OPEN, the
 * wrong-identity refusal and the NETINFO body layout. */
static void
tm_tests_run (void)
{
    t_channel_handshake();
    t_bad_identity();
    t_netinfo_body();
}
T_MAIN()
