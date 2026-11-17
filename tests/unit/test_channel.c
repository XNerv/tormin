#include "test.h"
#include <stdlib.h>
#include "tormin/channel.h"
#include "tormin/cert.h"
#include "tormin/crypto.h"
#include "tormin/net.h"
#include "tormin/tls.h"
#include <openssl/crypto.h>   /* OPENSSL_free (macro p/ CRYPTO_free) */
#ifdef _WIN32
#include <winsock2.h>
#endif

static void t_channel_handshake(void) {
    T_CASE("canal in-protocolo: VERSIONS/CERTS/AUTH_CHALLENGE/NETINFO + tráfego");
    uint8_t id_seed[32], id_pub[32], sg_seed[32], sg_pub[32];
    T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
    T_CHECK(tm_ed25519_keygen(sg_seed, sg_pub) == 0);

    uint8_t *tls_der = NULL; size_t tls_len = 0;
    tm_tlsctx *sctx = tm_tls_server_ctx_selfsigned(&tls_der, &tls_len);
    T_CHECK(sctx != NULL && tls_der != NULL);
    tm_tlsctx *cctx = tm_tls_client_ctx();
    T_CHECK(cctx != NULL);

    /* cadeia de certificados do responder */
    uint8_t thash[32]; tm_sha256(tls_der, tls_len, thash);
    tm_buf c4, c5, certs; tm_buf_init(&c4); tm_buf_init(&c5); tm_buf_init(&certs);
    T_CHECK(tm_torcert_build(&c4, 0x04, 0x01, sg_pub, 0xFFFFFF00u, 1, id_pub,
                             id_seed, id_pub) == 0);
    T_CHECK(tm_torcert_build(&c5, 0x05, 0x03, thash, 0xFFFFFF00u, 0, NULL,
                             sg_seed, sg_pub) == 0);
    tm_cert_wire_item items[2] = { {4, c4.b, c4.len}, {5, c5.b, c5.len} };
    T_CHECK(tm_certs_cell_build(&certs, items, 2) == 0);

    /* loopback */
    uint16_t port = 0;
    tm_sock l = tm_listen("127.0.0.1", 0, &port);
    T_CHECK(l != TM_SOCK_BAD && port);
    tm_conn cli, srv; memset(&cli, 0, sizeof cli); memset(&srv, 0, sizeof srv);
    cli.fd = TM_SOCK_BAD; srv.fd = TM_SOCK_BAD;
    T_CHECK(tm_conn_connect_nb(&cli, "127.0.0.1", port) >= 0);
    for (int i = 0; i < 500 && tm_accept_nb(l, &srv) == 0; i++) {
#ifdef _WIN32
        Sleep(2);
#else
        Sleep(0);
#endif
    }
    T_EQINT(srv.fd != TM_SOCK_BAD && srv.fd != (tm_sock)~(uintptr_t)0 ? 1 : 0, 1);
    T_CHECK(tm_conn_connect_poll(&cli) == 1);

    tm_tls *ctls = tm_tls_new(cctx, cli.fd, 0, NULL);   /* IP não vai em SNI */
    tm_tls *stls = tm_tls_new(sctx, srv.fd, 1, NULL);
    tm_chan *cc = tm_chan_new_client(ctls, id_pub);
    tm_chan *sc = tm_chan_new_responder(stls, certs.b, certs.len);

    int spins = 0;
    while (spins++ < 50000) {
        tm_sock_pending_data(cli.fd, 1);
        tm_chan_pump(cc);
        tm_chan_pump(sc);
        if (tm_chan_state(cc) == TM_CH_OPEN && tm_chan_state(sc) == TM_CH_OPEN) break;
        if (tm_chan_state(cc) == TM_CH_ERR || tm_chan_state(sc) == TM_CH_ERR) break;
    }
    T_EQINT(tm_chan_state(cc), TM_CH_OPEN);
    T_EQINT(tm_chan_state(sc), TM_CH_OPEN);
    T_EQINT(tm_chan_link_ver(cc), 4);

    /* tráfego de células nos dois sentidos */
    uint32_t cid = tm_chan_new_circid(cc);
    T_CHECK((cid & 0x80000000u) != 0);
    uint8_t body[TM_CELL_BODY_LEN]; memset(body, 0x5A, sizeof body);
    T_CHECK(tm_chan_send_cell(cc, cid, TM_CMD_RELAY, body, sizeof body) == 0);
    tm_cell got; int parsed = 0;
    for (int i = 0; i < 2000 && !parsed; i++) {
        tm_sock_pending_data(cli.fd, 2);
        tm_sock_pending_data(srv.fd, 0);
        tm_chan_pump(sc);
        int r = tm_chan_next_cell(sc, &got);
        if (r == 1) { parsed = 1; break; }
    }
    T_EQINT(parsed, 1);
    if (parsed) {
        T_EQINT(got.cmd, TM_CMD_RELAY);
        T_EQINT(got.circid, cid);
        T_EQBIN(got.body.b, body, 509);
        tm_cell_free(&got);
    }
    /* resposta do servidor na mesma célula-circuito */
    T_CHECK(tm_chan_send_cell(sc, cid, TM_CMD_DESTROY, NULL, 0) == 0);
    parsed = 0;
    for (int i = 0; i < 2000 && !parsed; i++) {
        tm_sock_pending_data(srv.fd, 2);
        tm_sock_pending_data(cli.fd, 0);
        tm_chan_pump(sc);
        tm_chan_pump(cc);
        int r = tm_chan_next_cell(cc, &got);
        if (r == 1) { parsed = 1; break; }
    }
    T_EQINT(parsed, 1);
    if (parsed) { T_EQINT(got.cmd, TM_CMD_DESTROY); tm_cell_free(&got); }

    tm_chan_free(cc); tm_chan_free(sc);
    tm_buf_free(&c4); tm_buf_free(&c5); tm_buf_free(&certs);
    OPENSSL_free(tls_der);
    tm_tlsctx_free(sctx); tm_tlsctx_free(cctx);
    tm_sock_close(l); tm_sock_close(cli.fd); tm_sock_close(srv.fd);
}

static void t_bad_identity(void) {
    T_CASE("canal: identidade diferente da esperada → ERR");
    uint8_t id_seed[32], id_pub[32], sg_seed[32], sg_pub[32];
    uint8_t x_seed[32], x_pub[32];
    tm_ed25519_keygen(id_seed, id_pub);
    tm_ed25519_keygen(sg_seed, sg_pub);
    tm_ed25519_keygen(x_seed, x_pub);       /* o cliente espera este aqui */
    uint8_t *tls_der = NULL; size_t tls_len = 0;
    tm_tlsctx *sctx = tm_tls_server_ctx_selfsigned(&tls_der, &tls_len);
    tm_tlsctx *cctx = tm_tls_client_ctx();
    uint8_t thash[32]; tm_sha256(tls_der, tls_len, thash);
    tm_buf c4, c5, certs; tm_buf_init(&c4); tm_buf_init(&c5); tm_buf_init(&certs);
    tm_torcert_build(&c4, 0x04, 0x01, sg_pub, 0xFFFFFF00u, 1, id_pub, id_seed, id_pub);
    tm_torcert_build(&c5, 0x05, 0x03, thash, 0xFFFFFF00u, 0, NULL, sg_seed, sg_pub);
    tm_cert_wire_item items[2] = { {4, c4.b, c4.len}, {5, c5.b, c5.len} };
    tm_certs_cell_build(&certs, items, 2);
    uint16_t port = 0;
    tm_sock l = tm_listen("127.0.0.1", 0, &port);
    tm_conn cli, srv; memset(&cli, 0, sizeof cli); memset(&srv, 0, sizeof srv);
    cli.fd = TM_SOCK_BAD; srv.fd = TM_SOCK_BAD;
    tm_conn_connect_nb(&cli, "127.0.0.1", port);
    for (int i = 0; i < 5000 && tm_accept_nb(l, &srv) == 0; i++) { tm_sock_pending_data(l, 2); }
    T_CHECK(srv.fd != TM_SOCK_BAD);
    tm_conn_connect_poll(&cli);
    tm_chan *cc = tm_chan_new_client(tm_tls_new(cctx, cli.fd, 0, NULL), x_pub);
    tm_chan *sc = tm_chan_new_responder(tm_tls_new(sctx, srv.fd, 1, NULL), certs.b, certs.len);
    for (int i = 0; i < 5000; i++) {
        tm_chan_pump(cc); tm_chan_pump(sc);
        if (tm_chan_state(cc) == TM_CH_ERR) break;
        if (tm_chan_state(cc) == TM_CH_OPEN || tm_chan_state(sc) == TM_CH_ERR) {
            printf("   [dbg] bad_identity abriu?! i=%d\n", i); fflush(stdout); break;
        }
        if ((i & 63) == 0) tm_sock_pending_data(cli.fd, 1);
    }
    T_EQINT(tm_chan_state(cc), TM_CH_ERR);
    tm_chan_free(cc); tm_chan_free(sc);
    tm_buf_free(&c4); tm_buf_free(&c5); tm_buf_free(&certs);
    OPENSSL_free(tls_der);
    tm_tlsctx_free(sctx); tm_tlsctx_free(cctx);
    tm_sock_close(l);
}

static void tm_tests_run(void) { t_channel_handshake(); t_bad_identity(); }
T_MAIN()
