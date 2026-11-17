/* test_ntor3 — the ntor-v3 handshake (HTYPE 0x0003): self-consistency and
   rejection of tampering. No official vectors are published for it, so the
   client and server halves are exercised as a pair and compared. */
#include <string.h>
#include "test.h"
#include "tormin/ntor.h"
#include "tormin/crypto.h"

static void tm_tests_run(void) {
    tm_ntor_keys kp;
    uint8_t id_seed[32], id_pub[32];
    tm_ntor3_cstate cs;
    tm_buf hd, rep;
    uint8_t keys_s[92], keys_c[92];

    /* tor-spec/create-created-cells.md#ntor-v3 */
    SCENARIO("ntor-v3: client and server derive the same keys");
    GIVEN("a router ntor key pair and an ed25519 identity") {
        T_CHECK(tm_ntor_keygen(&kp) == 0);
        T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
        tm_buf_init(&hd);
    }
    WHEN("the client builds the v3 handshake DATA") {
        T_CHECK(tm_ntor3_client_create(&cs, kp.pub, id_pub, &hd) == 0);
    }
    THEN("the DATA has the v3 wire length and its KEYID is B") {
        T_EQINT(hd.len, TM_NTOR3_HDATA_CLIENT_LEN);
        /* the KEYID in the hdata must be B */
        T_CHECK(!memcmp(hd.b + 32, kp.pub, 32));
    }
    WHEN("the server handles the handshake") {
        tm_buf_init(&rep);
        T_CHECK(tm_ntor3_server_handle(&kp, id_pub, hd.b, hd.len, &rep, keys_s) == 0);
    }
    THEN("the response is Y|AUTH|MSG(1)") {
        T_EQINT(rep.len, 65);
    }
    WHEN("the client finishes the handshake") {
        T_CHECK(tm_ntor3_client_finish(&cs, rep.b, rep.len, keys_c) == 0);
    }
    THEN("both sides derive the same 92 bytes of keys") {
        T_EQBIN(keys_c, keys_s, 92);
    }

    /* tor-spec/create-created-cells.md#ntor-v3 */
    SCENARIO("ntor-v3: the server rejects a wrong expected identity");
    WHEN("the server is run against a different ed25519 identity than the one the client signed") {
        uint8_t other_seed[32], other_pub[32];
        uint8_t k2[92];
        tm_buf rep2;
        T_CHECK(tm_ed25519_keygen(other_seed, other_pub) == 0);
        tm_buf_init(&rep2);
        T_CHECK(tm_ntor3_server_handle(&kp, other_pub, hd.b, hd.len, &rep2, k2) != 0);
        tm_buf_free(&rep2);
    }

    /* tor-spec/create-created-cells.md#ntor-v3 */
    SCENARIO("ntor-v3: the client rejects a tampered AUTH");
    WHEN("one bit of the server's AUTH is flipped") {
        rep.b[40] ^= 0x01;
    }
    THEN("the client refuses to derive keys from it") {
        T_CHECK(tm_ntor3_client_finish(&cs, rep.b, rep.len, keys_c) != 0);
    }
    tm_buf_free(&rep);
    tm_buf_free(&hd);
}
T_MAIN()
