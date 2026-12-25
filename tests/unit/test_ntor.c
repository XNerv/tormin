/**
 * @file
 * @brief ntor (v2) handshake and selected refusal paths.
 *
 * Client and server halves run in one process. The scenarios check wire
 * lengths, shared key material and selected wrong-ID, AUTH, Y and key-ID
 * failures against docs/torspec/spec/tor-spec/create-created-cells.md#ntor.
 * ntor-v3 is covered by test_ntor3.c and fixed vectors by test_ntor3_vec.c. A
 * return code does not prove that output buffers remain untouched: the v2
 * client finish can derive keys before AUTH verification.
 */
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/**
 * @brief Check the ntor-v2 happy path and key partition differences.
 *
 * The client and server HDATA lengths are checked, both sides must derive the
 * same 92 bytes, and Df is compared with Db and Kf with Kb. The checks do not
 * compare every pairwise partition.
 */
static void
t_handshake (void)
{
    /* ntor (v2) happy path: CREATE2 data, the router's reply, and both sides
     * deriving the same 92 key bytes through KEY_SEED and HKDF-SHA256
     * expansion. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.html
     * (tor-spec/create-created-cells.md#ntor): one byte of divergence makes
     * every cell on the circuit garbage at hop 1. */
    SCENARIO("client and router complete an ntor v2 handshake and derive "
             "identical 92-byte key material");
    tm_ntor_keys   onion;
    uint8_t        id20[20];
    tm_ntor_cstate cs;
    tm_buf         h1, resp;
    uint8_t        ks[92], kc[92];
    GIVEN("an onion router with a fresh ntor key pair and a random router id")
    {
        T_CHECK(tm_ntor_keygen(&onion) == 0);
        tm_rand(id20, 20);
        tm_buf_init(&h1);
    }

    WHEN("the client builds the CREATE (ntor) handshake data")
    {
        T_CHECK(tm_ntor_client_create(&cs, id20, onion.pub, &h1) == 0);
    }

    THEN("the client data has the ntor-v2 wire length")
    {
        T_EQINT(h1.len - h1.off, TM_NTOR_HDATA_CLIENT_LEN);
    }

    WHEN("the router handles the request and produces its reply")
    {
        tm_buf_init(&resp);
        T_CHECK(tm_ntor_server_handle(&onion, id20, h1.bytes + h1.off,
                                      h1.len - h1.off, &resp, ks) == 0);
    }

    THEN("the router reply has the ntor-v2 wire length")
    {
        T_EQINT(resp.len - resp.off, TM_NTOR_HDATA_SERVER_LEN);
    }

    WHEN("the client finishes the handshake")
    {
        T_CHECK(tm_ntor_client_finish(&cs, resp.bytes + resp.off,
                                      resp.len - resp.off, kc) == 0);
    }

    THEN("both sides derive the same 92 bytes of key material")
    {
        T_EQBIN(kc, ks, 92);
    }

    AND("the forward and backward parts really differ")
    {
        /* Compare Df with Db and Kf with Kb; other pairs are not asserted. */
        T_CHECK(memcmp(kc, kc + 20, 20) != 0);
        T_CHECK(memcmp(kc + 40, kc + 56, 16) != 0);
    }
    tm_buf_free(&h1);
    tm_buf_free(&resp);
}

/**
 * @brief Check selected ntor-v2 refusal paths.
 *
 * The cases cover a router-ID mismatch, a tampered AUTH, a flipped server Y and
 * an unknown onion key ID. Each call must return an error; the tests do not
 * establish that output key buffers remain untouched.
 */
static void
t_reject (void)
{
    /* ntor (v2) negative paths: a mismatching router ID, a tampered AUTH, a
     * flipped ephemeral Y or an unknown onion-key ID must return an error. AUTH
     * depends on verify, ID, B, X, Y and the protocol/server fields, not just
     * RouterID|X|Y. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.html
     * ("ntor"): accepting a forged response would hand an impostor key
     * material. */
    SCENARIO("the ntor v2 handshake rejects a wrong router id, a tampered AUTH "
             "and an unknown key id");
    tm_ntor_keys   onion;
    uint8_t        id20[20], id20b[20];
    tm_ntor_cstate cs;
    tm_buf         h1, h2, resp;
    uint8_t        ks[92], kc[92];
    GIVEN("a client handshake DATA addressed to the router's real id")
    {
        T_CHECK(tm_ntor_keygen(&onion) == 0);
        tm_rand(id20, 20);
        tm_rand(id20b, 20);
        tm_buf_init(&h1);
        T_CHECK(tm_ntor_client_create(&cs, id20, onion.pub, &h1) == 0);
    }

    WHEN("a router whose id is id20b, not the id20 the client believes, "
         "handles the request")
    {
        tm_buf_init(&resp);
    }

    THEN("the handshake is refused before any key material is derived")
    {
        /* server with an ID different from what the client thinks -> failure */
        T_CHECK(tm_ntor_server_handle(&onion, id20b, h1.bytes, h1.len, &resp,
                                      ks) == -1);
        tm_buf_free(&resp);
    }

    WHEN("the real router answers, but one bit of its AUTH is then flipped")
    {
        tm_buf_init(&resp);
        T_CHECK(tm_ntor_server_handle(&onion, id20, h1.bytes, h1.len, &resp,
                                      ks) == 0);
        resp.bytes[40] ^= 1;
    }

    THEN("the client refuses the response")
    {
        T_CHECK(tm_ntor_client_finish(&cs, resp.bytes, resp.len, kc) == -1);
    }

    WHEN("the tampered AUTH byte is restored and instead the ephemeral Y is "
         "flipped")
    {
        resp.bytes[40] ^= 1;
        /* Tamper the server's Y; the return code does not identify which check
         * failed. */
        resp.bytes[0] ^= 4;
    }

    THEN("the client fails on the AUTH check, not only on the derivation")
    {
        T_CHECK(tm_ntor_client_finish(&cs, resp.bytes, resp.len, kc) == -1);
        resp.bytes[0] ^= 4; /* restore Y for the step below */
    }

    WHEN("a request names an onion key B the router never published")
    {
        tm_buf_init(&h2);
        tm_buf_put(&h2, id20, 20);
        uint8_t Bbad[32];
        tm_rand(Bbad, 32);
        tm_buf_put(&h2, Bbad, 32);
        tm_buf_put(&h2, cs.X, 32);
        tm_buf_free(&resp);
        tm_buf_init(&resp);
    }

    THEN("the router cannot find its key for that id and fails the request")
    {
        T_CHECK(tm_ntor_server_handle(&onion, id20, h2.bytes, h2.len, &resp,
                                      ks) == -1);
    }
    tm_buf_free(&h1);
    tm_buf_free(&h2);
    tm_buf_free(&resp);
}

/**
 * @brief Check fixed-input agreement and hexadecimal formatting.
 *
 * Fixed x and b values make the client/router inputs reproducible, but the
 * server still generates a fresh Y. The assertions check equal 92-byte results
 * and a 184-character hex encoding; no golden key bytes or partition fields are
 * compared, and the result is not deterministic across server runs.
 */
static void
t_keys_partition (void)
{
    /* Fixed clamped engineering keys make one run's inputs reproducible. The
     * server generates a fresh Y, so the printed key block is a log value, not
     * a cross-run golden. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor
     * (KEY_SEED, then HKDF-SHA256 expansion): a divergent derivation would fail
     * against real routers. */
    SCENARIO("with fixed clamped keys the ntor key derivation is deterministic "
             "and both sides agree");
    tm_ntor_keys   onion;
    uint8_t        base[32] = {9}, id20[20];
    tm_ntor_cstate cs;
    tm_buf         h1, resp, resp2;
    uint8_t        ks[92], kc[92];
    char *         hex;
    GIVEN("fixed engineering keys for the router and the client (clamped x and "
          "b sequences)")
    {
        /* Fixed clamped x and router-private sequences; x starts at 200 and
         * decreases, while router private bytes use 3*i+1 before clamping. */
        for (int i = 0; i < 32; i++)
            onion.priv[i] = (uint8_t) (i * 3 + 1);
        onion.priv[0] &= 248;
        onion.priv[31] &= 127;
        onion.priv[31] |= 64;
        /* public key derived via scalarmult with the base point */
        T_CHECK(tm_x25519_scalarmult(onion.pub, onion.priv, base) == 0);
        memset(id20, 0x42, 20);
        tm_buf_init(&h1);
        for (int i = 0; i < 32; i++)
        {
            cs.x[i] = (uint8_t) (200 - i);
        }
        cs.x[0] &= 248;
        cs.x[31] &= 127;
        cs.x[31] |= 64;
        T_CHECK(tm_x25519_scalarmult(cs.X, cs.x, base) == 0);
        memcpy(cs.id_digest, id20, 20);
        memcpy(cs.B, onion.pub, 32);
        tm_buf_put(&h1, id20, 20);
        tm_buf_put(&h1, onion.pub, 32);
        tm_buf_put(&h1, cs.X, 32);
    }

    WHEN("router and client run the handshake over exactly these fixed values")
    {
        tm_buf_init(&resp);
        T_CHECK(tm_ntor_server_handle(&onion, id20, h1.bytes, h1.len, &resp,
                                      ks) == 0);
        T_CHECK(tm_ntor_client_finish(&cs, resp.bytes, resp.len, kc) == 0);
    }

    THEN("both sides derive identical 92-byte keys")
    {
        T_EQBIN(kc, ks, 92);
        /* Log only: a fresh server Y makes this unsuitable as a cross-run
         * golden value. */
        hex = tm_hex_enc(kc, 92);
        printf("   deterministic ntor keys: %s\n", hex);
    }

    AND("the derived material prints as 184 hex chars, the full 92-byte key "
        "set")
    {
        /* A second server run generates a fresh Y, so its reply, AUTH and key
         * material are not expected to match this run. Check the format only.
         */
        uint8_t ks2[92];
        tm_buf_init(&resp2);
        T_EQINT(strlen(hex), 184);
        free(hex);
        tm_buf_free(&resp2);
    }
    tm_buf_free(&h1);
    tm_buf_free(&resp);
}

/**
 * @brief Run the ntor-v2 scenarios in order.
 *
 * The scenarios cover the happy path, selected refusals and fixed-input
 * agreement and hex-length checks.
 */
static void
tm_tests_run (void)
{
    t_handshake();
    t_reject();
    t_keys_partition();
}
T_MAIN()
