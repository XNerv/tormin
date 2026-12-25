/**
 * @file
 * @brief ntor-v3 handshake agreement and selected refusal paths.
 *
 * This file checks HTYPE 0x0003 client/server agreement and selected tampering
 * and identity failures against
 * docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3. Fixed
 * known-answer data is in test_ntor3_vec.c. ADR-003 selects v3 when only an
 * Ed25519 identity is known and v2 for legacy RSA identities.
 */
#include <string.h>
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/**
 * @brief Run ntor-v3 agreement and refusal scenarios.
 *
 * The scenarios check the DATA and reply lengths, KEYID = B, equal 92-byte key
 * material, rejection of a different expected Ed25519 identity, and rejection
 * of a tampered AUTH. The identity case asserts the server return code; it does
 * not assert the reply buffer or output key bytes.
 */
static void
tm_tests_run (void)
{
    tm_ntor_keys    kp;
    uint8_t         id_seed[32], id_pub[32];
    uint8_t         other_seed[32], other_pub[32], k2[92];
    tm_ntor3_cstate cs;
    tm_buf          hd, rep, rep2;
    uint8_t         keys_s[92], keys_c[92];

    /* ntor-v3 (HTYPE 0x0003) adds encrypted CM/MSG and VER to the v2 flow;
     * both halves must agree on all 92 key bytes with KEYID = B. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor-v3:
     * keys that disagree mean the circuit carries nothing but garbage. */
    SCENARIO("client and router complete an ntor-v3 handshake and derive the "
             "same 92 bytes of key material");

    GIVEN("a router ntor key pair and an ed25519 identity")
    {
        T_CHECK(tm_ntor_keygen(&kp) == 0);
        T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
        tm_buf_init(&hd);
    }

    WHEN("the client builds the v3 handshake DATA")
    {
        T_CHECK(tm_ntor3_client_create(&cs, kp.pub, id_pub, &hd) == 0);
    }

    THEN("the DATA has the v3 wire length and its KEYID is B")
    {
        T_EQINT(hd.len, TM_NTOR3_HDATA_CLIENT_LEN);
        /* the KEYID in the hdata must be B */
        T_CHECK(!memcmp(hd.bytes + 32, kp.pub, 32));
    }

    WHEN("the server handles the handshake")
    {
        tm_buf_init(&rep);
        T_CHECK(tm_ntor3_server_handle(&kp, id_pub, hd.bytes, hd.len, &rep,
                                       keys_s) == 0);
    }

    THEN("the reply is exactly 65 bytes: Y (32) | AUTH (32) | MSG (1)")
    {
        T_EQINT(rep.len, 65);
    }

    WHEN("the client finishes the handshake")
    {
        T_CHECK(tm_ntor3_client_finish(&cs, rep.bytes, rep.len, keys_c) == 0);
    }

    THEN("both sides derive the same 92 bytes of keys")
    {
        T_EQBIN(keys_c, keys_s, 92);
    }

    /* The v3 handshake binds the Ed25519 identity into its MAC inputs. The
     * server compares ID_expected before generating a reply; a different
     * identity returns an error. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor-v3
     * (the ID is inside the server-side MAC): ignoring it lets any router trade
     * places with any other. */
    SCENARIO("an ntor-v3 router refuses to answer when its identity is not the "
             "one the client signed for");

    GIVEN("the client handshake DATA from the scenario above and a second "
          "ed25519 identity")
    {
        T_CHECK(tm_ed25519_keygen(other_seed, other_pub) == 0);
        tm_buf_init(&rep2);
    }

    WHEN("a router presenting that other identity processes the same handshake "
         "DATA")
    {
        T_CHECK(tm_ntor3_server_handle(&kp, other_pub, hd.bytes, hd.len, &rep2,
                                       k2) != 0);
    }

    THEN("the refusal leaves nothing behind in the reply buffer")
    {
        tm_buf_free(&rep2); /* the mismatched-ID path returns before writing a
                               reply or deriving keys */
    }

    /* The v3 client validates the SHA3-256-based AUTH over the v3
     * authentication input before deriving the final key blob; VER contributes
     * through the derived verify value. A tampered tag must abort the
     * handshake. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor-v3: a
     * client that finishes anyway is trading keys with an on-path impostor. */
    SCENARIO("the ntor-v3 client aborts the handshake when the router's AUTH "
             "tag has been tampered with");

    GIVEN("the router reply rep captured by the first scenario")
    {
        /* rep still holds Y | AUTH | MSG(1) from the handshake above */
    }

    WHEN("one bit of AUTH in that reply is flipped") { rep.bytes[40] ^= 0x01; }

    THEN("the client refuses to derive keys from it")
    {
        T_CHECK(tm_ntor3_client_finish(&cs, rep.bytes, rep.len, keys_c) != 0);
    }
    tm_buf_free(&rep);
    tm_buf_free(&hd);
}
T_MAIN()
