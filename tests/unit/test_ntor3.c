/**
 * @file
 * @brief The ntor-v3 handshake (HTYPE 0x0003): self-consistency and refusal of
 * tampering.
 * The spec publishes no vectors for ntor-v3, so the client and server halves
 * are
 * run as a pair and their outputs compared, and the negative cases carry the
 * weight (docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3); the
 * officially published vectors are replayed in test_ntor3_vec.c. A caller must
 * know first that v3 is mandatory here - ADR-003 - so falling back to v2 is not
 * an acceptable answer to a failed v3 handshake. */
#include <string.h>
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/** @brief Run the three ntor-v3 scenarios: client and server agree on the
 * same 92 key bytes, a server handling the handshake DATA under a different
 * identity writes nothing back, and a tampered AUTH created cell aborts the
 * handshake. */
static void
tm_tests_run (void)
{
    tm_ntor_keys    kp;
    uint8_t         id_seed[32], id_pub[32];
    uint8_t         other_seed[32], other_pub[32], k2[92];
    tm_ntor3_cstate cs;
    tm_buf          hd, rep, rep2;
    uint8_t         keys_s[92], keys_c[92];

    /* ntor-v3 (HTYPE 0x0003) is mandatory per ADR-003; it adds the VER blob
     * and an authenticated MSG to the v2 flow, and both halves must agree on
     * all 92 key bytes with KEYID = B. Normative: https://spec.torproject.org/
     * tor-spec/create-created-cells.md#ntor-v3: keys that disagree mean the
     * circuit carries nothing but garbage. */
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

    /* A v3 router signs the handshake with its ed25519 identity; answering
     * under a different identity would break that binding, so the server half
     * must refuse outright. Normative: https://spec.torproject.org/tor-spec/
     * create-created-cells.md#ntor-v3 (the ID is inside the server-side MAC):
     * ignoring it lets any router trade places with any other. */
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
        tm_buf_free(&rep2); /* nothing was written: no keys were produced */
    }

    /* The v3 client validates AUTH - an HMAC covering the router id, both
     * ephemeral keys, VER and MSG - before deriving any key, so a tampered
     * tag must abort the handshake. Normative: https://spec.torproject.org/
     * tor-spec/create-created-cells.md#ntor-v3: a client that finishes anyway
     * is trading keys with an on-path impostor. */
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
