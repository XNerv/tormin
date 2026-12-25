/**
 * @file
 * @brief Fixed ntor-v3 known-answer tests.
 *
 * Unverified citation retained for review: src/test/test_ntor_v3.c,
 * "from python implementation, confirmed with rust". The hex below is fixed KAT
 * data: keep it bit-exact and
 * change only comments and step structure. It checks the CREATE_DATA built by
 * the client and the 92 key bytes derived by the client from a recorded server
 * reply, against docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3.
 * The upstream source and the Rust confirmation are not present in this tree;
 * the fixed values are treated as known-answer data.
 */
#include <string.h>
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/util.h"

/**
 * @brief Decode exactly n bytes from a hexadecimal literal.
 *
 * Record a failed check when tm_hex_dec() does not return n, including
 * truncated or malformed input.
 */
static void
load_hex (const char * hex, uint8_t * out, size_t n)
{
    T_CHECK(tm_hex_dec(hex, strlen(hex), out, n) == (int) n);
}

/**
 * @brief Replay fixed ntor-v3 known-answer data.
 *
 * The client CREATE_DATA must equal the 139-byte golden onionskin, and the
 * client finish must derive the golden 92-byte key material from the recorded
 * 74-byte server reply. The server half is not run.
 */
static void
tm_tests_run (void)
{
    uint8_t         b_priv[32], B[32], ID[32], x[32], X[32], y_pub[32];
    uint8_t         ver[5], cm[11];
    tm_ntor3_cstate st;
    tm_buf          hd, rep;
    uint8_t         keys[92];

    /* Fixed ntor-v3 vector values: CREATE_DATA built from fixed x/X/B/ID/VER/CM
     * must equal the onionskin byte for byte.
     * Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor-v3.
     * Golden KAT material below - never edit a single hex digit. */
    SCENARIO("CREATE_DATA built from the official ntor-v3 vector reproduces "
             "the published onionskin byte for byte");
    GIVEN("the official vector's fixed keys, identity and handshake material")
    {
        load_hex(
            "4051daa5921cfa2a1c27b08451324919538e79e788a81b38cbed097a5dff454a",
            b_priv, 32);
        load_hex(
            "f8307a2bc1870b00b828bb74dbb8fd88e632a6375ab3bcd1ae706aaa8b6cdd1d",
            B, 32);
        load_hex(
            "9fad2af287ef942632833d21f946c6260c33fae6172b60006e86e4a6911753a2",
            ID, 32);
        load_hex(
            "b825a3719147bcbe5fb1d0b0fcb9c09e51948048e2e3283d2ab7b45b5ef38b49",
            x, 32);
        load_hex(
            "252fe9ae91264c91d4ecb8501f79d0387e34ad8ca0f7c995184f7d11d5da4f46",
            X, 32);
        load_hex(
            "4bf4814326fdab45ad5184f5518bd7fae25dc59374062698201a50a22954246d",
            y_pub, 32);
        load_hex("78797a7a79", ver, 5);
        load_hex("68656c6c6f20776f726c64", cm, 11);
        tm_buf_init(&hd);
    }

    WHEN("the client builds CREATE_DATA from exactly the vector's fixed values")
    {
        T_CHECK(tm_ntor3_client_create_x(&st, x, X, B, ID, ver, 5, cm, 11,
                                         &hd) == 0);
    }

    THEN("the onionskin has the official length")
    {
        T_EQINT(hd.len, 139); /* 32*4 + 11 + 32 */
    }

    AND("it equals the golden onionskin byte for byte")
    {
        uint8_t want_skin[139];
        load_hex(
            "9fad2af287ef942632833d21f946c6260c33fae6172b60006e86e4a6911753a2"
            "f8307a2bc1870b00b828bb74dbb8fd88e632a6375ab3bcd1ae706aaa8b6cdd1d"
            "252fe9ae91264c91d4ecb8501f79d0387e34ad8ca0f7c995184f7d11d5da4f46"
            "3bebd9151fd3b47c180abc9e044d53565f04d82bbb3bebed3d06cea65db8be9c"
            "72b68cd461942088502f67",
            want_skin, 139);
        T_EQBIN(hd.bytes, want_skin, 139);
    }

    /* Replay the recorded Y | AUTH | ENC(SM) against the fixed client state.
     * The first 92 bytes of the proposal's KEYSTREAM are compared, and AUTH is
     * validated before the final key derivation. Normative:
     * https://spec.torproject.org/tor-spec/create-created-cells.md#ntor-v3.
     * Golden KAT material below - never edit a single hex digit. */
    SCENARIO("replaying the vector's recorded server reply yields the official "
             "92 bytes of key material");

    GIVEN("the client state, VER and CM produced from the vector above")
    {
        /* st, ver and cm still hold the fixed vector values */
    }

    WHEN("the recorded server reply Y | AUTH | ENC(SM) is replayed to finish "
         "the handshake")
    {
        /* Recorded server reply from the fixed vector; no server function is
         * called. */
        uint8_t server_hsk[74];
        tm_buf_init(&rep);
        load_hex(
            "4bf4814326fdab45ad5184f5518bd7fae25dc59374062698201a50a22954246d"
            "2fc5f8773ca824542bc6cf6f57c7c29bbf4e5476461ab130c5b18ab0a9127665"
            "1202c3e1e87c0d32054c",
            server_hsk, 74);
        T_CHECK(tm_ntor3_client_finish_x(&st, server_hsk, 74, ver, 5, keys) ==
                0);
    }

    THEN(
        "the derived 92 key bytes equal the official golden KEYSTREAM material")
    {
        uint8_t want_keys[92];
        load_hex(
            "9c19b631fd94ed86a817e01f6c80b0743a43f5faebd39cfaa8b00fa8bcc65c3b"
            "feaa403d91acbd68a821bf6ee8504602b094a254392a07737d5662768c7a9fb1"
            "b2814bb34780eaee6e867c773e28c212ead563e98a1cd5d5b4576f5e",
            want_keys, 92);
        T_EQBIN(keys, want_keys, 92);
    }
    (void) rep;
    (void) y_pub;
    (void) b_priv;
    tm_buf_free(&hd);
}
T_MAIN()
