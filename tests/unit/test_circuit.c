/**
 * @file
 * @brief Circuit relay recognition, layering and rolling digest state.
 *
 * One-hop and three-hop circuits are assembled in-process and each hop is asked
 * to recognize or reject a cell, against
 * docs/torspec/spec/tor-spec/relay-cells.md#relay-cells,
 * docs/torspec/spec/tor-spec/relay-cells.md#digest-field and
 * docs/torspec/spec/tor-spec/routing-relay-cells.md#routing-to-the-origin.
 * Forward recognition uses the Df-seeded rolling digest after peeling the
 * relay's layer; backward recognition uses Db.
 */
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/circuit.h"
#include "../../sources/tormin/protocol/tor-spec/relaymsg.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/**
 * @brief Fill a 92-byte ntor key block with fresh random bytes.
 *
 * The current ntor and circuit interfaces interpret the block as Df(20) |
 * Db(20) | Kf(16) | Kb(16) | nonce(20). Random bytes are used for hop-to-hop
 * comparisons rather than published vectors. The retained reference is
 * docs/torspec/spec/tor-spec/setting-circuit-keys.md#kdf-tor; that section
 * describes a different partition from the offsets above.
 */
static void
rnd_keys (uint8_t k[92])
{
    tm_rand(k, 92);
}

/**
 * @brief Check one-hop forward recognition and backward reply handling.
 *
 * The relay checks the Df-seeded digest after peeling its forward layer, the
 * decoded command, stream ID and payload are checked, and the client attributes
 * the reply to hop 1 through Db. A corrupted body is returned as unrecognized.
 */
static void
t_onehop (void)
{
    /* The relay side of a one-hop circuit recognizes the client's RELAY cell
     * by the Df-seeded digest, and the checked command, stream ID and payload
     * are decoded after peeling. Its reply is attributed to hop 1 through Db.
     * Normative:
     * https://spec.torproject.org/tor-spec/routing-relay-cells.html +
     * relay-cells.md#digest-field; a wrong digest chain drops circuits. */
    SCENARIO("a one-hop circuit recognizes a relay cell by its forward digest "
             "and attributes the reply to hop 1");

    uint8_t         k[92];
    tm_circuit *    client_circ = NULL, *r1 = NULL;
    tm_buf          body, back;
    uint8_t         plain[509], back_copy[509], back_plain[509];
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * data;
    size_t          dl;
    int             hop_recognized = 0, recognized = 0, from = 0;

    GIVEN("a client circuit whose single hop is the relay under test")
    {
        rnd_keys(k);
        client_circ = tm_circuit_new_client();
        T_CHECK(tm_circuit_append_hop(client_circ, k, NULL) == 0);
        r1 = tm_circuit_new_relay_side(k);
        tm_buf_init(&body);
        tm_buf_init(&back);
    }

    WHEN("the client seals a RELAY DATA cell for hop 1")
    {
        T_CHECK(tm_circuit_wrap(client_circ, 1, TM_RELAY_DATA, 7, "hello", 5,
                                &body) == 0);
        T_EQINT(body.len - body.off,
                509); /* CELL_BODY_LEN: preliminaries.md#msg-len */
    }

    THEN("the relay strips its layer and recognizes the cell through its "
         "forward digest")
    {
        T_CHECK(tm_circuit_relay_recv_fwd(r1, body.bytes, 509, plain,
                                          &hop_recognized) == 1);
        T_EQINT(hop_recognized, 1);
    }

    AND("the decrypted envelope carries the command, stream ID and data as "
        "sent")
    {
        T_CHECK(tm_relay_decode(plain, 509, &cmd, &sid, &data, &dl,
                                &recognized) == 0);
        T_EQINT(cmd, TM_RELAY_DATA);
        T_EQINT(sid, 7);
        T_EQINT(dl, 5);
        recognized = 0; /* 'recognized' is not asserted here */
        T_EQBIN(data, "hello", 5);
    }

    WHEN("the relay originates a DATA reply, stamped with its backward digest")
    {
        T_CHECK(tm_relay_encode(&back, TM_RELAY_DATA, 7, "world", 5) == 0);
        memcpy(back_copy, back.bytes, 509);
        T_CHECK(tm_circuit_relay_send_back(r1, back_copy, 509, 1) == 0);
    }

    THEN("the client recognizes the reply and learns that hop 1 sent it")
    {
        /* routing-relay-cells.md#routing-to-the-origin: first matching hop is
         * the sender */
        T_CHECK(tm_circuit_unwrap_back(client_circ, back_copy, 509, &from,
                                       back_plain) == 1);
        T_EQINT(from, 1);
    }

    AND("the payload survived the backward layer")
    {
        T_CHECK(tm_relay_decode(back_plain, 509, &cmd, &sid, &data, &dl,
                                &recognized) == 0);
        T_EQINT(cmd, TM_RELAY_DATA);
        T_EQINT(dl, 5);
        T_EQBIN(data, "world", 5);
    }

    WHEN("a cell is corrupted in transit before the relay decrypts it")
    {
        tm_buf_free(&body);
        tm_buf_init(&body);
        T_CHECK(tm_circuit_wrap(client_circ, 1, TM_RELAY_DATA, 8, "abc", 3,
                                &body) == 0);
        body.bytes[100] ^= 0x10;
    }

    THEN("the digest check fails and the relay forwards it unrecognized")
    {
        /* relay-cells.md#relay-cells: unrecognized bytes must not enter the
         * running digest */
        T_CHECK(tm_circuit_relay_recv_fwd(r1, body.bytes, 509, plain,
                                          &hop_recognized) == 0);
        T_EQINT(hop_recognized, 0);
    }

    tm_buf_free(&body);
    tm_buf_free(&back);
    tm_circuit_free(client_circ);
    tm_circuit_free(r1);
}

/**
 * @brief Check destination-only recognition and layered backward replies.
 *
 * On a three-hop circuit, hops 1 and 2 pass a cell sealed for hop 3 after
 * stripping their forward layers; hop 3 recognizes it. Backward replies are
 * stamped only when originated is 1, and the client reports the matching hop.
 * A second EXTEND2 case checks destination hop 2.
 */
static void
t_threehop (void)
{
    /* Onion-layered RELAY cells: only the destination recognizes a cell,
     * earlier hops strip a layer and forward, and only the originator stamps a
     * backward digest. Normative:
     * https://spec.torproject.org/tor-spec/routing-relay-cells.html +
     * relay-cells.md: a mis-stamped layer can leak the payload or drop the
     * circuit. */
    SCENARIO("on a three-hop circuit only the hop a relay cell is sealed for "
             "recognizes it");

    uint8_t         k1[92], k2[92], k3[92];
    tm_circuit *    client_circ = NULL, *r1 = NULL, *r2 = NULL, *r3 = NULL;
    tm_buf          body;
    uint8_t         plain[509];
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * data;
    size_t          dl;
    int             hop_recognized = 0, recognized = 0, from = 0;

    GIVEN("a client circuit of three hops and a relay-side instance per hop")
    {
        rnd_keys(k1);
        rnd_keys(k2);
        rnd_keys(k3);
        client_circ = tm_circuit_new_client();
        T_CHECK(tm_circuit_append_hop(client_circ, k1, NULL) == 0);
        T_CHECK(tm_circuit_append_hop(client_circ, k2, NULL) == 0);
        T_CHECK(tm_circuit_append_hop(client_circ, k3, NULL) == 0);
        r1 = tm_circuit_new_relay_side(k1);
        r2 = tm_circuit_new_relay_side(k2);
        r3 = tm_circuit_new_relay_side(k3);
        tm_buf_init(&body);
    }

    WHEN("the client seals a RELAY DATA cell destined for hop 3")
    {
        T_CHECK(tm_circuit_wrap(client_circ, 3, TM_RELAY_DATA, 9, "xyz", 3,
                                &body) == 0);
    }

    THEN("hops 1 and 2 strip their layer and pass the cell through")
    {
        T_CHECK(tm_circuit_relay_recv_fwd(r1, body.bytes, 509, plain,
                                          &hop_recognized) == 0);
        T_EQINT(hop_recognized, 0);
        T_CHECK(tm_circuit_relay_recv_fwd(r2, body.bytes, 509, plain,
                                          &hop_recognized) == 0);
        T_EQINT(hop_recognized, 0);
    }

    AND("hop 3, the destination, recognizes it and recovers the payload")
    {
        T_CHECK(tm_circuit_relay_recv_fwd(r3, body.bytes, 509, plain,
                                          &hop_recognized) == 1);
        T_EQINT(hop_recognized, 1);
        T_CHECK(tm_relay_decode(plain, 509, &cmd, &sid, &data, &dl,
                                &recognized) == 0);
        T_EQINT(cmd, TM_RELAY_DATA);
        T_EQINT(sid, 9);
        T_EQBIN(data, "xyz", 3);
    }

    WHEN("hop 3 originates the answer and hops 2 and 1 relay it backward")
    {
        /* only the originator stamps a digest (Db); the others add their Kb
         * layer only */
        T_CHECK(tm_circuit_relay_send_back(r3, plain, 509, 1) == 0);
        T_CHECK(tm_circuit_relay_send_back(r2, plain, 509, 0) == 0);
        T_CHECK(tm_circuit_relay_send_back(r1, plain, 509, 0) == 0);
    }

    THEN("the client recognizes the answer on hop 3's backward digest")
    {
        T_CHECK(tm_circuit_unwrap_back(client_circ, plain, 509, &from,
                                       body.bytes) == 1);
        T_EQINT(from, 3);
    }

    AND("the payload is the one hop 3 received")
    {
        T_CHECK(tm_relay_decode(body.bytes, 509, &cmd, &sid, &data, &dl,
                                &recognized) == 0);
        T_EQINT(cmd, TM_RELAY_DATA);
        T_EQINT(sid, 9);
        T_EQBIN(data, "xyz", 3);
    }

    WHEN("the client seals an EXTEND2 destined for hop 2")
    {
        tm_buf_free(&body);
        tm_buf_init(&body);
        /* EXTEND2 is a control command: StreamID must be zero
         * (relay-cells.md#relay-cells) */
        T_CHECK(tm_circuit_wrap(client_circ, 2, TM_RELAY_EXTEND2, 0, "E2", 2,
                                &body) == 0);
    }

    THEN("EXTEND2 to hop 2 is only recognized by the second relay")
    {
        T_CHECK(tm_circuit_relay_recv_fwd(r1, body.bytes, 509, plain,
                                          &hop_recognized) == 0);
        T_CHECK(tm_circuit_relay_recv_fwd(r2, body.bytes, 509, plain,
                                          &hop_recognized) == 1);
        /* 'plain' now holds the cell as hop 2 sees it; its bytes are not
         * asserted */
    }

    WHEN("hop 2 answers and hop 1 relays the answer backward")
    {
        T_CHECK(tm_circuit_relay_send_back(r2, plain, 509, 1) == 0);
        T_CHECK(tm_circuit_relay_send_back(r1, plain, 509, 0) == 0);
    }

    THEN("the client sees the reply as coming from hop 2")
    {
        T_CHECK(tm_circuit_unwrap_back(client_circ, plain, 509, &from,
                                       body.bytes) == 1);
        T_EQINT(from, 2);
    }

    AND("the mock relay echoes the envelope it received, so the command still "
        "reads EXTEND2")
    {
        T_CHECK(tm_relay_decode(body.bytes, 509, &cmd, &sid, &data, &dl,
                                &recognized) == 0);
        T_EQINT(cmd, TM_RELAY_EXTEND2);
    }

    tm_buf_free(&body);
    tm_circuit_free(client_circ);
    tm_circuit_free(r1);
    tm_circuit_free(r2);
    tm_circuit_free(r3);
}

/**
 * @brief Check rolling AES-CTR and SHA-1 digest state across two cells.
 *
 * A fresh AES context must discard the first 509-byte keystream range before
 * decrypting the second cell. The test then compares the first four bytes of
 * SHA1(Df | zA | zB) with the second cell's digest field; it does not compare
 * the full 20-byte digest.
 */
static void
t_rolling (void)
{
    /* One rolling AES-128-CTR keystream and one chained SHA-1 digest per hop:
     * every 509-byte cell advances both; the all-zero IV is only the *initial*
     * IV, never a per-cell reset. Normative:
     * https://spec.torproject.org/tor-spec/relay-cells.html#digest-field +
     * setting-circuit-keys.md; ADR-007. */
    SCENARIO("consecutive cells to one hop advance a single keystream and "
             "chain one digest");

    uint8_t         k[92];
    tm_circuit *    client_circ = NULL;
    tm_buf          cell_a, cell_b;
    tm_aes *        s0, *s1;
    tm_md *         h;
    uint8_t         pA[509], za[509], adv[509], pB[509], zb[509], dexp[20];
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * data;
    size_t          dl;
    int             recognized = 0;

    GIVEN("a client circuit with one hop")
    {
        rnd_keys(k);
        client_circ = tm_circuit_new_client();
        T_CHECK(tm_circuit_append_hop(client_circ, k, NULL) == 0);
        tm_buf_init(&cell_a);
        tm_buf_init(&cell_b);
    }

    WHEN("the client seals the first DATA cell for that hop")
    {
        T_CHECK(tm_circuit_wrap(client_circ, 1, TM_RELAY_DATA, 7, "hello", 5,
                                &cell_a) == 0);
        T_EQINT(cell_a.len, 509);
    }

    THEN("one pass of the Kf keystream removes the onion layer")
    {
        s0 = tm_aes_ctr_new(k + 40);
        T_CHECK(s0 && tm_aes_ctr_crypt(s0, cell_a.bytes, 509, pA) == 0);
        tm_aes_ctr_free(s0);
        T_CHECK(tm_relay_decode(pA, 509, &cmd, &sid, &data, &dl, &recognized) ==
                0);
        T_EQINT(cmd, TM_RELAY_DATA);
        T_EQBIN(data, "hello", 5);
    }

    AND("its digest is SHA1(Df | cellA with the digest field zeroed)")
    {
        memcpy(za, pA, 509);
        memset(za + TM_RELAY_DIGEST_OFF, 0, 4);
        h = tm_md_new_sha1();
        T_CHECK(h && tm_md_update(h, k, 20) == 0 &&
                tm_md_update(h, za, 509) == 0);
    }

    WHEN("the client seals a second cell carrying the same payload")
    {
        T_CHECK(tm_circuit_wrap(client_circ, 1, TM_RELAY_DATA, 8, "hello", 5,
                                &cell_b) == 0);
    }

    THEN("the keystream is 509 bytes further along, so two passes are needed "
         "to read it")
    {
        s1 = tm_aes_ctr_new(k + 40);
        T_CHECK(tm_aes_ctr_crypt(s1, cell_b.bytes, 509, adv) ==
                0); /* keystream discarded */
        T_CHECK(tm_aes_ctr_crypt(s1, cell_b.bytes, 509, pB) == 0);
        tm_aes_ctr_free(s1);
        T_CHECK(tm_relay_decode(pB, 509, &cmd, &sid, &data, &dl, &recognized) ==
                0);
        T_EQINT(cmd, TM_RELAY_DATA);
        T_EQINT(sid, 8);
        T_EQBIN(data, "hello", 5);
    }

    AND("the digest chains: digest_B = SHA1(Df | zA | zB), zB being pB with "
        "its digest zeroed")
    {
        /* only bytes with the digest field set to zero enter the running hash
         */
        memcpy(zb, pB, 509);
        memset(zb + TM_RELAY_DIGEST_OFF, 0, 4);
        T_CHECK(tm_md_update(h, zb, 509) == 0);
        T_CHECK(tm_md_digest_now(h, dexp, 20) == 0);
        tm_md_free(h);
        T_EQBIN(pB + TM_RELAY_DIGEST_OFF, dexp, 4);
    }

    tm_buf_free(&cell_a);
    tm_buf_free(&cell_b);
    tm_circuit_free(client_circ);
}

/**
 * @brief Run the circuit scenarios in order.
 *
 * The scenarios cover one-hop recognition, three-hop layering and the rolling
 * digest chain.
 */
static void
tm_tests_run (void)
{
    t_onehop();
    t_threehop();
    t_rolling();
}
T_MAIN()
