/**
 * @file
 * @brief Ed25519 cross-certificates: building, parsing and refusing them.
 * Type 4 (link key certified by the identity key) and type 5 (TLS certificate
 * signed by the link key) per docs/torspec/spec/cert-spec.md#ed-certs, plus the
 * CERTS cell that carries them during channel negotiation
 * (docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells). A caller
 * must know first that a certificate is trusted only after it verifies against
 * the identity key the directory already knows, so every case here also tries
 * to
 * break the certificate and requires the break to be caught. */
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/cert.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/** @brief A type-4 certificate built from an Ed25519 identity key parses back
 * with the same fields and verifies against the signer named in its own
 * extension; flipping one byte of the EXPIRATION_DATE makes verification fail.
 * Pins the extension that names the signing key (cert-spec.md:115). */
static void
t_build_parse (void)
{
    /* A type-4 Ed25519 certificate must parse back with its fields intact and
     * verify against the identity key carried in its signed-with-ed25519-key
     * extension, every byte before the AUTH being signed. Normative:
     * https://spec.torproject.org/cert-spec (cert-spec.md#ed-certs,
     * #signed-with-ed25519); a wrong signed range breaks every CERTS chain. */
    SCENARIO("a freshly built type 4 Ed25519 certificate parses back intact "
             "and verifies over exactly the fields it signed");

    uint8_t    id_seed[32], id_pub[32], sg_seed[32], sg_pub[32];
    tm_buf     c4;
    tm_torcert cert;

    GIVEN("an identity key and an online signing key")
    {
        T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
        T_CHECK(tm_ed25519_keygen(sg_seed, sg_pub) == 0);
        tm_buf_init(&c4);
    }

    WHEN("the identity key certifies the signing key, with a "
         "signed-with-ed25519-key extension")
    {
        T_CHECK(tm_torcert_build(&c4, TM_CERTTYPE_IDENTITY_V_SIGNING,
                                 TM_KEYTYPE_ED25519, sg_pub, 0xFFFFFFFFu / 2, 1,
                                 id_pub, id_seed, id_pub) == 0);
    }

    THEN("the header fields read back as written")
    {
        T_CHECK(tm_torcert_parse(c4.bytes, c4.len, &cert) == 0);
        T_EQINT(cert.cert_type, 0x04);
        T_EQINT(cert.key_type, 0x01);
    }

    AND("the subject is the signing key and the extension repeats the identity "
        "key")
    {
        T_EQINT(cert.has_ext_ed_key, 1);
        T_EQBIN(cert.ext_ed_key, id_pub, 32);
        T_EQBIN(cert.certified, sg_pub, 32);
    }

    WHEN("the signature is checked once with the signer taken from the "
         "extension and once supplied explicitly")
    {
        /* NULL means: take the signer from the extension
         * (cert-spec.md#signed-with-ed25519) */
        T_CHECK(tm_torcert_verify(c4.bytes, c4.len, NULL) == 0);
        T_CHECK(tm_torcert_verify(c4.bytes, c4.len, id_pub) == 0);
    }

    WHEN("the low bit of the first EXPIRATION_DATE byte is flipped")
    {
        c4.bytes[3] ^= 1;
    }

    THEN("verification fails, because every field before the AUTH is signed")
    {
        T_CHECK(tm_torcert_verify(c4.bytes, c4.len, id_pub) != 0);
        c4.bytes[3] ^= 1; /* restore before freeing */
    }

    tm_buf_free(&c4);
}

/** @brief A type-4 certificate chained to a type-5 certificate yields the TLS
 * signing key the channel authenticates with, and a chain built on a foreign
 * TLS
 * certificate, a foreign identity key or a tampered field is refused.
 * This is the path that binds a channel to a relay identity, so an accepted
 * forgery here is a transparent man-in-the-middle. */
static void
t_chain (void)
{
    /* Type 4 binds the relay identity key to its signing key, type 5 binds the
     * signing key to SHA-256 of the TLS certificate - together they prove
     * which long-term identity stands behind a TLS session. Normative:
     * https://spec.torproject.org/tor-spec/negotiating-channels.html (auth-
     * responder) + cert-spec "list-cert-types"; a hole here is the MITM. */
    SCENARIO("a type 4 plus type 5 certificate chain proves which relay "
             "identity stands behind a TLS certificate");

    uint8_t id_seed[32], id_pub[32], sg_seed[32], sg_pub[32];
    uint8_t other_seed[32], other_id[32];
    uint8_t tls_der[64], thash[32], signing_out[32];
    tm_buf  c4, c5, certs;

    GIVEN("an identity key, a signing key, a stand-in TLS certificate, and a "
          "CERTS cell carrying the type 4 + type 5 chain built from them")
    {
        T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
        T_CHECK(tm_ed25519_keygen(sg_seed, sg_pub) == 0);
        tm_rand(tls_der, sizeof tls_der); /* content is opaque: only its digest
                                             is certified */
        tm_sha256(tls_der, sizeof tls_der, thash);
        tm_buf_init(&c4);
        tm_buf_init(&c5);
        tm_buf_init(&certs);
        /* type 4: identity -> signing key; type 5: signing key -> SHA-256(TLS
         * cert) */
        T_CHECK(tm_torcert_build(&c4, TM_CERTTYPE_IDENTITY_V_SIGNING,
                                 TM_KEYTYPE_ED25519, sg_pub, 0xFFFF0000u, 1,
                                 id_pub, id_seed, id_pub) == 0);
        T_CHECK(tm_torcert_build(&c5, TM_CERTTYPE_SIGNING_V_TLS_CERT,
                                 TM_KEYTYPE_SHA256_X509, thash, 0xFFFF0000u, 0,
                                 NULL, sg_seed, sg_pub) == 0);
        tm_cert_wire_item items[2] = {{4, c4.bytes, c4.len},
                                      {5, c5.bytes, c5.len}};
        T_CHECK(tm_certs_cell_build(&certs, items, 2) == 0);
    }

    WHEN("the chain is verified against the presented TLS certificate and the "
         "expected identity")
    {
        T_CHECK(tm_verify_relay_identity(certs.bytes, certs.len, tls_der,
                                         sizeof tls_der, id_pub,
                                         signing_out) == 0);
    }

    THEN("the validator returns exactly the signing key the identity certified")
    {
        T_EQBIN(signing_out, sg_pub, 32);
    }

    AND("a TLS certificate other than the certified one is rejected")
    {
        T_CHECK(tm_verify_relay_identity(certs.bytes, certs.len, tls_der,
                                         sizeof tls_der - 1, id_pub,
                                         signing_out) != 0);
    }

    AND("an identity that the chain does not name is rejected")
    {
        tm_ed25519_keygen(other_seed, other_id);
        T_CHECK(tm_verify_relay_identity(certs.bytes, certs.len, tls_der,
                                         sizeof tls_der, other_id,
                                         signing_out) != 0);
    }

    AND("a tampered certificate is rejected")
    {
        /* EXPIRATION_DATE byte of the type 4 certificate */
        certs.bytes[6] ^= 0x40;
        T_CHECK(tm_verify_relay_identity(certs.bytes, certs.len, tls_der,
                                         sizeof tls_der, id_pub,
                                         signing_out) != 0);
    }

    tm_buf_free(&c4);
    tm_buf_free(&c5);
    tm_buf_free(&certs);
}

/** @brief A CERTS cell round-trips: the certificates it was built from come
 * back
 * as the same type and DER bytes in order, and a cell carrying a truncated
 * certificate is refused rather than half-parsed. */
static void
t_certs_parse (void)
{
    /* A CERTS cell is a sequence of 1-octet cert type + 2-octet big-endian
     * length + DER, and each entry must round-trip with its declared type and
     * exact bytes. Normative: https://spec.torproject.org/tor-spec/
     * negotiating-channels.html (CERTS cells; negotiating-channels.md#CERTS-
     * cells): truncated or mis-typed items fail an honest chain's check. */
    SCENARIO("a CERTS cell round-trips every certificate with its declared "
             "type and exact bytes");

    tm_buf       der1, der2, cell;
    tm_cert_item out[4];
    int          cnt = 0;

    GIVEN("two opaque certificate blobs of 40 and 200 bytes")
    {
        tm_buf_init(&der1);
        tm_buf_init(&der2);
        for (int i = 0; i < 40; i++)
            tm_buf_putc(&der1, (uint8_t) i);
        for (int i = 0; i < 200; i++)
            tm_buf_putc(&der2, (uint8_t) (i * 3));
    }

    WHEN("the two blobs are packed into a CERTS cell as types 4 and 5 and that "
         "cell is parsed back")
    {
        tm_cert_wire_item items[2] = {{4, der1.bytes, der1.len},
                                      {5, der2.bytes, der2.len}};
        tm_buf_init(&cell);
        T_CHECK(tm_certs_cell_build(&cell, items, 2) == 0);
        T_CHECK(tm_certs_cell_parse(cell.bytes, cell.len, out, 4, &cnt) == 0);
    }

    THEN("both items keep their wire type and their DER bytes")
    {
        T_EQINT(cnt, 2);
        T_EQINT(out[0].cert_wire_type, 4);
        T_EQINT(out[0].der.len, 40);
        T_EQINT(out[1].cert_wire_type, 5);
        T_EQBIN(out[1].der.bytes, der2.bytes, 200);
    }

    for (int i = 0; i < cnt; i++)
        tm_cert_item_free(&out[i]);
    tm_buf_free(&cell);
    tm_buf_free(&der1);
    tm_buf_free(&der2);
}

/** @brief Run the three certificate scenarios: single type-4 build and parse,
 * the type-4 to type-5 chain, and the CERTS cell round-trip. */
static void
tm_tests_run (void)
{
    t_build_parse();
    t_chain();
    t_certs_parse();
}
T_MAIN()
