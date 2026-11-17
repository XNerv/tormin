#include "test.h"
#include "tormin/cert.h"
#include "tormin/crypto.h"

static void t_build_parse(void) {
    T_CASE("torcert build/parse/verify");
    uint8_t id_seed[32], id_pub[32], sg_seed[32], sg_pub[32];
    T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
    T_CHECK(tm_ed25519_keygen(sg_seed, sg_pub) == 0);
    tm_buf c4; tm_buf_init(&c4);
    T_CHECK(tm_torcert_build(&c4, TM_CERTTYPE_IDENTITY_V_SIGNING, TM_KEYTYPE_ED25519,
                             sg_pub, 0xFFFFFFFFu / 2, 1, id_pub, id_seed, id_pub) == 0);
    tm_torcert pc;
    T_CHECK(tm_torcert_parse(c4.b, c4.len, &pc) == 0);
    T_EQINT(pc.cert_type, 0x04);
    T_EQINT(pc.key_type, 0x01);
    T_EQINT(pc.has_ext_ed_key, 1);
    T_EQBIN(pc.ext_ed_key, id_pub, 32);
    T_EQBIN(pc.certified, sg_pub, 32);
    T_CHECK(tm_torcert_verify(c4.b, c4.len, NULL) == 0);           /* usa ext key */
    T_CHECK(tm_torcert_verify(c4.b, c4.len, id_pub) == 0);
    c4.b[3] ^= 1;
    T_CHECK(tm_torcert_verify(c4.b, c4.len, id_pub) != 0);         /* expiração adulterada */
    c4.b[3] ^= 1;
    tm_buf_free(&c4);
}

static void t_chain(void) {
    T_CASE("cadeia CERTS tipo 4+5 + hash do cert TLS");
    uint8_t id_seed[32], id_pub[32], sg_seed[32], sg_pub[32], tls_hash_seed[32];
    T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);
    T_CHECK(tm_ed25519_keygen(sg_seed, sg_pub) == 0);
    /* "DER do certificado TLS": no teste é só um blob */
    uint8_t tls_der[64]; tm_rand(tls_der, sizeof tls_der); (void)tls_hash_seed;
    uint8_t thash[32]; tm_sha256(tls_der, sizeof tls_der, thash);
    tm_buf c4, c5; tm_buf_init(&c4); tm_buf_init(&c5);
    T_CHECK(tm_torcert_build(&c4, TM_CERTTYPE_IDENTITY_V_SIGNING, TM_KEYTYPE_ED25519,
                             sg_pub, 0xFFFF0000u, 1, id_pub, id_seed, id_pub) == 0);
    T_CHECK(tm_torcert_build(&c5, TM_CERTTYPE_SIGNING_V_TLS_CERT, TM_KEYTYPE_SHA256_X509,
                             thash, 0xFFFF0000u, 0, NULL, sg_seed, sg_pub) == 0);
    tm_cert_wire_item items[2] = {
        { 4, c4.b, c4.len }, { 5, c5.b, c5.len },
    };
    tm_buf certs; tm_buf_init(&certs);
    T_CHECK(tm_certs_cell_build(&certs, items, 2) == 0);
    uint8_t signing_out[32];
    T_CHECK(tm_verify_relay_identity(certs.b, certs.len, tls_der, sizeof tls_der,
                                     id_pub, signing_out) == 0);
    T_EQBIN(signing_out, sg_pub, 32);
    /* negativas */
    T_CHECK(tm_verify_relay_identity(certs.b, certs.len, tls_der, sizeof tls_der - 1,
                                     id_pub, signing_out) != 0); /* TLS cert diferente */
    uint8_t other_seed[32], other_id[32]; tm_ed25519_keygen(other_seed, other_id);
    T_CHECK(tm_verify_relay_identity(certs.b, certs.len, tls_der, sizeof tls_der,
                                     other_id, signing_out) != 0); /* identidade errada */
    certs.b[6] ^= 0x40;  /* adultera DER do item 4 */
    T_CHECK(tm_verify_relay_identity(certs.b, certs.len, tls_der, sizeof tls_der,
                                     id_pub, signing_out) != 0);
    tm_buf_free(&c4); tm_buf_free(&c5); tm_buf_free(&certs);
}

static void t_certs_parse(void) {
    T_CASE("CERTS cell roundtrip parse");
    tm_buf der1, der2; tm_buf_init(&der1); tm_buf_init(&der2);
    for (int i = 0; i < 40; i++) tm_buf_putc(&der1, (uint8_t)i);
    for (int i = 0; i < 200; i++) tm_buf_putc(&der2, (uint8_t)(i * 3));
    tm_cert_wire_item it[2] = { {4, der1.b, der1.len}, {5, der2.b, der2.len} };
    tm_buf cell; tm_buf_init(&cell);
    T_CHECK(tm_certs_cell_build(&cell, it, 2) == 0);
    tm_cert_item out[4]; int cnt = 0;
    T_CHECK(tm_certs_cell_parse(cell.b, cell.len, out, 4, &cnt) == 0);
    T_EQINT(cnt, 2);
    T_EQINT(out[0].cert_wire_type, 4);
    T_EQINT(out[0].der.len, 40);
    T_EQINT(out[1].cert_wire_type, 5);
    T_EQBIN(out[1].der.b, der2.b, 200);
    for (int i = 0; i < cnt; i++) tm_cert_item_free(&out[i]);
    tm_buf_free(&cell); tm_buf_free(&der1); tm_buf_free(&der2);
}

static void tm_tests_run(void) { t_build_parse(); t_chain(); t_certs_parse(); }
T_MAIN()
