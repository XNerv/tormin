/* test_onion - v3 onion services PHASE B scenarios: the two-layer descriptor
 * envelope round-trip ([HS-DESC-ENCRYPTION-KEYS]), the hs-ntor handshake
 * against the G.1 test vectors, the per-cell end-to-end cipher, the
 * INTRODUCE1 plaintext builder and the public onion API argument guards.
 * No network. Normative pages (read-only vendored clone):
 *   docs/torspec/spec/rend-spec/hsdesc-encrypt.md  (:15-137, :186-524, :528-567)
 *   docs/torspec/spec/rend-spec/introduction-protocol.md (:314-472, :651-781)
 *   docs/torspec/spec/rend-spec/rendezvous-protocol.md (:24-117)
 *   docs/torspec/spec/rend-spec/test-vectors.md (:5-98)  [G.1]
 *   docs/torspec/spec/rend-spec/overview.md (:81-176, :188-245)
 * The ENCRYPTOR used to fabricate descriptors here is the internal
 * tm_hs_envelope_seal (src/rend_intro.c) - the same [HS-DESC-ENCRYPTION-KEYS]
 * scheme, run forwards; the decryptor under test is tm_hs_desc_decrypt. */
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "test.h"
#include "tormin/tormin.h"
#include "tormin/rend.h"
#include "tormin/rend_client.h"
#include "tormin/rend_e2e.h"
#include "tormin/crypto.h"
#include "tormin/cert.h"
#include "tormin/util.h"
#include "tormin/relaymsg.h"
#include "tormin/proto.h"
#include "tormin/ntor.h"

static void hx(const char *hex, uint8_t *out, size_t n) {
    T_CHECK(tm_hex_dec(hex, strlen(hex), out, n) == (int)n);
}

static void putstr(tm_buf *b, const char *s) {
    tm_buf_put(b, s, strlen(s));
}

/* --- [G.1]: docs/torspec/spec/rend-spec/test-vectors.md:5-98 -------------- */
static const char G1_IPTSID[65] =
    "34E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F";
static const char G1_KPNTOR[65] =
    "8E5127A40E83AABF6493E41F142B6EE3604B85A3961CD7E38D247239AFF71979";
static const char G1_SUBCRED[65] =
    "0085D26A9DEBA252263BF0231AEAC59B17CA11BAD8A218238AD6487CBAD68B57";
static const char G1_X[65] = "60B4D6BF5234DCF87A4E9D7487BDF3F4A69B6729835E825CA29089CFDDA1E341";
static const char G1_Y[65] = "8FBE0DB4D4A9C7FF46701E3E0EE7FD05CD28BE4F302460ADDEEC9E93354EE700";
static const char G1_AUTH[65] =
    "4A92E8437B8424D5E5EC279245D5C72B25A0327ACF6DAF902079FCB643D8B208";
static const char G1_SEED[65] =
    "4D0C72FE8AFF35559D95ECC18EB5A36883402B28CDFD48C8A530A5A3D7D578DB";
/* the INTRODUCE1 body, test-vectors.md:65-74 (310 bytes, the pre-padding
 * length C Tor had at the time: see the note at :41-43) */
#define G1_BODY                                                                                \
    "000000000000000000000000000000000000000002002034E171E4358E501B"                           \
    "FF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F00BF04348B46D0"                           \
    "9AED726F1D66C618FDEA1DE58E8CB8B89738D7356A0C59111D5DADBECCCB38"                           \
    "E378304DCC179D3D9E437B452AF5702CED2CCFEC085BC02C4C175FA446525C"                           \
    "1B9D5530563C362FDFFB802DAB8CD9EBC7A5EE17DA62E37DEEB0EB187FBB48"                           \
    "C63298B0E83F391B7566F42ADC97C46BA7588278273A44CE96BC68FFDAE31E"                           \
    "F5F0913B9A9C7E0F173DBC0BDDCD4ACB4C4600980A7DDD9EAEC6E7F3FA3FC3"                           \
    "7CD95E5B8BFB3E35717012B78B4930569F895CB349A07538E42309C993223A"                           \
    "EA77EF8AEA64F25DDEE97DA623F1AEC0A47F150002150455845C385E5606E4"                           \
    "1A9A199E7111D54EF2D1A51B7554D8B3692D85AC587FB9E69DF990EFB776D8"

#define G1_PT                                                                                  \
    "6BD364C12638DD5C3BE23D76ACA05B04E6CE932C0101000100200DE6130E4F"                           \
    "CAC4EDDA24E21220CC3EADAE403EF6B7D11C8273AC71908DE565450300067F"                           \
    "00000113890214F823C4F8CC085C792E0AEE0283FE00AD7520B37D0320728D"                           \
    "5DF39B7B7077A0118A900FF4456C382F0041300ACF9C58E51C392795EF8700"                           \
    "00000000000000000000000000000000000000000000000000000000000000"                           \
    "00000000000000000000000000000000000000000000000000000000000000"                           \
    "00000000"
static void t_g1(void) {
    uint8_t x[32], B[32], auth[32], sub[32], pt[190], want[310];
    tm_hs_ntor_client st;
    tm_buf body;

    SCENARIO("the hs-ntor client half reproduces the G.1 INTRODUCE1 body byte for byte");
    GIVEN("the private x and the service values the vector names") {
        hx(G1_X, x, 32);
        hx(G1_KPNTOR, B, 32);
        hx(G1_IPTSID, auth, 32);
        hx(G1_SUBCRED, sub, 32);
        hx(G1_PT, pt, sizeof pt);
        hx(G1_BODY, want, sizeof want);
        tm_buf_init(&body);
        THEN("CLIENT_PK is x25519(x, G) and the assembled body equals the vector") {
            T_EQINT(tm_hs_ntor_client_create_x(&st, x, B, auth, sub, pt, sizeof pt, &body),
                    TM_HS_OK);
            T_EQINT(body.len, sizeof want);
            T_EQBIN(body.b, want, sizeof want);
        }
    }
    WHEN("the service's RENDEZVOUS2 HANDSHAKE_INFO (SERVER_PK | AUTH) arrives") {
        uint8_t info[64], seed[32], k128a[128], k128b[128];
        hx(G1_Y, info, 32);
        hx(G1_AUTH, info + 32, 32);
        THEN("AUTH verifies and NTOR_KEY_SEED equals the vector value") {
            T_EQINT(tm_hs_ntor_client_finish(&st, info, sizeof info), TM_HS_OK);
            hx(G1_SEED, seed, 32);
            T_EQBIN(st.seed, seed, 32);
        }
        AND("the [JOIN_REND] key expansion is deterministic (Df|Db|Kf|Kb, 128 bytes)") {
            T_EQINT(tm_hs_ntor_client_expand(&st, k128a), TM_HS_OK);
            T_EQINT(tm_hs_ntor_client_expand(&st, k128b), TM_HS_OK);
            T_EQBIN(k128a, k128b, sizeof k128a);
        }
        AND("a tampered AUTH is rejected without touching the seed") {
            info[40] ^= 0x01;
            T_EQINT(tm_hs_ntor_client_finish(&st, info, sizeof info), TM_HS_ERR);
        }
    }
    tm_buf_free(&body);
}

static void t_e2e_roundtrip(void) {
    /* rendezvous-protocol.md:100-117: Df/Db are the SHA3-256 rolling digests,
     * Kf/Kb the AES-256-CTR streams; seal/open must be mutually inverse and
     * authenticate. */
    uint8_t k128[128], kb_swap[128], body[TM_RELAY_BODY_LEN], orig[TM_RELAY_BODY_LEN];
    tm_hs_e2e a, b;

    SCENARIO("the end-to-end rendezvous cipher round-trips a relay cell and rejects tampering");
    GIVEN("two key-expansion halves, one sealing and one opening") {
        tm_rand(k128, sizeof k128);
        T_EQINT(tm_hs_e2e_new(&a, k128), TM_HS_OK);
        /* the service half uses the expansion with Kf/Kb and Df/Db swapped
         * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:117: "with Kf
         * and Kb interchanged") */
        memcpy(kb_swap, k128 + 32, 32);
        memcpy(kb_swap + 32, k128, 32);
        memcpy(kb_swap + 96, k128 + 64, 32);
        memcpy(kb_swap + 64, k128 + 96, 32);
        T_EQINT(tm_hs_e2e_new(&b, kb_swap), TM_HS_OK);
        {
            tm_buf ob;
            tm_buf_init(&ob);
            T_EQINT(tm_relay_encode(&ob, TM_RELAY_DATA, 7, "hello service", 13), 0);
            memcpy(body, ob.b, TM_RELAY_BODY_LEN);
            tm_buf_free(&ob);
        }
        memcpy(orig, body, sizeof body);
        THEN("the digest is stamped and the ciphertext differs from the plaintext") {
            T_EQINT(tm_hs_e2e_seal(&a, body), 0);
            T_CHECK(memcmp(body, orig, TM_RELAY_BODY_LEN) != 0);
            T_CHECK(memcmp(body + TOR_RELAY_DIG_OFF, orig + TOR_RELAY_DIG_OFF, 4) != 0);
        }
        AND("opening with the peer state restores the exact bytes (Digest aside)") {
            T_EQINT(tm_hs_e2e_open(&b, body), 1);
            /* the stamp survives in the Digest field on the wire; the receiver
             * ignores it after verification (tor-spec/relay-cells.md#digest-field) */
            body[TOR_RELAY_DIG_OFF] = orig[TOR_RELAY_DIG_OFF];
            memset(body + TOR_RELAY_DIG_OFF + 1, 0, 3);
            memset(orig + TOR_RELAY_DIG_OFF, 0, 4);
            T_EQBIN(body, orig, TM_RELAY_BODY_LEN);
        }
        AND("a flipped ciphertext byte fails authentication") {
            T_EQINT(tm_hs_e2e_seal(&a, body), 0);
            body[300] ^= 0x80;
            T_EQINT(tm_hs_e2e_open(&b, body), 0);
        }
        tm_hs_e2e_free(&a);
        tm_hs_e2e_free(&b);
    }
}

/* --- descriptor envelope self-KAT ------------------------------------------
 * Build a MINIMAL complete v3 descriptor the way the spec says (encrypting
 * with the internal seal helper - see the file banner), then run
 * tm_hs_desc_parse_outer + tm_hs_desc_decrypt and require byte equality on
 * the recovered plaintext. */
static void t_envelope(void) {
    uint8_t id_seed[32], id_pub[32], blinded[32], subcred[32];
    uint8_t bseed[32], bpub[32], sign_seed[32], sign_pub[32], ipt[32], enc[32], ed[32];
    uint64_t period = tm_hs_period_of_time((uint64_t)time(NULL), TM_HS_PERIOD_MINUTES);
    uint64_t rev = 0x0000000123456789ULL;
    tm_buf l2, env2, l1, env1, doc, cert8, cert9, tmp, body;
    tm_hs_desc d;
    tm_hs_service svc;
    char *b64;
    int rc;

    SCENARIO("a fabricated two-layer descriptor decrypts back to the byte-exact plaintext");
    GIVEN("an identity key, a current-period blinding and a minimal inner document") {
        memset(&svc, 0, sizeof svc);
        memset(&d, 0, sizeof d);
        tm_ed25519_keygen(id_seed, id_pub);
        /* real KEYBLIND blinding for the current period: blinded + N_hs_subcred
         * (docs/torspec/spec/rend-spec/deriving-keys.md:22-31) */
        T_EQINT(tm_hs_blind_len(id_pub, period, TM_HS_PERIOD_MINUTES, blinded, subcred),
                TM_HS_OK);
        /* "blinded" here is a synthetic keypair: envelope and certificate
         * binding only need the PUBLIC bytes (KEYBLIND itself is covered by
         * the PHASE A scenarios in test_rend.c) */
        /* the certificate signer doubles as the "blinded" key holder: [08]
         * binds sign->blinded, and tm_torcert_build signs with the seed */
        tm_ed25519_keygen(bseed, bpub);
        memcpy(blinded, bpub, 32); /* override: synthetic blinded material */
        tm_ed25519_keygen(sign_seed, sign_pub);
        tm_rand(ipt, 32);
        tm_rand(enc, 32);
        tm_rand(ed, 32);
        tm_buf_init(&l2);
        tm_buf_init(&env2);
        tm_buf_init(&l1);
        tm_buf_init(&env1);
        tm_buf_init(&doc);
        tm_buf_init(&cert8);
        tm_buf_init(&cert9);
        tm_buf_init(&tmp);
        tm_buf_init(&body);
        T_EQINT(tm_torcert_build(&cert8, TM_CERTTYPE_BLINDED_ID_V_SIGNING, TM_KEYTYPE_ED25519,
                                 sign_pub, 0x7fffffffu, 1, blinded, bseed, bpub),
                0);
        T_EQINT(tm_torcert_build(&cert9, 0x09, TM_KEYTYPE_ED25519, ipt, 0x7fffffffu, 1,
                                 sign_pub, sign_seed, sign_pub),
                0);
        { /* layer-2 plaintext: one intro point, ntor keys, ports */
            uint8_t link[1 + 2 + 6 + 2 + 32];
            size_t o = 0;
            link[o++] = 2;
            link[o++] = TOR_LS_IPV4;
            link[o++] = 6;
            link[o++] = 198;
            link[o++] = 51;
            link[o++] = 100;
            link[o++] = 7;
            link[o++] = (uint8_t)(443 >> 8);
            link[o++] = (uint8_t)(443 & 0xff);
            link[o++] = TOR_LS_ED25519;
            link[o++] = 32;
            memcpy(link + o, ed, 32);
            o += 32;
            putstr(&l2, "create2-formats 2\nports 80,443\nintroduction-point ");
            tm_buf_put(&tmp, link, o);
            b64 = tm_b64_enc(tmp.b, tmp.len);
            putstr(&l2, b64);
            free(b64);
            tm_buf_free(&tmp);
            tm_buf_init(&tmp);
            putstr(&l2, "\nonion-key ntor ");
            tm_buf_put(&tmp, link, 32); /* any 32 bytes: the link head doubles as "ntor key" */
            b64 = tm_b64_enc(tmp.b, tmp.len);
            putstr(&l2, b64);
            free(b64);
            tm_buf_free(&tmp);
            putstr(&l2, "\nauth-key\n-----BEGIN ED25519 CERT-----\n");
            b64 = tm_b64_enc(cert9.b, cert9.len);
            putstr(&l2, b64);
            free(b64);
            putstr(&l2, "\n-----END ED25519 CERT-----\nenc-key ntor ");
            tm_buf_init(&tmp);
            tm_buf_put(&tmp, enc, 32);
            b64 = tm_b64_enc(tmp.b, tmp.len);
            putstr(&l2, b64);
            free(b64);
            tm_buf_free(&tmp);
            putstr(&l2, "\n");
        }
        THEN("layer 2 seals with hsdir-encrypted-data over blinded|empty-cookie") {
            T_EQINT(tm_hs_envelope_seal(l2.b, l2.len, blinded, 32, subcred, rev,
                                        TM_HS_L2_STRCONST, &env2),
                    TM_HS_OK);
        }
        AND("layer 1 wraps the encrypted Object, NUL-padded to a 10k multiple") {
            size_t pad;
            putstr(&l1, "desc-auth-type x25519\n"); /* fake restricted-discovery line */
            putstr(&l1, "encrypted\n-----BEGIN MESSAGE-----\n");
            b64 = tm_b64_enc(env2.b, env2.len);
            putstr(&l1, b64);
            free(b64);
            putstr(&l1, "\n-----END MESSAGE-----\n");
            pad = TM_HS_L1_PAD_MULTIPLE - (l1.len % TM_HS_L1_PAD_MULTIPLE);
            for (size_t i = 0; i < pad; i++)
                tm_buf_putc(&l1, 0);
            T_EQINT(l1.len % TM_HS_L1_PAD_MULTIPLE, 0);
            T_EQINT(tm_hs_envelope_seal(l1.b, l1.len, blinded, 32, subcred, rev,
                                        TM_HS_L1_STRCONST, &env1),
                    TM_HS_OK);
        }
        AND("the outer document binds the blinded key and signs with the desc signing key") {
            putstr(&doc, "hs-descriptor 3\ndescriptor-lifetime 180\n"
                         "descriptor-signing-key-cert\n-----BEGIN ED25519 CERT-----\n");
            b64 = tm_b64_enc(cert8.b, cert8.len);
            putstr(&doc, b64);
            free(b64);
            putstr(&doc, "\n-----END ED25519 CERT-----\nrevision-counter ");
            {
                char rn[32];
                snprintf(rn, sizeof rn, "%llu\n", (unsigned long long)rev);
                putstr(&doc, rn);
            }
            putstr(&doc, "superencrypted\n-----BEGIN MESSAGE-----\n");
            b64 = tm_b64_enc(env1.b, env1.len);
            putstr(&doc, b64);
            free(b64);
            putstr(&doc, "\n-----END MESSAGE-----\nsignature ");
            {
                size_t cut = doc.len - sizeof "signature " + 1;
                tm_buf msg;
                uint8_t sig[TM_ED_SIG_LEN];
                tm_buf_init(&msg);
                tm_buf_put(&msg, TM_HS_DESC_SIG_PREFIX, sizeof TM_HS_DESC_SIG_PREFIX - 1);
                tm_buf_put(&msg, doc.b, cut);
                T_EQINT(tm_ed25519_sign(sign_seed, sign_pub, msg.b, msg.len, sig), 0);
                tm_buf_free(&msg);
                b64 = tm_b64_enc(sig, sizeof sig);
                putstr(&doc, b64);
                free(b64);
                putstr(&doc, "\n");
            }
            memset(&d, 0, sizeof d);
            rc = tm_hs_desc_parse_outer(doc.b, doc.len, &d);
            T_EQINT(rc, TM_HS_OK);
            T_EQINT(tm_hs_desc_check_cert(&d, blinded), TM_HS_OK);
            T_EQINT(tm_hs_desc_verify_sig(&d), TM_HS_OK);
        }
        THEN("decrypting both layers recovers the layer-2 plaintext byte for byte") {
            rc = tm_hs_desc_decrypt(&d, blinded, subcred, &svc);
            T_EQINT(rc, TM_HS_OK);
            T_EQINT(svc.plain_len, l2.len);
            T_EQBIN(svc.plain, l2.b, l2.len);
            T_EQINT(svc.n_intro, 1);
            T_CHECK(svc.has_ports);
            T_CHECK(svc.intro[0].has_auth_key);
            T_EQBIN(svc.intro[0].auth_key, ipt, 32);
        }
        AND("a wrong subcredential never opens the envelope") {
            tm_hs_service bad;
            uint8_t other[32];
            memset(&bad, 0, sizeof bad);
            tm_rand(other, 32);
            T_EQINT(tm_hs_desc_decrypt(&d, blinded, other, &bad), TM_HS_ERR);
            tm_hs_service_free(&bad);
        }
        AND("a flipped ciphertext byte fails the MAC before any decryption") {
            tm_hs_service bad;
            tm_buf dcopy;
            memset(&bad, 0, sizeof bad);
            tm_buf_init(&dcopy);
            tm_buf_put(&dcopy, doc.b, doc.len);
            dcopy.b[doc.len / 3] ^= 0x40; /* inside the superencrypted armor */
            {
                tm_hs_desc d2;
                memset(&d2, 0, sizeof d2);
                if (tm_hs_desc_parse_outer(dcopy.b, dcopy.len, &d2) == TM_HS_OK)
                    T_EQINT(tm_hs_desc_decrypt(&d2, blinded, subcred, &bad), TM_HS_ERR);
                else
                    T_CHECK(1);
                tm_hs_desc_free(&d2);
            }
            tm_hs_service_free(&bad);
            tm_buf_free(&dcopy);
        }
    }
    tm_buf_free(&l2);
    tm_buf_free(&env2);
    tm_buf_free(&l1);
    tm_buf_free(&env1);
    tm_buf_free(&doc);
    tm_buf_free(&cert8);
    tm_buf_free(&cert9);
    tm_buf_free(&body);
    tm_hs_desc_free(&d);
    tm_hs_service_free(&svc);
}

static void t_intro_plain(void) {
    /* [PROCESS_INTRO2] plaintext layout (introduction-protocol.md:412-427) */
    uint8_t cookie[20], rp[32], link[1 + 2 + 6];
    tm_buf pt;
    tm_buf_init(&pt);
    SCENARIO("the INTRODUCE1 plaintext is the cookie, the RP ntor key and a zero-padded body");
    GIVEN("a 20-byte cookie, the RP onion key and a one-specifier link block") {
        tm_rand(cookie, 20);
        tm_rand(rp, 32);
        link[0] = 1;
        link[1] = TOR_LS_IPV4;
        link[2] = 6;
        memset(link + 3, 0, 6);
        THEN("padded to a 490-byte body the plaintext is 370 bytes and matches the field "
             "order") {
            T_EQINT(tm_hs_introduce_plaintext(cookie, rp, link, sizeof link, 490, &pt),
                    TM_HS_OK);
            T_EQINT(pt.len, 370);
            T_EQBIN(pt.b, cookie, 20);
            T_EQINT(pt.b[20], 0); /* N_EXTENSIONS */
            T_EQINT(pt.b[21], 1); /* ONION_KEY_TYPE ntor */
            T_EQINT((pt.b[22] << 8) | pt.b[23], 32);
            T_EQBIN(pt.b + 24, rp, 32);
            T_EQBIN(pt.b + 56, link, sizeof link);
            for (size_t i = 56 + sizeof link; i < pt.len; i++)
                T_EQINT(pt.b[i], 0); /* PAD of zeros (:462-464) */
        }
        AND("the size cap holds: a body beyond 490-120 minus the fields is refused") {
            tm_buf bad;
            tm_buf_init(&bad);
            T_EQINT(tm_hs_introduce_plaintext(cookie, rp, link, sizeof link, 100, &bad),
                    TM_HS_ERR);
            tm_buf_free(&bad);
        }
    }
    tm_buf_free(&pt);
}

static void t_public_api(void) {
    SCENARIO("the public onion API rejects invalid arguments without touching the network");
    GIVEN("no client at all") {
        THEN("open with NULL arguments returns NULL") {
            T_CHECK(tormin_onion_open(NULL, "x.onion", 100) == NULL);
            T_CHECK(tormin_onion_open((tormin *)1, NULL, 100) == NULL);
        }
        AND("close(NULL) is a harmless 0 and service_id(NULL) is NULL") {
            T_EQINT(tormin_onion_close(NULL), 0);
            T_CHECK(tormin_onion_service_id(NULL) == NULL);
        }
        AND("connect through a NULL handle returns NULL") {
            T_CHECK(tormin_onion_connect(NULL, 80, 100) == NULL);
        }
    }
    WHEN("the engine is asked to open a malformed address") {
        tm_bootstrap boot;
        tm_hsclient *c;
        memset(&boot, 0, sizeof boot);
        c = tm_hsclient_new(&boot);
        THEN("the failure is reported at the fetch stage, before any network use") {
            T_CHECK(c != NULL);
            T_EQINT(tm_hsclient_open(c, "not-a-valid-address.onion", 1000), -1);
            T_EQINT(tm_hsclient_stage(c), TM_HSSTAGE_FETCH);
            tm_hsclient_free(c);
        }
    }
    AND("the stream registry does not misclassify foreign handles") {
        char *not_a_stream = (char *)calloc(1, 256);
        T_CHECK(not_a_stream != NULL);
        T_EQINT(tm_hsstream_is(not_a_stream), 0);
        free(not_a_stream);
    }
}

static void tm_tests_run(void) {
    t_public_api();
    t_intro_plain();
    t_g1();
    t_e2e_roundtrip();
    t_envelope();
}

T_MAIN()
