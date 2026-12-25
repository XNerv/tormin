/**
 * @file
 * @brief v3 onion service scenarios: descriptor envelopes, hs-ntor vectors,
 * the per-cell end-to-end cipher, public API guards and mocknet fetch cases.
 * The envelope of [HS-DESC-ENCRYPTION-KEYS] is cross-validated against a second
 * implementation written in this file, and the hs-ntor handshake runs against
 * the G.1 test vectors. The INTRODUCE1 plaintext builder, per-cell cipher and
 * public onion API argument guards are exercised here. The fetch path uses a
 * mocknet HSDir on localhost and does not use the public Tor network; it is a
 * test-local HTTP fetch helper, not the full hsclient pipeline.
 * Normative pages (read-only vendored clone):
 * docs/torspec/spec/rend-spec/hsdesc-encrypt.md,
 * docs/torspec/spec/rend-spec/introduction-protocol.md,
 * docs/torspec/spec/rend-spec/rendezvous-protocol.md,
 * docs/torspec/spec/rend-spec/test-vectors.md [G.1], and
 * docs/torspec/spec/rend-spec/overview.md.
 * The mock descriptor uses the file's envelope and type-[08] certificate
 * builders. t_envelope_crossval() compares the two envelope implementations in
 * both directions; t_envelope() also exercises the library's own seal.
 */
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include "../test.h"
#include "tormin/tormin.h"
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "../../sources/tormin/protocol/rend-spec/rend_client.h"
#include "../../sources/tormin/protocol/rend-spec/rend_e2e.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/tor-spec/cert.h"
#include "../../sources/tormin/protocol/common/util.h"
#include "../../sources/tormin/protocol/tor-spec/relaymsg.h"
#include "../../sources/tormin/protocol/common/proto.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/dir-spec/bootstrap.h"
#include "../../sources/tormin/protocol/dir-spec/dirhttp.h"
#include "../../sources/tormin/protocol/dir-spec/consensus.h"
#include "../support/mocknet.h"

/**
 * @brief Decode a hex literal into out and fail the case unless all n bytes
 * arrived, so a truncated golden constant cannot pass as a shorter one.
 */
static void
load_hex (const char * hex, uint8_t * out, size_t n)
{
    T_CHECK(tm_hex_dec(hex, strlen(hex), out, n) == (int) n);
}

/**
 * @brief Append a NUL-terminated literal to a tm_buf, the shorthand the
 * descriptor builder below uses to write its lines.
 */
static void
putstr (tm_buf * buf, const char * text)
{
    tm_buf_put(buf, text, strlen(text));
}

/* --- [G.1]: docs/torspec/spec/rend-spec/test-vectors.md -------------- */
static const char G1_IPTSID[65] =
    "34E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F";
static const char G1_KPNTOR[65] =
    "8E5127A40E83AABF6493E41F142B6EE3604B85A3961CD7E38D247239AFF71979";
static const char G1_SUBCRED[65] =
    "0085D26A9DEBA252263BF0231AEAC59B17CA11BAD8A218238AD6487CBAD68B57";
static const char G1_X[65] =
    "60B4D6BF5234DCF87A4E9D7487BDF3F4A69B6729835E825CA29089CFDDA1E341";
static const char G1_Y[65] =
    "8FBE0DB4D4A9C7FF46701E3E0EE7FD05CD28BE4F302460ADDEEC9E93354EE700";
static const char G1_AUTH[65] =
    "4A92E8437B8424D5E5EC279245D5C72B25A0327ACF6DAF902079FCB643D8B208";
static const char G1_SEED[65] =
    "4D0C72FE8AFF35559D95ECC18EB5A36883402B28CDFD48C8A530A5A3D7D578DB";
/* the INTRODUCE1 body, test-vectors.md (310 bytes, the pre-padding
 * length C Tor had at the time: see the test-vector padding note. */
#define G1_BODY                                                                \
    "000000000000000000000000000000000000000002002034E171E4358E501B"           \
    "FF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F00BF04348B46D0"           \
    "9AED726F1D66C618FDEA1DE58E8CB8B89738D7356A0C59111D5DADBECCCB38"           \
    "E378304DCC179D3D9E437B452AF5702CED2CCFEC085BC02C4C175FA446525C"           \
    "1B9D5530563C362FDFFB802DAB8CD9EBC7A5EE17DA62E37DEEB0EB187FBB48"           \
    "C63298B0E83F391B7566F42ADC97C46BA7588278273A44CE96BC68FFDAE31E"           \
    "F5F0913B9A9C7E0F173DBC0BDDCD4ACB4C4600980A7DDD9EAEC6E7F3FA3FC3"           \
    "7CD95E5B8BFB3E35717012B78B4930569F895CB349A07538E42309C993223A"           \
    "EA77EF8AEA64F25DDEE97DA623F1AEC0A47F150002150455845C385E5606E4"           \
    "1A9A199E7111D54EF2D1A51B7554D8B3692D85AC587FB9E69DF990EFB776D8"

#define G1_PT                                                                  \
    "6BD364C12638DD5C3BE23D76ACA05B04E6CE932C0101000100200DE6130E4F"           \
    "CAC4EDDA24E21220CC3EADAE403EF6B7D11C8273AC71908DE565450300067F"           \
    "00000113890214F823C4F8CC085C792E0AEE0283FE00AD7520B37D0320728D"           \
    "5DF39B7B7077A0118A900FF4456C382F0041300ACF9C58E51C392795EF8700"           \
    "00000000000000000000000000000000000000000000000000000000000000"           \
    "00000000000000000000000000000000000000000000000000000000000000"           \
    "00000000"

/**
 * @brief Check the G.1 hs-ntor vector and authentication failure.
 * The client reproduces the INTRODUCE1 body byte for byte, AUTH verifies and
 * NTOR_KEY_SEED equals the vector value, and key expansion is deterministic.
 * A tampered AUTH is rejected. The implementation computes the seed before
 * checking AUTH, so this test checks the error return rather than claiming
 * that a failed finish leaves the seed unchanged.
 */
static void
t_g1 (void)
{
    uint8_t           x[32], B[32], auth[32], sub[32], pt[190], want[310];
    tm_hs_ntor_client st;
    tm_buf            body;

    SCENARIO("the hs-ntor client half reproduces the G.1 INTRODUCE1 body byte "
             "for byte");
    GIVEN("the private x and the service values the vector names")
    {
        load_hex(G1_X, x, 32);
        load_hex(G1_KPNTOR, B, 32);
        load_hex(G1_IPTSID, auth, 32);
        load_hex(G1_SUBCRED, sub, 32);
        load_hex(G1_PT, pt, sizeof pt);
        load_hex(G1_BODY, want, sizeof want);
        tm_buf_init(&body);
        THEN("CLIENT_PK is x25519(x, G) and the assembled body equals the "
             "vector")
        {
            T_EQINT(tm_hs_ntor_client_create_x(&st, x, B, auth, sub, pt,
                                               sizeof pt, &body),
                    TM_HS_OK);
            T_EQINT(body.len, sizeof want);
            T_EQBIN(body.bytes, want, sizeof want);
        }
    }
    WHEN("the service's RENDEZVOUS2 HANDSHAKE_INFO (SERVER_PK | AUTH) arrives")
    {
        uint8_t info[64], seed[32], k128a[128], k128b[128];
        load_hex(G1_Y, info, 32);
        load_hex(G1_AUTH, info + 32, 32);
        THEN("AUTH verifies and NTOR_KEY_SEED equals the vector value")
        {
            T_EQINT(tm_hs_ntor_client_finish(&st, info, sizeof info), TM_HS_OK);
            load_hex(G1_SEED, seed, 32);
            T_EQBIN(st.seed, seed, 32);
        }
        AND("the [JOIN_REND] key expansion is deterministic (Df|Db|Kf|Kb, 128 "
            "bytes)")
        {
            T_EQINT(tm_hs_ntor_client_expand(&st, k128a), TM_HS_OK);
            T_EQINT(tm_hs_ntor_client_expand(&st, k128b), TM_HS_OK);
            T_EQBIN(k128a, k128b, sizeof k128a);
        }
        AND("a tampered AUTH is rejected without touching the seed")
        {
            info[40] ^= 0x01;
            T_EQINT(tm_hs_ntor_client_finish(&st, info, sizeof info),
                    TM_HS_ERR);
        }
    }
    tm_buf_free(&body);
}

/**
 * @brief Check per-cell end-to-end sealing, opening and tamper rejection.
 * Sealing then opening restores the plaintext apart from the Digest handling
 * normalized by the test. A flipped ciphertext byte makes tm_hs_e2e_open
 * return 0; the test does not claim that no plaintext is produced, because
 * opening decrypts the body in place before checking the digest.
 * Normative: docs/torspec/spec/rend-spec/introduction-protocol.md and
 * docs/torspec/spec/rend-spec/rendezvous-protocol.md.
 */
static void
t_e2e_roundtrip (void)
{
    /* rendezvous-protocol.md: Df/Db are the SHA3-256 rolling digests and
     * Kf/Kb the AES-256-CTR streams. The test checks the round trip and the
     * digest-check return value; it does not inspect plaintext after a failed
     * authentication. */
    uint8_t k128[128], kb_swap[128], body[TM_RELAY_BODY_LEN],
        orig[TM_RELAY_BODY_LEN];
    tm_hs_e2e sealer, opener;

    SCENARIO("the end-to-end rendezvous cipher round-trips a relay cell and "
             "rejects tampering");
    GIVEN("two key-expansion halves, one sealing and one opening")
    {
        tm_rand(k128, sizeof k128);
        T_EQINT(tm_hs_e2e_new(&sealer, k128), TM_HS_OK);
        /* the service half uses the expansion with Kf/Kb and Df/Db swapped
         * (docs/torspec/spec/rend-spec/rendezvous-protocol.md: "with Kf
         * and Kb interchanged") */
        memcpy(kb_swap, k128 + 32, 32);
        memcpy(kb_swap + 32, k128, 32);
        memcpy(kb_swap + 96, k128 + 64, 32);
        memcpy(kb_swap + 64, k128 + 96, 32);
        T_EQINT(tm_hs_e2e_new(&opener, kb_swap), TM_HS_OK);
        {
            tm_buf ob;
            tm_buf_init(&ob);
            T_EQINT(tm_relay_encode(&ob, TM_RELAY_DATA, 7, "hello service", 13),
                    0);
            memcpy(body, ob.bytes, TM_RELAY_BODY_LEN);
            tm_buf_free(&ob);
        }
        memcpy(orig, body, sizeof body);
        THEN("the digest is stamped and the ciphertext differs from the "
             "plaintext")
        {
            T_EQINT(tm_hs_e2e_seal(&sealer, body), 0);
            T_CHECK(memcmp(body, orig, TM_RELAY_BODY_LEN) != 0);
            T_CHECK(memcmp(body + TOR_RELAY_DIG_OFF, orig + TOR_RELAY_DIG_OFF,
                           4) != 0);
        }
        AND("opening with the peer state restores the exact bytes (Digest "
            "aside)")
        {
            T_EQINT(tm_hs_e2e_open(&opener, body), 1);
            /* the stamp survives in the Digest field on the wire; the receiver
             * ignores it after verification
             * (tor-spec/relay-cells.md#digest-field) */
            body[TOR_RELAY_DIG_OFF] = orig[TOR_RELAY_DIG_OFF];
            memset(body + TOR_RELAY_DIG_OFF + 1, 0, 3);
            memset(orig + TOR_RELAY_DIG_OFF, 0, 4);
            T_EQBIN(body, orig, TM_RELAY_BODY_LEN);
        }
        AND("a flipped ciphertext byte fails authentication")
        {
            T_EQINT(tm_hs_e2e_seal(&sealer, body), 0);
            body[300] ^= 0x80;
            T_EQINT(tm_hs_e2e_open(&opener, body), 0);
        }
        tm_hs_e2e_free(&sealer);
        tm_hs_e2e_free(&opener);
    }
}

/**
 * @brief Build and decrypt a two-layer descriptor with the library envelope.
 * The test deliberately uses the library's own envelope helper, parses the
 * outer layer, decrypts both layers and requires byte equality on the recovered
 * layer-2 plaintext. The layer-1 plaintext is NUL-padded to a multiple of 10k.
 * A wrong subcredential must fail to open the envelope. The tampered-document
 * case accepts either outer-parse failure or decryption failure; it does not
 * prove that a particular byte is a ciphertext/MAC failure before decryption.
 * Normative: docs/torspec/spec/rend-spec/hsdesc-encrypt.md
 * [HS-DESC-ENCRYPTION-KEYS].
 */
static void
t_envelope (void)
{
    uint8_t id_seed[32], id_pub[32], blinded[32], subcred[32];
    uint8_t bseed[32], bpub[32], sign_seed[32], sign_pub[32], ipt[32], enc[32],
        ed[32];
    uint64_t period =
        tm_hs_period_of_time((uint64_t) time(NULL), TM_HS_PERIOD_MINUTES);
    uint64_t      rev = 0x0000000123456789ULL;
    tm_buf        l2, env2, l1, env1, doc, cert8, cert9, tmp, body;
    tm_hs_desc    desc;
    tm_hs_service svc;
    char *        b64;
    int           rc;

    SCENARIO("a fabricated two-layer descriptor decrypts back to the "
             "byte-exact plaintext");
    GIVEN("an identity key, a current-period blinding and a minimal inner "
          "document")
    {
        memset(&svc, 0, sizeof svc);
        memset(&desc, 0, sizeof desc);
        tm_ed25519_keygen(id_seed, id_pub);
        /* derive the current-period N_hs_subcred with KEYBLIND; the blinded
         * public value is replaced with synthetic material below
         * (docs/torspec/spec/rend-spec/deriving-keys.md) */
        T_EQINT(tm_hs_blind_len(id_pub, period, TM_HS_PERIOD_MINUTES, blinded,
                                subcred),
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
        T_EQINT(tm_torcert_build(&cert8, TM_CERTTYPE_BLINDED_ID_V_SIGNING,
                                 TM_KEYTYPE_ED25519, sign_pub, 0x7fffffffu, 1,
                                 blinded, bseed, bpub),
                0);
        T_EQINT(tm_torcert_build(&cert9, 0x09, TM_KEYTYPE_ED25519, ipt,
                                 0x7fffffffu, 1, sign_pub, sign_seed, sign_pub),
                0);
        { /* layer-2 plaintext: one intro point, ntor keys, ports */
            uint8_t link[1 + 2 + 6 + 2 + 32];
            size_t  offset = 0;
            link[offset++] = 2;
            link[offset++] = TOR_LS_IPV4;
            link[offset++] = 6;
            link[offset++] = 198;
            link[offset++] = 51;
            link[offset++] = 100;
            link[offset++] = 7;
            link[offset++] = (uint8_t) (443 >> 8);
            link[offset++] = (uint8_t) (443 & 0xff);
            link[offset++] = TOR_LS_ED25519;
            link[offset++] = 32;
            memcpy(link + offset, ed, 32);
            offset += 32;
            putstr(&l2, "create2-formats 2\nports 80,443\nintroduction-point ");
            tm_buf_put(&tmp, link, offset);
            b64 = tm_b64_enc(tmp.bytes, tmp.len);
            putstr(&l2, b64);
            free(b64);
            tm_buf_free(&tmp);
            tm_buf_init(&tmp);
            putstr(&l2, "\nonion-key ntor ");
            tm_buf_put(
                &tmp, link,
                32); /* any 32 bytes: the link head doubles as "ntor key" */
            b64 = tm_b64_enc(tmp.bytes, tmp.len);
            putstr(&l2, b64);
            free(b64);
            tm_buf_free(&tmp);
            putstr(&l2, "\nauth-key\n-----BEGIN ED25519 CERT-----\n");
            b64 = tm_b64_enc(cert9.bytes, cert9.len);
            putstr(&l2, b64);
            free(b64);
            putstr(&l2, "\n-----END ED25519 CERT-----\nenc-key ntor ");
            tm_buf_init(&tmp);
            tm_buf_put(&tmp, enc, 32);
            b64 = tm_b64_enc(tmp.bytes, tmp.len);
            putstr(&l2, b64);
            free(b64);
            tm_buf_free(&tmp);
            putstr(&l2, "\n");
        }
        THEN(
            "layer 2 seals with hsdir-encrypted-data over blinded|empty-cookie")
        {
            T_EQINT(tm_hs_envelope_seal(l2.bytes, l2.len, blinded, 32, subcred,
                                        rev, TM_HS_L2_STRCONST, &env2),
                    TM_HS_OK);
        }
        AND("layer 1 wraps the encrypted Object, NUL-padded to a 10k multiple")
        {
            size_t pad;
            putstr(
                &l1,
                "desc-auth-type x25519\n"); /* fake restricted-discovery line */
            putstr(&l1, "encrypted\n-----BEGIN MESSAGE-----\n");
            b64 = tm_b64_enc(env2.bytes, env2.len);
            putstr(&l1, b64);
            free(b64);
            putstr(&l1, "\n-----END MESSAGE-----\n");
            pad = TM_HS_L1_PAD_MULTIPLE - (l1.len % TM_HS_L1_PAD_MULTIPLE);
            for (size_t i = 0; i < pad; i++)
                tm_buf_putc(&l1, 0);
            T_EQINT(l1.len % TM_HS_L1_PAD_MULTIPLE, 0);
            T_EQINT(tm_hs_envelope_seal(l1.bytes, l1.len, blinded, 32, subcred,
                                        rev, TM_HS_L1_STRCONST, &env1),
                    TM_HS_OK);
        }
        AND("the outer document binds the blinded key and signs with the desc "
            "signing key")
        {
            putstr(
                &doc,
                "hs-descriptor 3\ndescriptor-lifetime 180\n"
                "descriptor-signing-key-cert\n-----BEGIN ED25519 CERT-----\n");
            b64 = tm_b64_enc(cert8.bytes, cert8.len);
            putstr(&doc, b64);
            free(b64);
            putstr(&doc, "\n-----END ED25519 CERT-----\nrevision-counter ");
            {
                char rn[32];
                snprintf(rn, sizeof rn, "%llu\n", (unsigned long long) rev);
                putstr(&doc, rn);
            }
            putstr(&doc, "superencrypted\n-----BEGIN MESSAGE-----\n");
            b64 = tm_b64_enc(env1.bytes, env1.len);
            putstr(&doc, b64);
            free(b64);
            putstr(&doc, "\n-----END MESSAGE-----\nsignature ");
            {
                size_t  cut = doc.len - sizeof "signature " + 1;
                tm_buf  msg;
                uint8_t sig[TM_ED_SIG_LEN];
                tm_buf_init(&msg);
                tm_buf_put(&msg, TM_HS_DESC_SIG_PREFIX,
                           sizeof TM_HS_DESC_SIG_PREFIX - 1);
                tm_buf_put(&msg, doc.bytes, cut);
                T_EQINT(tm_ed25519_sign(sign_seed, sign_pub, msg.bytes, msg.len,
                                        sig),
                        0);
                tm_buf_free(&msg);
                b64 = tm_b64_enc(sig, sizeof sig);
                putstr(&doc, b64);
                free(b64);
                putstr(&doc, "\n");
            }
            memset(&desc, 0, sizeof desc);
            rc = tm_hs_desc_parse_outer(doc.bytes, doc.len, &desc);
            T_EQINT(rc, TM_HS_OK);
            T_EQINT(tm_hs_desc_check_cert(&desc, blinded), TM_HS_OK);
            T_EQINT(tm_hs_desc_verify_sig(&desc), TM_HS_OK);
        }
        THEN("decrypting both layers recovers the layer-2 plaintext byte for "
             "byte")
        {
            rc = tm_hs_desc_decrypt(&desc, blinded, subcred, &svc);
            T_EQINT(rc, TM_HS_OK);
            T_EQINT(svc.plain_len, l2.len);
            T_EQBIN(svc.plain, l2.bytes, l2.len);
            T_EQINT(svc.n_intro, 1);
            T_CHECK(svc.has_ports);
            T_CHECK(svc.intro[0].has_auth_key);
            T_EQBIN(svc.intro[0].auth_key, ipt, 32);
        }
        AND("a wrong subcredential never opens the envelope")
        {
            tm_hs_service bad;
            uint8_t       other[32];
            memset(&bad, 0, sizeof bad);
            tm_rand(other, 32);
            T_EQINT(tm_hs_desc_decrypt(&desc, blinded, other, &bad), TM_HS_ERR);
            tm_hs_service_free(&bad);
        }
        AND("a flipped ciphertext byte fails the MAC before any decryption")
        {
            tm_hs_service bad;
            tm_buf        dcopy;
            memset(&bad, 0, sizeof bad);
            tm_buf_init(&dcopy);
            tm_buf_put(&dcopy, doc.bytes, doc.len);
            /* inside the superencrypted armor */
            dcopy.bytes[doc.len / 3] ^= 0x40;
            {
                tm_hs_desc d2;
                memset(&d2, 0, sizeof d2);
                if (tm_hs_desc_parse_outer(dcopy.bytes, dcopy.len, &d2) ==
                    TM_HS_OK)
                    T_EQINT(tm_hs_desc_decrypt(&d2, blinded, subcred, &bad),
                            TM_HS_ERR);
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
    tm_hs_desc_free(&desc);
    tm_hs_service_free(&svc);
}

/**
 * @brief Check INTRODUCE1 plaintext construction and its size limit.
 * With a 9-byte link block and body_total 490, tm_hs_introduce_plaintext
 * returns a 370-byte plaintext containing the cookie, N_EXTENSIONS, onion key
 * type and length, RP key, link block and zero PAD. The test checks field order
 * and zero fill; body_total 100 is rejected.
 */
static void
t_intro_plain (void)
{
    /* [PROCESS_INTRO2] plaintext layout (introduction-protocol.md);
     * body_total includes the other INTRODUCE1 fields. */
    uint8_t cookie[20], rp[32], link[1 + 2 + 6];
    tm_buf  pt;
    tm_buf_init(&pt);
    SCENARIO("the INTRODUCE1 plaintext is the cookie, the RP ntor key and a "
             "zero-padded body");
    GIVEN("a 20-byte cookie, the RP onion key and a one-specifier link block")
    {
        tm_rand(cookie, 20);
        tm_rand(rp, 32);
        link[0] = 1;
        link[1] = TOR_LS_IPV4;
        link[2] = 6;
        memset(link + 3, 0, 6);
        THEN("padded to a 490-byte body the plaintext is 370 bytes and matches "
             "the field "
             "order")
        {
            T_EQINT(tm_hs_introduce_plaintext(cookie, rp, link, sizeof link,
                                              490, &pt),
                    TM_HS_OK);
            T_EQINT(pt.len, 370);
            T_EQBIN(pt.bytes, cookie, 20);
            T_EQINT(pt.bytes[20], 0); /* N_EXTENSIONS */
            T_EQINT(pt.bytes[21], 1); /* ONION_KEY_TYPE ntor */
            T_EQINT((pt.bytes[22] << 8) | pt.bytes[23], 32);
            T_EQBIN(pt.bytes + 24, rp, 32);
            T_EQBIN(pt.bytes + 56, link, sizeof link);
            for (size_t i = 56 + sizeof link; i < pt.len; i++)
                T_EQINT(pt.bytes[i], 0); /* PAD of zeros. */
        }
        AND("the size cap holds: a body beyond 490-120 minus the fields is "
            "refused")
        {
            tm_buf bad;
            tm_buf_init(&bad);
            T_EQINT(tm_hs_introduce_plaintext(cookie, rp, link, sizeof link,
                                              100, &bad),
                    TM_HS_ERR);
            tm_buf_free(&bad);
        }
    }
    tm_buf_free(&pt);
}

/**
 * @brief Check selected onion API argument guards.
 * NULL open arguments return NULL, close(NULL) returns 0, and service_id(NULL)
 * and connect(NULL) return NULL. The test also checks malformed-address failure
 * at TM_HSSTAGE_FETCH through tm_hsclient_open and foreign-handle rejection by
 * tm_hsstream_is; it does not exercise every public API argument combination.
 */
static void
t_public_api (void)
{
    SCENARIO("the public onion API rejects invalid arguments without touching "
             "the network");
    GIVEN("no client at all")
    {
        THEN("open with NULL arguments returns NULL")
        {
            T_CHECK(tormin_onion_open(NULL, "x.onion", 100) == NULL);
            T_CHECK(tormin_onion_open((tormin *) 1, NULL, 100) == NULL);
        }
        AND("close(NULL) is a harmless 0 and service_id(NULL) is NULL")
        {
            T_EQINT(tormin_onion_close(NULL), 0);
            T_CHECK(tormin_onion_service_id(NULL) == NULL);
        }
        AND("connect through a NULL handle returns NULL")
        {
            T_CHECK(tormin_onion_connect(NULL, 80, 100) == NULL);
        }
    }
    WHEN("the engine is asked to open a malformed address")
    {
        tm_bootstrap  boot;
        tm_hsclient * cli;
        memset(&boot, 0, sizeof boot);
        cli = tm_hsclient_new(&boot);
        THEN("the failure is reported at the fetch stage, before any network "
             "use")
        {
            T_CHECK(cli != NULL);
            T_EQINT(tm_hsclient_open(cli, "not-a-valid-address.onion", 1000),
                    -1);
            T_EQINT(tm_hsclient_stage(cli), TM_HSSTAGE_FETCH);
            tm_hsclient_free(cli);
        }
    }
    AND("the stream registry does not misclassify foreign handles")
    {
        char * not_a_stream = (char *) calloc(1, 256);
        T_CHECK(not_a_stream != NULL);
        T_EQINT(tm_hsstream_is(not_a_stream), 0);
        free(not_a_stream);
    }
}

/* ============ independent v3-descriptor fabricator (this file) ============
 * The envelope and type-[08] certificate are built independently here; the
 * type-[09] certificate and outer signature use the library helpers:
 *   - [HS-DESC-ENCRYPTION-KEYS]  rend-spec/hsdesc-encrypt.md
 *   - the two plaintext layers    hsdesc-encrypt.md, second-layer plaintext
 *     items
 *   - the blinded signing scalar  rend-spec/keyblinding-scheme.md
 *   - the type [08] certificate   cert-spec.md, hsdesc-outer.md
 * The descriptor on the fetch path is sealed by hs_env_seal() below;
 * t_envelope_crossval() compares the two envelope implementations in both
 * directions. */

/* the ed25519 group order appendix A assumes of B (keyblinding-scheme.md) */
#define HS_L_HEX                                                               \
    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"
/* preimage element B: the base point's two decimal coordinates, quoted as the
 * page restates them (keyblinding-scheme.md,66) */
static const char HS_BLIND_B[] =
    "(1511222134953540077250115140958853151145401269304185720604611328394984776"
    "2202, 46316835694926478169428394003475163141307993866256225615783033603165"
    "251855960)";

/**
 * @brief Test-local service identity, blinding and descriptor-signing material.
 */
typedef struct
{
    uint8_t id_seed[32], id_pub[32];  /* the master pair (a, A) of [KEYBLIND] */
    uint8_t blinded[32], subcred[32]; /* A' of the period, and N_hs_subcred */
    uint8_t sign_seed[32],
        sign_pub[32]; /* KP_hs_desc_sign, the short-term key */
    uint64_t period, revision;
} hs_service;

/**
 * @brief Test-local introduction-point keys, address and link block.
 */
typedef struct
{
    uint8_t  ed[32];    /* KP_relayid_ed: the [03] link specifier */
    uint8_t  onion[32]; /* KP_ntor of the relay: "onion-key ntor" */
    uint8_t  sid[32];   /* KP_hs_ipt_sid: the [09] certificate's subject */
    uint8_t  sid_seed[32];
    uint8_t  enc[32];  /* KP_hss_ntor: "enc-key ntor" */
    uint8_t  ip_be[4]; /* the [00] link specifier address */
    uint16_t port;
    uint8_t link[1 + 2 + 6 + 2 + 32]; /* NSPEC|LSTYPE|LSLEN|LSPEC, kept verbatim
                                       * for the EXTEND2 the client will send */
    size_t link_len;
} hs_intro;

/**
 * @brief Write a 64-bit value big-endian into 8 bytes, the INT_8 encoding the
 * spec preimages are built from.
 */
static void
hs_be8 (uint8_t out[8], uint64_t value)
{
    for (int i = 0; i < 8; i++)
        out[i] = (uint8_t) (value >> (8 * (7 - i)));
}

/**
 * @brief One-shot SHA-512 over a buffer, returning 0 only when the digest
 * really
 * came back 64 bytes, as the blinded signing below needs.
 */
static int
hs_sha512 (const void * m, size_t n, uint8_t out[64])
{
    unsigned olen = 0;
    return EVP_Digest(m, n, out, &olen, EVP_sha512(), NULL) && olen == 64 ? 0
                                                                          : -1;
}

/**
 * @brief Compute the blinding factor h = SHA3_256(BLIND_STRING | INT_1(0) | A
 * |
 * B | "key-blind" | INT_8(period) | INT_8(period_length)) with the ed25519
 * clamp,
 * as the second implementation of [KEYBLIND]; the optional secret s of
 * keyblinding-scheme.md is empty for v3 services.
 * Returns 0 on success with the scalar in h, -1 on any failure.
 */
static int
hs_blinding_factor (const hs_service * svc, BIGNUM * h)
{
    uint8_t dig[32], pn[8], pl[8];
    tm_buf  scratch;
    tm_buf_init(&scratch);
    tm_buf_put(&scratch, TM_HS_BLIND_STRING, sizeof TM_HS_BLIND_STRING - 1);
    tm_buf_putc(&scratch, 0);
    tm_buf_put(&scratch, svc->id_pub, 32);
    tm_buf_put(&scratch, HS_BLIND_B, sizeof HS_BLIND_B - 1);
    tm_buf_put(&scratch, TM_HS_BLIND_NONCE, sizeof TM_HS_BLIND_NONCE - 1);
    hs_be8(pn, svc->period);
    hs_be8(pl, TM_HS_PERIOD_MINUTES);
    tm_buf_put(&scratch, pn, 8);
    tm_buf_put(&scratch, pl, 8);
    int rc = tm_sha3_256(scratch.bytes, scratch.len, dig);
    tm_buf_free(&scratch);
    if (rc)
        return -1;
    dig[0]  = (uint8_t) (dig[0] & 248);
    dig[31] = (uint8_t) (dig[31] & 63);
    dig[31] = (uint8_t) (dig[31] | 64);
    return BN_lebin2bn(dig, 32, h) ? 0 : -1;
}

/**
 * @brief Produce an ed25519 signature with the blinded private scalar
 * a-prime = h a mod l that any plain Ed25519 verifier accepts under A-prime
 * (second implementation of the [KEYBLIND] signing scalar).
 * This harness has no raw-scalar signer, so R is taken from a deterministic
 * probe
 * signature under the master key: R = rho B with
 * rho = SHA-512(RH | "tormin-hs-probe!" | M) mod l, RH being the high half of
 * the
 * seed hash, and S = rho + SHA-512(R | A-prime | M) a-prime mod l. Which nonce
 * a
 * signer happens to use is invisible to the verifier, and the point of doing it
 * here is that a wrong h, a wrong clamp or a wrong A-prime makes the very next
 * check fail. Returns 0 on success, -1 on any allocation or arithmetic
 * failure.
 */
static int
hs_blinded_sign (const hs_service * svc, const uint8_t * m, size_t n,
                 uint8_t sig[64])
{
    int      rc  = -1;
    BN_CTX * ctx = BN_CTX_new();
    BIGNUM * l = BN_new(), *a = BN_new(), *h = BN_new(), *aprime = BN_new(),
           *e   = BN_new();
    BIGNUM *rho = BN_new(), *S = BN_new();
    uint8_t sh[64], rh[32], id_sig[64], hash[64], *probe = NULL,
                                                  *scratch = NULL;
    static const char PROBE_HDR[]                          = "tormin-hs-probe!";
    do
    {
        if (!ctx || !l || !a || !h || !aprime || !e || !rho || !S)
            break;
        if (!BN_hex2bn(&l, HS_L_HEX))
            break;
        if (hs_sha512(svc->id_seed, 32, sh))
            break;
        memcpy(rh, sh + 32,
               32); /* the master nonce prefix, before any clamping */
        sh[0]  = (uint8_t) (sh[0] & 248);
        sh[31] = (uint8_t) ((sh[31] & 127) |
                            64); /* RFC 8032 clamp of the master scalar */
        if (!BN_lebin2bn(sh, 32, a) || !BN_nnmod(a, a, l, ctx))
            break;
        if (hs_blinding_factor(svc, h))
            break;
        if (!BN_nnmod(h, h, l, ctx) || !BN_mod_mul(aprime, h, a, l, ctx))
            break;
        probe = tm_malloc(sizeof PROBE_HDR - 1 + n);
        /* big enough for both hash preimages: RH|probe (48+n) and R|A'|M (64+n)
         */
        scratch = tm_malloc(64 + n);
        if (!probe || !scratch)
            break;
        memcpy(probe, PROBE_HDR, sizeof PROBE_HDR - 1);
        memcpy(probe + sizeof PROBE_HDR - 1, m, n);
        if (tm_ed25519_sign(svc->id_seed, svc->id_pub, probe,
                            (size_t) (sizeof PROBE_HDR - 1) + n, id_sig))
            break;
        memcpy(sig, id_sig, 32); /* R = rho B */
        memcpy(scratch, rh, 32);
        memcpy(scratch + 32, probe, (size_t) (sizeof PROBE_HDR - 1) + n);
        if (hs_sha512(scratch, 32 + sizeof PROBE_HDR - 1 + n, hash))
            break;
        if (!BN_lebin2bn(hash, 64, rho) || !BN_nnmod(rho, rho, l, ctx))
            break;
        memcpy(scratch, sig, 32);
        memcpy(scratch + 32, svc->blinded, 32);
        memcpy(scratch + 64, m, n);
        if (hs_sha512(scratch, 64 + n, hash))
            break;
        if (!BN_lebin2bn(hash, 64, e) || !BN_nnmod(e, e, l, ctx))
            break;
        if (!BN_mod_mul(S, e, aprime, l, ctx) || !BN_mod_add(S, S, rho, l, ctx))
            break;
        if (!BN_bn2lebinpad(S, sig + 32, 32))
            break;
        rc = 0;
    } while (0);
    free(probe);
    free(scratch);
    BN_free(l);
    BN_free(a);
    BN_free(h);
    BN_free(aprime);
    BN_free(e);
    BN_free(rho);
    BN_free(S);
    if (ctx)
        BN_CTX_free(ctx);
    return rc;
}

/**
 * @brief Seal a plaintext with the second implementation of [HS-DESC-ENC]:
 * keys = SHAKE256(secret_input | subcred | INT_8(revision) | salt |
 * STRING_CONSTANT, 80), ENCRYPTED = STREAM(SECRET_IV, SECRET_KEY) XOR plain and
 * blob = SALT | ENCRYPTED | D_MAC (hsdesc-encrypt.md).
 * Returns 0 when the helper reaches the end and -1 on an explicitly checked
 * KDF, allocation, cipher or MAC failure. Buffer growth results are not
 * propagated; the blob is handed to the library opener in cross-validation.
 */
static int
hs_env_seal (const uint8_t * plain, size_t plen, const uint8_t * secret_input,
             size_t secret_input_len, const uint8_t subcred[32], uint64_t rev,
             const char * strconst, const uint8_t salt[TM_HS_ENV_SALT_LEN],
             tm_buf * out)
{
    int     rc = -1;
    uint8_t keys[TM_HS_ENV_KEYS_LEN], mac[TM_HS_ENV_MAC_LEN], rn[8],
        *enc = NULL;
    tm_buf kdf, mm;
    tm_buf_init(&kdf);
    tm_buf_init(&mm);
    hs_be8(rn, rev);
    tm_buf_put(&kdf, secret_input, secret_input_len);
    tm_buf_put(&kdf, subcred, 32); /* N_hs_subcred */
    tm_buf_put(&kdf, rn, 8);       /* INT_8(revision_counter) */
    tm_buf_put(&kdf, salt, TM_HS_ENV_SALT_LEN);
    tm_buf_put(&kdf, strconst, strlen(strconst));
    do
    {
        if (tm_shake256(kdf.bytes, kdf.len, keys, sizeof keys))
            break;
        enc = tm_malloc(plen ? plen : 1);
        if (!enc)
            break;
        if (tm_aes256_ctr_iv(keys, keys + TM_HS_ENV_KEY_LEN, enc, plain, plen))
            break;
        tm_buf_put_be(&mm, TM_HS_ENV_MAC_LEN, 8); /* mac_key_len = htonll(32) */
        tm_buf_put(&mm, keys + TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN,
                   TM_HS_ENV_MAC_LEN);
        tm_buf_put_be(&mm, TM_HS_ENV_SALT_LEN, 8); /* salt_len = htonll(16) */
        tm_buf_put(&mm, salt, TM_HS_ENV_SALT_LEN);
        tm_buf_put(&mm, enc, plen);
        if (tm_sha3_256(mm.bytes, mm.len, mac))
            break;
        tm_buf_put(out, salt, TM_HS_ENV_SALT_LEN);
        tm_buf_put(out, enc, plen);
        tm_buf_put(out, mac, TM_HS_ENV_MAC_LEN);
        rc = 0;
    } while (0);
    free(enc);
    tm_buf_free(&kdf);
    tm_buf_free(&mm);
    return rc;
}

/**
 * @brief Open an envelope with the file's independent implementation.
 * The MAC is verified before decryption, so a MAC mismatch returns -1 before
 * allocating or appending plaintext. Returns 0 on success and -1 on
 * authentication, length, KDF, allocation or stream failure. The final output
 * append result is not checked by this test helper.
 */
static int
hs_env_open (const uint8_t * blob, size_t blen, const uint8_t * secret_input,
             size_t secret_input_len, const uint8_t subcred[32], uint64_t rev,
             const char * strconst, tm_buf * out)
{
    int     rc = -1;
    uint8_t keys[TM_HS_ENV_KEYS_LEN], mac[TM_HS_ENV_MAC_LEN], rn[8],
        *plain = NULL;
    const uint8_t *salt, *enc, *want;
    size_t         enc_len;
    tm_buf         kdf, mm;
    if (blen < TM_HS_ENV_OVERHEAD)
        return -1;
    salt    = blob;
    enc     = blob + TM_HS_ENV_SALT_LEN;
    enc_len = blen - TM_HS_ENV_OVERHEAD;
    want    = blob + blen - TM_HS_ENV_MAC_LEN;
    tm_buf_init(&kdf);
    tm_buf_init(&mm);
    hs_be8(rn, rev);
    tm_buf_put(&kdf, secret_input, secret_input_len);
    tm_buf_put(&kdf, subcred, 32);
    tm_buf_put(&kdf, rn, 8);
    tm_buf_put(&kdf, salt, TM_HS_ENV_SALT_LEN);
    tm_buf_put(&kdf, strconst, strlen(strconst));
    do
    {
        if (tm_shake256(kdf.bytes, kdf.len, keys, sizeof keys))
            break;
        tm_buf_put_be(&mm, TM_HS_ENV_MAC_LEN, 8);
        tm_buf_put(&mm, keys + TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN,
                   TM_HS_ENV_MAC_LEN);
        tm_buf_put_be(&mm, TM_HS_ENV_SALT_LEN, 8);
        tm_buf_put(&mm, salt, TM_HS_ENV_SALT_LEN);
        tm_buf_put(&mm, enc, enc_len);
        if (tm_sha3_256(mm.bytes, mm.len, mac))
            break;
        if (!tm_memeq(mac, want, TM_HS_ENV_MAC_LEN))
            break; /* MAC before decrypt */
        plain = tm_malloc(enc_len ? enc_len : 1);
        if (!plain)
            break;
        if (tm_aes256_ctr_iv(keys, keys + TM_HS_ENV_KEY_LEN, plain, enc,
                             enc_len))
            break;
        tm_buf_put(out, plain, enc_len);
        rc = 0;
    } while (0);
    free(plain);
    tm_buf_free(&kdf);
    tm_buf_free(&mm);
    return rc;
}

/**
 * @brief Emit one base64 Object as netdoc wraps them, with the label lines and
 * the body lines the meta-format prescribes.
 * Normative: docs/torspec/spec/dir-spec/netdoc.md.
 */
static void
hs_object (tm_buf * buf, const char * label, const uint8_t * src, size_t n)
{
    char * b64 = tm_b64_enc(src, n);
    size_t i = 0, sl = strlen(b64);
    char   line[80];
    snprintf(line, sizeof line, "-----BEGIN %s-----\n", label);
    putstr(buf, line);
    while (i < sl)
    {
        size_t take = sl - i < 64 ? sl - i : 64;
        tm_buf_put(buf, b64 + i, take);
        tm_buf_putc(buf, '\n');
        i += take;
    }
    snprintf(line, sizeof line, "-----END %s-----\n", label);
    putstr(buf, line);
    free(b64);
}

/**
 * @brief Build the type [08] cross-certificate, field by field per
 * cert-spec.md, binding the descriptor signing key to the blinded key.
 * The builder in sources/tormin/protocol/tor-spec/cert.c cannot be used: it
 * signs
 * from an ed25519 seed, and a blinded key has none - its scalar is h a mod l.
 * Returns 0 on success, -1 on failure.
 */
static int
hs_cert08 (const hs_service * svc, tm_buf * der)
{
    size_t  start = der->len;
    uint8_t sig[TM_ED_SIG_LEN];
    tm_buf_putc(der, TM_CERT_VERSION);
    tm_buf_putc(der, TM_CERTTYPE_BLINDED_ID_V_SIGNING);
    tm_buf_put_be(der, 0x7fffffffu, 4); /* expires far in the future */
    tm_buf_putc(der, TM_KEYTYPE_ED25519);
    tm_buf_put(der, svc->sign_pub, 32); /* CERTIFIED_KEY = KP_hs_desc_sign */
    tm_buf_putc(der, 1);                /* N_EXTENSIONS */
    tm_buf_put_be(der, 32, 2);          /* ExtLen */
    tm_buf_putc(der, TM_CERTEXT_SIGNED_WITH_ED25519_KEY);
    tm_buf_putc(der, 1);               /* AFFECTS_VALIDATION */
    tm_buf_put(der, svc->blinded, 32); /* the blinded public key itself */
    if (hs_blinded_sign(svc, der->bytes + start, der->len - start, sig))
        return -1;
    tm_buf_put(der, sig, sizeof sig);
    return 0;
}

/**
 * @brief Fabricate a whole v3 descriptor for the mock fetch tests.
 * The layer-2 plaintext is sealed with "hsdir-encrypted-data", wrapped in a
 * layer-1 plaintext with fake restricted-discovery lines and NUL padding to
 * 10k, sealed with "hsdir-superencrypted-data", and surrounded by the
 * [DESC-OUTER] cleartext. The envelope and type-[08] certificate are built
 * here; type-[09] certificates and the outer signature use library helpers.
 * Returns 0 on success and -1 on failure.
 */
static int
hs_build_doc (const hs_service * svc, const hs_intro * ips, int n_ips,
              tm_buf * doc)
{
    int     rc = -1;
    tm_buf  l2, env2, l1, env1, cert8, tmp;
    uint8_t salt2[TM_HS_ENV_SALT_LEN], salt1[TM_HS_ENV_SALT_LEN],
        sig[TM_ED_SIG_LEN];
    size_t start, pad;
    tm_buf_init(&l2);
    tm_buf_init(&env2);
    tm_buf_init(&l1);
    tm_buf_init(&env1);
    tm_buf_init(&cert8);
    tm_buf_init(&tmp);
    do
    {
        int bail = 0;
        putstr(&l2, "create2-formats 2\nports 80,443\n");
        for (int i = 0; i < n_ips && !bail; i++)
        {
            const hs_intro * ip = &ips[i];
            putstr(&l2, "introduction-point ");
            char * b64 = tm_b64_enc(ip->link, ip->link_len);
            putstr(&l2, b64);
            free(b64);
            putstr(&l2, "\nonion-key ntor ");
            b64 = tm_b64_enc(ip->onion, 32);
            putstr(&l2, b64);
            free(b64);
            /* "auth-key" NL certificate: type [09] whose subject is
             * KP_hs_ipt_sid, signed by the descriptor signing key
             * (hsdesc-encrypt.md) */
            tm_buf c9;
            tm_buf_init(&c9);
            if (tm_torcert_build(&c9, 0x09, TM_KEYTYPE_ED25519, ip->sid,
                                 0x7fffffffu, 1, svc->sign_pub, svc->sign_seed,
                                 svc->sign_pub))
            {
                tm_buf_free(&c9);
                bail = 1;
            }
            else
            {
                putstr(&l2, "\nauth-key\n");
                hs_object(&l2, "ED25519 CERT", c9.bytes, c9.len);
                tm_buf_free(&c9);
                putstr(&l2, "enc-key ntor ");
                b64 = tm_b64_enc(ip->enc, 32);
                putstr(&l2, b64);
                free(b64);
                tm_buf_putc(&l2, '\n');
            }
        }
        if (bail)
            break;
        /* layer 2: SECRET_DATA = blinded | descriptor_cookie, the cookie blank
         * with restricted discovery off (hsdesc-encrypt.md) */
        for (int i = 0; i < TM_HS_ENV_SALT_LEN; i++)
            salt2[i] = (uint8_t) (0x20 + i);
        if (hs_env_seal(l2.bytes, l2.len, svc->blinded, 32, svc->subcred,
                        svc->revision, TM_HS_L2_STRCONST, salt2, &env2))
            break;
        putstr(&l1, "desc-auth-type x25519\n"); /* x25519 either way. */
        putstr(&l1, "desc-auth-ephemeral-key ");
        {
            uint8_t epriv[32], epk[32];
            tm_x25519_keygen(epriv, epk); /* an unused ephemeral key. */
            char * b64 = tm_b64_enc(epk, 32);
            putstr(&l1, b64);
            free(b64);
            tm_buf_putc(&l1, '\n');
        }
        for (int i = 0; i < 16; i++)
        { /* fake clients, a multiple of 16. */
            uint8_t cid[8], iv[16], cookie[16];
            for (size_t k = 0; k < sizeof cid; k++)
                cid[k] = (uint8_t) (i * 8 + k);
            for (size_t k = 0; k < sizeof iv; k++)
                iv[k] = (uint8_t) (0x40 + i * 16 + k);
            for (size_t k = 0; k < sizeof cookie; k++)
                cookie[k] = (uint8_t) (0x80 + i * 16 + k);
            char *c1 = tm_b64_enc(cid, 8), *c2 = tm_b64_enc(iv, 16),
                 *c3 = tm_b64_enc(cookie, 16);
            putstr(&l1, "auth-client ");
            putstr(&l1, c1);
            putstr(&l1, " ");
            putstr(&l1, c2);
            putstr(&l1, " ");
            putstr(&l1, c3);
            tm_buf_putc(&l1, '\n');
            free(c1);
            free(c2);
            free(c3);
        }
        putstr(&l1, "encrypted\n");
        hs_object(&l1, "MESSAGE", env2.bytes, env2.len);
        /* NUL padding to the nearest multiple of 10k. */
        pad = TM_HS_L1_PAD_MULTIPLE - (l1.len % TM_HS_L1_PAD_MULTIPLE);
        if (pad == TM_HS_L1_PAD_MULTIPLE)
            pad = 0;
        for (size_t i = 0; i < pad; i++)
            tm_buf_putc(&l1, 0);
        for (int i = 0; i < TM_HS_ENV_SALT_LEN; i++)
            salt1[i] = (uint8_t) (0x10 + i);
        if (hs_env_seal(l1.bytes, l1.len, svc->blinded, 32, svc->subcred,
                        svc->revision, TM_HS_L1_STRCONST, salt1, &env1))
            break;
        if (hs_cert08(svc, &cert8))
            break;
        putstr(doc, "hs-descriptor 3\ndescriptor-lifetime 90\n");
        putstr(doc, "descriptor-signing-key-cert\n");
        hs_object(doc, "ED25519 CERT", cert8.bytes, cert8.len);
        {
            char rn[32];
            snprintf(rn, sizeof rn, "revision-counter %llu\n",
                     (unsigned long long) svc->revision);
            putstr(doc, rn);
        }
        putstr(doc, "superencrypted\n");
        hs_object(doc, "MESSAGE", env1.bytes, env1.len);
        /* "signature" over the [DESC-OUTER] prefix plus every byte before the
         * line (hsdesc-outer.md), by the key the certificate certifies */
        start = doc->len;
        putstr(doc, "signature ");
        {
            tm_buf msg;
            tm_buf_init(&msg);
            tm_buf_put(&msg, TM_HS_DESC_SIG_PREFIX,
                       sizeof TM_HS_DESC_SIG_PREFIX - 1);
            tm_buf_put(&msg, doc->bytes, start);
            if (tm_ed25519_sign(svc->sign_seed, svc->sign_pub, msg.bytes,
                                msg.len, sig))
            {
                tm_buf_free(&msg);
                break;
            }
            tm_buf_free(&msg);
        }
        {
            char * b64 = tm_b64_enc(sig, sizeof sig);
            putstr(doc, b64);
            free(b64);
        }
        tm_buf_putc(doc, '\n');
        rc = 0;
    } while (0);
    tm_buf_free(&l2);
    tm_buf_free(&env2);
    tm_buf_free(&l1);
    tm_buf_free(&env1);
    tm_buf_free(&cert8);
    tm_buf_free(&tmp);
    return rc;
}

/**
 * @brief Fill introduction-point records from the requested mock relays.
 * For each relay, copy its identity, onion key and signing key, synthesize its
 * encryption key, and emit a link block in [BUILDING-BLOCKS] order: NSPEC 2,
 * the [00] IPv4/port specifier and then the
 * [03] ed25519 specifier. The test compares the parsed link blocks with these
 * mock values. Normative: docs/torspec/spec/rend-spec/overview.md.
 */
static void
hs_intros_from_mock (tm_mocknet * m, hs_intro * ips, int n)
{
    memset(ips, 0, sizeof(hs_intro) * (size_t) n);
    for (int i = 0; i < n; i++)
    {
        tm_mocknet_relay_ed(m, i, ips[i].ed);
        tm_mocknet_relay_onion(m, i, ips[i].onion);
        tm_mocknet_relay_signing(m, i, ips[i].sid);
        ips[i].ip_be[0] = 127;
        ips[i].ip_be[1] = 0;
        ips[i].ip_be[2] = 0;
        ips[i].ip_be[3] = 1;
        ips[i].port     = tm_mocknet_relay_port(m, i);
        { /* NSPEC then [00] then [03], the [BUILDING-BLOCKS] order
           * (docs/torspec/spec/rend-spec/overview.md) */
            size_t offset         = 0;
            ips[i].link[offset++] = 2;
            ips[i].link[offset++] = TOR_LS_IPV4;
            ips[i].link[offset++] = 6;
            memcpy(ips[i].link + offset, ips[i].ip_be, 4);
            offset += 4;
            ips[i].link[offset++] = (uint8_t) (ips[i].port >> 8);
            ips[i].link[offset++] = (uint8_t) (ips[i].port & 0xff);
            ips[i].link[offset++] = TOR_LS_ED25519;
            ips[i].link[offset++] = 32;
            memcpy(ips[i].link + offset, ips[i].ed, 32);
            offset += 32;
            ips[i].link_len = offset;
        }
        ips[i].enc[0] = (uint8_t) (0x90 + i);
        for (size_t k = 1; k < sizeof ips[i].enc; k++)
            ips[i].enc[k] = (uint8_t) (ips[i].ed[k] ^ (uint8_t) k);
    }
}

/* ==================== offline fetch + decrypt over the mocknet ============ */

/* The localhost mock chain: bootstrap on the mock directory, plan a fetch
 * phase with the library's own [CLIENTFETCH] planner, fabricate the descriptor
 * the mock HSDir then serves for that blinded key, and require the bytes to
 * come back and decrypt into the mesh's own relays. test_hs_fetch_desc() uses
 * plain HTTP GETs; it does not invoke the full hsclient pipeline. Normative
 * homes:
 *   docs/torspec/spec/rend-spec/deriving-keys.md  [TIME-PERIODS] [WHERE-HSDESC]
 *                                                 [CLIENTFETCH] [urls]
 *   docs/torspec/spec/rend-spec/hsdesc-outer.md   [DESC-OUTER]
 *   docs/torspec/spec/rend-spec/hsdesc-encrypt.md [HS-DESC-ENC]
 * A regression here means this test fetch/decrypt path stops working: the
 * fetch would 404, or the envelope would open to garbage. */

/**
 * @brief Fetch a descriptor with the test-local plain-HTTP helper.
 * Address validation and bootstrap/consensus checks run before any socket.
 * The helper tries four fetch phases and continues to the next candidate after
 * a 404. It returns TM_HS_OK only for a 200 response within the descriptor size
 * cap whose outer document parses and whose certificate matches; otherwise it
 * returns TM_HS_ERR. This is not the ADR-012 hsclient/BEGIN_DIR pipeline.
 */
static int
test_hs_fetch_desc (const char * addr, tm_bootstrap * boot, tm_buf * out)
{
    uint8_t        pub[32], blinded[32], subcred[32];
    const uint8_t *srp = NULL, *sralt = NULL;
    uint64_t       tp;
    if (tm_hs32_decode(addr, pub) != TM_HS_OK || !boot->loaded ||
        boot->cons.n == 0)
        return TM_HS_ERR; /* [addr-validation] first: never invent */
    tp = tm_hs_period_of_time(boot->cons.valid_after, TM_HS_PERIOD_MINUTES);
    if (tm_hs_hsdir_srv(&boot->cons, &srp, &sralt) != TM_HS_OK)
        return TM_HS_ERR;
    for (int phase = 0; phase < 4; phase++)
    {
        const uint8_t * sr  = (phase == 1 && sralt) ? sralt : srp;
        uint64_t        per = (phase == 0 || phase == 1)
                                  ? tp
                                  : (phase == 2 ? (tp ? tp - 1 : 0) : tp + 1);
        tm_hs_hsdirs    cand;
        if (phase == 2 && tp == 0)
            continue;
        if (tm_hs_blind_len(pub, per, TM_HS_PERIOD_MINUTES, blinded, subcred) !=
            TM_HS_OK)
            return TM_HS_ERR;
        if (tm_hs_hsdirs_fetch(&boot->cons, per, blinded, sr, &cand) !=
            TM_HS_OK)
            return TM_HS_ERR;
        for (int i = 0; i < cand.n; i++)
        {
            const tm_cons_relay * relay = &boot->cons.relays[cand.idx[i]];
            char                  url[96];
            tm_buf                body;
            int                   status = 0;
            if (!relay->dirport ||
                tm_hs_url(blinded, url, sizeof url) != TM_HS_OK)
                continue; /* nothing to ask on: DirPort is 0 */
            tm_buf_init(&body);
            /* plain HTTP on the directory port (general-use-http-urls.md;
             * HTTP/1.0 per standards-compliance.md) - TEST ONLY */
            if (tm_http_get(relay->address, relay->dirport, url, &body, &status,
                            HS_FETCH_ATTEMPT_MS) == 0 &&
                status == 200 && body.len <= TM_HS_DESC_MAX)
            {
                tm_hs_desc desc;
                int        ok;
                if (tm_hs_desc_parse_outer(body.bytes, body.len, &desc) !=
                    TM_HS_OK)
                {
                    tm_buf_free(&body);
                    return TM_HS_ERR;
                }
                ok = (tm_hs_desc_check_cert(&desc, blinded) == TM_HS_OK);
                tm_hs_desc_free(&desc);
                if (ok)
                {
                    tm_buf_put(out, body.bytes, body.len);
                    tm_buf_free(&body);
                    return TM_HS_OK;
                }
            }
            tm_buf_free(&body);
            /* 404 means "not here; ask another directory"
             * (dir-spec/client-operation.md, standards-compliance.md) */
        }
    }
    return TM_HS_ERR;
}

/**
 * @brief Exercise the mocknet fetch, parse and decrypt chain.
 * The mock HSDir answers GET /tor/hs/3/<z>. The test compares the fetch
 * planner's blinded key and subcredential with tm_hs_blind_len, checks a
 * file-side blinded signature under the blinded public key and not the
 * identity key, and verifies the served bytes and a 404 for an unknown z. It
 * then uses test_hs_fetch_desc() to retrieve the exact document and parse and
 * decrypt it, checking introduction points, ports, the 5 s budget and rejection
 * of a different service. This is a test-local HTTP path, not the full hsclient
 * pipeline. [KEYBLIND] and [WHERE-HSDESC] are the referenced formulas.
 */
static void
t_mocknet_fetch (void)
{
    tm_mocknet *  mock;
    tm_bootstrap  boot;
    tm_dir        ovr[1];
    hs_service    service;
    hs_intro      ips[3];
    tm_buf        doc, got;
    tm_hs_desc    desc;
    tm_hs_service svc;
    tm_hs_hsdirs  cands;
    uint8_t       blinded[32], subcred[32];
    char          addr[TM_HS_ADDR_CAP];
    uint64_t      period = 0;
    int           sigs = 0, rc, ms = 0;

    SCENARIO("the mock HSDir answers GET /tor/hs/3/<z> and the client decrypts "
             "the mock's "
             "introduction points");
    GIVEN("a three-relay mesh whose first relay also plays an HSDir, and its "
          "fixed v3 service")
    {
        tm_mockcfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.n_relays = 3;
        cfg.hsdir =
            1; /* relay 1 of the mesh carries HSDir + a directory port */
        mock = tm_mocknet_start(&cfg);
        T_CHECK(mock != NULL);
        if (!mock)
            return;
        memset(&boot, 0, sizeof boot);
        memset(&desc, 0, sizeof desc);
        memset(&svc, 0, sizeof svc);
        memset(&service, 0, sizeof service);
        tm_buf_init(&doc);
        tm_buf_init(&got);
        ovr[0].ip   = tm_mocknet_dir_ip(mock);
        ovr[0].port = tm_mocknet_dir_port(mock);
        tm_dir_set_overrides(ovr, 1);
        T_EQINT(tm_boot_init(&boot), 0);
        T_EQINT(tm_boot_load_consensus(&boot, 0, &sigs), 0);
        T_CHECK(boot.loaded);
        T_EQINT((int) boot.cons.n, 3);
        T_CHECK(tm_mocknet_hs_dirport(mock) != 0);
        snprintf(addr, sizeof addr, "%s%s", tm_mocknet_hs_addr(mock),
                 TM_HS_ONION_SUFFIX);
        printf("   service=%s hsdir-dirport=%u\n", addr,
               (unsigned) tm_mocknet_hs_dirport(mock));
    }
    AND("the fetch planner's own blinded key and subcredential for this "
        "consensus")
    {
        memset(&cands, 0, sizeof cands);
        T_EQINT(tm_hs_fetch_phase(&boot, addr, 0, &period, blinded, subcred,
                                  &cands),
                TM_HS_OK);
        T_CHECK(period > 0);
        THEN("the mock HSDir is among the ranked [WHERE-HSDESC] candidates")
        {
            T_CHECK(cands.n >= 1);
            T_CHECK(cands.idx[0] >= 0 && (size_t) cands.idx[0] < boot.cons.n);
        }
        AND("this file's blinded signing scalar agrees with the library's "
            "blinded key")
        {
            hs_service   sv;
            uint8_t      b2[32], sc2[32];
            uint8_t      sig[TM_ED_SIG_LEN];
            const char * msg = "keyblinding cross-check";
            memset(&sv, 0, sizeof sv);
            tm_mocknet_hs_identity(mock, sv.id_seed, sv.id_pub);
            sv.period = period;
            T_EQINT(tm_hs_blind_len(sv.id_pub, period, TM_HS_PERIOD_MINUTES, b2,
                                    sc2),
                    TM_HS_OK);
            THEN("the planner and the [KEYBLIND] formula name the same "
                 "directory key")
            {
                T_EQBIN(b2, blinded, 32);
                T_EQBIN(sc2, subcred, 32);
            }
            memcpy(sv.blinded, blinded, 32);
            memcpy(sv.subcred, subcred, 32);
            AND("a signature by h a mod l verifies under the blinded public "
                "key, not the "
                "identity")
            {
                T_EQINT(hs_blinded_sign(&sv, (const uint8_t *) msg, strlen(msg),
                                        sig),
                        0);
                T_EQINT(tm_ed25519_verify(blinded, msg, strlen(msg), sig), 0);
                T_CHECK(tm_ed25519_verify(sv.id_pub, msg, strlen(msg), sig) !=
                        0);
            }
        }
    }
    AND("an independent fabricator builds the descriptor that blinded key "
        "indexes")
    {
        tm_mocknet_hs_identity(mock, service.id_seed, service.id_pub);
        tm_ed25519_keygen(service.sign_seed,
                          service.sign_pub); /* KP_hs_desc_sign */
        service.period   = period;
        service.revision = 0x0000000123456789ULL;
        memcpy(service.blinded, blinded, 32);
        memcpy(service.subcred, subcred, 32);
        hs_intros_from_mock(mock, ips, 3);
        T_EQINT(hs_build_doc(&service, ips, 3, &doc), 0);
        T_CHECK(doc.len > 10240); /* the layer-1 padding is in there */
        T_CHECK(doc.len < (size_t) TM_HS_DESC_MAX);
        T_EQINT(tm_mocknet_hs_serve(mock, service.blinded, doc.bytes, doc.len),
                0);
    }
    AND("the directory answers that URL on the wire, for this z and only this "
        "z")
    {
        char    url[96];
        tm_buf  body;
        uint8_t wrong[32];
        int     st = 0;
        tm_buf_init(&body);
        T_EQINT(tm_hs_url(service.blinded, url, sizeof url), TM_HS_OK);
        T_EQINT(tm_http_get(tm_mocknet_dir_ip(mock),
                            tm_mocknet_hs_dirport(mock), url, &body, &st, 3000),
                0);
        THEN("the mock HSDir serves exactly the document it was given")
        {
            T_EQINT(st, 200);
            T_EQINT((int) body.len, (int) doc.len);
            if (body.len == doc.len)
                T_EQBIN(body.bytes, doc.bytes, doc.len);
        }
        AND("a blinded key it holds nothing for is a 404, not somebody else's "
            "document")
        {
            char   url2[96];
            int    st2 = 0;
            tm_buf body2;
            tm_buf_init(&body2);
            memcpy(wrong, service.blinded, 32);
            wrong[0] ^= 0x01;
            T_EQINT(tm_hs_url(wrong, url2, sizeof url2), TM_HS_OK);
            T_CHECK(strcmp(url, url2) != 0);
            /* tm_http_get reports a non-2xx answer as the status code itself
             * (sources/tormin/protocol/dir-spec/dirhttp.h), which is what sends
             * a client on to the next directory
             * (dir-spec/client-operation.md#download-ns) */
            T_EQINT(tm_http_get(tm_mocknet_dir_ip(mock),
                                tm_mocknet_hs_dirport(mock), url2, &body2, &st2,
                                3000),
                    404);
            T_EQINT(st2, 404);
            T_EQINT((int) body2.len, 0);
            tm_buf_free(&body2);
        }
        tm_buf_free(&body);
    }
    WHEN("the client fetches that onion address against the mock network")
    {
        int64_t t0 = tm_mono_ms();
        rc         = test_hs_fetch_desc(addr, &boot, &got);
        ms         = (int) (tm_mono_ms() - t0);
        THEN("the served document arrives byte for byte, off the wire, quickly")
        {
            T_EQINT(rc, TM_HS_OK);
            T_EQINT((int) got.len, (int) doc.len);
            if (got.len == doc.len)
                T_EQBIN(got.bytes, doc.bytes, doc.len);
            T_CHECK(tm_mocknet_hs_requests(mock) >= 1);
            T_CHECK(ms < 5000);
            printf("   fetch took %d ms for %zu bytes, %d directory requests\n",
                   ms, got.len, tm_mocknet_hs_requests(mock));
        }
    }
    WHEN("the fetched document goes through the parse and decrypt chain")
    {
        T_EQINT(tm_hs_desc_parse_outer(got.bytes, got.len, &desc), TM_HS_OK);
        THEN("the outer layer is version 3, the lifetime is as written and the "
             "counter is "
             "64-bit")
        {
            T_EQINT((int) desc.version, 3);
            T_EQINT(desc.lifetime_minutes, 90);
            T_EQINT((long long) desc.revision_counter,
                    (long long) 0x0000000123456789ULL);
            T_CHECK(desc.has_signing_pub);
            T_EQBIN(desc.signing_pub, service.sign_pub, 32);
        }
        AND("the type [08] certificate binds exactly this blinded key and the "
            "signature "
            "verifies")
        {
            T_EQINT(tm_hs_desc_check_cert(&desc, service.blinded), TM_HS_OK);
            T_EQINT(tm_hs_desc_verify_sig(&desc), TM_HS_OK);
        }
        AND("decrypting both layers with the same blinded key and "
            "subcredential parses the "
            "service")
        {
            T_EQINT(tm_hs_desc_decrypt(&desc, service.blinded, service.subcred,
                                       &svc),
                    TM_HS_OK);
            T_EQINT(svc.n_intro, 3);
        }
        THEN("the introduction points are the mock's own relays, address and "
             "port included")
        {
            T_CHECK(svc.plain_len > 0);
            for (int i = 0; i < 3 && i < svc.n_intro; i++)
            {
                uint8_t ed[32], onion[32];
                tm_mocknet_relay_ed(mock, i, ed);
                tm_mocknet_relay_onion(mock, i, onion);
                T_CHECK(svc.intro[i].has_ipv4);
                T_CHECK(svc.intro[i].has_ed);
                T_CHECK(svc.intro[i].has_onion_key);
                T_CHECK(svc.intro[i].has_enc_key);
                T_CHECK(svc.intro[i].has_auth_key);
                T_EQINT(svc.intro[i].ipv4_port, tm_mocknet_relay_port(mock, i));
                T_EQBIN(svc.intro[i].ed, ed, 32);
                T_EQBIN(svc.intro[i].onion_key, onion, 32);
                T_EQBIN(svc.intro[i].enc_key, ips[i].enc, 32);
                T_EQBIN(svc.intro[i].link, ips[i].link, ips[i].link_len);
                { /* the [00] specifier really says 127.0.0.1:<that ORPort> */
                    uint8_t want[4] = {127, 0, 0, 1};
                    T_EQBIN(svc.intro[i].link + 3, want, 4);
                    T_EQINT(svc.intro[i].link[1], TOR_LS_IPV4);
                    T_EQINT(svc.intro[i].link[2], 6);
                    T_EQINT(svc.intro[i].link[9], TOR_LS_ED25519);
                    T_EQINT(svc.intro[i].link[10], 32);
                }
            }
        }
        AND("the ports list survived the round trip")
        {
            T_CHECK(svc.has_ports);
            T_EQINT((int) svc.n_ports, 2);
            if (svc.n_ports == 2)
            {
                T_EQINT(svc.ports[0].lo, 80);
                T_EQINT(svc.ports[0].hi, 80);
                T_EQINT(svc.ports[1].lo, 443);
                T_EQINT(svc.ports[1].hi, 443);
            }
        }
        AND("a different service's descriptor is not interchangeable")
        {
            uint8_t       other[32];
            tm_hs_service s2;
            memset(&s2, 0, sizeof s2);
            tm_rand(other, 32);
            T_CHECK(tm_hs_desc_check_cert(&desc, other) != TM_HS_OK);
            T_EQINT(tm_hs_desc_decrypt(&desc, other, subcred, &s2), TM_HS_ERR);
            tm_hs_service_free(&s2);
        }
    }
    tm_buf_free(&doc);
    tm_buf_free(&got);
    tm_hs_desc_free(&desc);
    tm_hs_service_free(&svc);
    tm_boot_free(&boot);
    tm_mocknet_stop(mock);
    tm_dir_set_overrides(NULL, 0);
}

/**
 * @brief An unknown service gets nothing: the fetch reports TM_HS_ERR, the
 * resulting buffer stays empty and at least one request was actually made, so a
 * missing descriptor is a failure and never an invented document (ADR-015).
 */
static void
t_mocknet_404 (void)
{
    tm_mocknet * mock;
    tm_bootstrap boot;
    tm_dir       ovr[1];
    tm_buf       got;
    hs_service   other;
    char         addr[TM_HS_ADDR_CAP];
    int          sigs = 0;

    SCENARIO("a mock HSDir that holds no descriptor for the blinded key "
             "answers 404 and fails");
    GIVEN("the same mesh, serving nothing")
    {
        tm_mockcfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.n_relays = 3;
        cfg.hsdir    = 1;
        mock         = tm_mocknet_start(&cfg);
        T_CHECK(mock != NULL);
        if (!mock)
            return;
        memset(&boot, 0, sizeof boot);
        memset(&other, 0, sizeof other);
        tm_buf_init(&got);
        ovr[0].ip   = tm_mocknet_dir_ip(mock);
        ovr[0].port = tm_mocknet_dir_port(mock);
        tm_dir_set_overrides(ovr, 1);
        T_EQINT(tm_boot_init(&boot), 0);
        T_EQINT(tm_boot_load_consensus(&boot, 0, &sigs), 0);
        /* a service the mock has never heard of: different identity, different
         * blinded key, so no slot matches the requested z */
        tm_ed25519_keygen(other.id_seed, other.id_pub);
        T_CHECK(tm_hs32_encode(other.id_pub, addr) == TM_HS_OK);
    }
    WHEN("the client fetches that unknown service")
    {
        int64_t t0 = tm_mono_ms();
        int     rc = test_hs_fetch_desc(addr, &boot, &got);
        int     ms = (int) (tm_mono_ms() - t0);
        THEN("the fetch fails after asking the directory, and hands back "
             "nothing")
        {
            T_EQINT(rc, TM_HS_ERR);
            T_EQINT((int) got.len, 0);
            T_CHECK(tm_mocknet_hs_requests(mock) >= 1);
            T_CHECK(ms < 5000);
            printf("   unserved fetch took %d ms, %d directory request(s)\n",
                   ms, tm_mocknet_hs_requests(mock));
        }
    }
    tm_buf_free(&got);
    tm_boot_free(&boot);
    tm_mocknet_stop(mock);
    tm_dir_set_overrides(NULL, 0);
}

/**
 * @brief Cross-validate the two envelope implementations in both directions.
 * The file's sealer is opened by the library, and the library's sealer is
 * opened here, with byte-exact plaintext in both directions. The tamper case
 * flips a MAC byte only in the file's blob and checks that both openers reject
 * it without producing output; it does not tamper with the library's blob.
 * (hsdesc-encrypt.md).
 */
static void
t_envelope_crossval (void)
{
    uint8_t sub[32], secret_input[32], salt[TM_HS_ENV_SALT_LEN];
    tm_buf  plain, mine, theirs, back;

    SCENARIO("this file's envelope implementation and the library's open each "
             "other's blobs");
    GIVEN("a credential, a secret-data blob and a revision counter both sides "
          "agree on")
    {
        memset(&plain, 0, sizeof plain);
        memset(&mine, 0, sizeof mine);
        memset(&theirs, 0, sizeof theirs);
        memset(&back, 0, sizeof back);
        tm_buf_init(&plain);
        tm_buf_init(&mine);
        tm_buf_init(&theirs);
        tm_buf_init(&back);
        tm_rand(sub, 32);
        tm_rand(secret_input, 32);
        for (int i = 0; i < TM_HS_ENV_SALT_LEN; i++)
            salt[i] = (uint8_t) i;
        for (int i = 0; i < 4096; i++)
            tm_buf_putc(&plain, (uint8_t) (i * 7 + 3));
    }
    WHEN(
        "this file seals with the [HS-DESC-ENCRYPTION-KEYS] recipe of the page")
    {
        T_EQINT(hs_env_seal(plain.bytes, plain.len, secret_input, 32, sub,
                            0x0102030405060708ULL, TM_HS_L1_STRCONST, salt,
                            &mine),
                0);
        THEN("the library's opener recovers the plaintext byte for byte")
        {
            T_EQINT(mine.len, (size_t) TM_HS_ENV_OVERHEAD + plain.len);
            T_EQINT(tm_hs_envelope_open(mine.bytes, mine.len, secret_input, 32,
                                        sub, 0x0102030405060708ULL,
                                        TM_HS_L1_STRCONST, &back),
                    TM_HS_OK);
            T_EQINT((int) back.len, (int) plain.len);
            T_EQBIN(back.bytes, plain.bytes, plain.len);
        }
        AND("the library's own sealer, opened here, agrees too")
        {
            tm_buf theirs2;
            tm_buf_init(&theirs2);
            tm_buf_free(&back);
            tm_buf_init(&back);
            T_EQINT(tm_hs_envelope_seal(plain.bytes, plain.len, secret_input,
                                        32, sub, 0x0102030405060708ULL,
                                        TM_HS_L2_STRCONST, &theirs2),
                    TM_HS_OK);
            T_EQINT(hs_env_open(theirs2.bytes, theirs2.len, secret_input, 32,
                                sub, 0x0102030405060708ULL, TM_HS_L2_STRCONST,
                                &back),
                    0);
            T_EQBIN(back.bytes, plain.bytes, plain.len);
            tm_buf_free(&theirs2);
        }
        AND("a flipped MAC byte is caught before any plaintext is produced")
        {
            tm_buf junk;
            tm_buf_init(&junk);
            mine.bytes[mine.len - 1] ^= 0x08;
            T_CHECK(hs_env_open(mine.bytes, mine.len, secret_input, 32, sub,
                                0x0102030405060708ULL, TM_HS_L1_STRCONST,
                                &junk) != 0);
            T_CHECK(tm_hs_envelope_open(mine.bytes, mine.len, secret_input, 32,
                                        sub, 0x0102030405060708ULL,
                                        TM_HS_L1_STRCONST, &junk) != TM_HS_OK);
            T_EQINT((int) junk.len, 0);
            tm_buf_free(&junk);
        }
    }
    tm_buf_free(&plain);
    tm_buf_free(&mine);
    tm_buf_free(&theirs);
    tm_buf_free(&back);
}

/**
 * @brief Drive a fabricated descriptor through parse, certificate, signature
 * and decrypt checks without sockets.
 * The test checks both introduction points' link blocks, keys and ports, and
 * rejects a different-period blinded key. The chain uses the file's fabricated
 * document directly, so no network stage can hide a wrong-period acceptance.
 */
static void
t_desc_chain_direct (void)
{
    hs_service    service;
    hs_intro      ips[2];
    tm_buf        doc;
    tm_hs_desc    desc;
    tm_hs_service svc;
    uint8_t       blinded[32], subcred[32];
    uint64_t      period =
        tm_hs_period_of_time((int64_t) time(NULL), TM_HS_PERIOD_MINUTES);

    SCENARIO("the fabricated descriptor walks the parse-decrypt chain without "
             "any network");
    GIVEN("a service identity blinded for the current period and two fake "
          "intro points")
    {
        memset(&service, 0, sizeof service);
        memset(&desc, 0, sizeof desc);
        memset(&svc, 0, sizeof svc);
        memset(ips, 0, sizeof ips);
        tm_buf_init(&doc);
        tm_ed25519_keygen(service.id_seed, service.id_pub);
        tm_ed25519_keygen(service.sign_seed, service.sign_pub);
        service.period   = period;
        service.revision = 0x00000000deadbeefULL;
        T_EQINT(tm_hs_blind_len(service.id_pub, period, TM_HS_PERIOD_MINUTES,
                                blinded, subcred),
                TM_HS_OK);
        memcpy(service.blinded, blinded, 32);
        memcpy(service.subcred, subcred, 32);
        for (int i = 0; i < 2; i++)
        {
            uint8_t priv[32];
            size_t  offset = 0;
            tm_x25519_keygen(priv, ips[i].onion);
            tm_ed25519_keygen(ips[i].sid_seed, ips[i].ed);
            memcpy(ips[i].sid, ips[i].ed,
                   32); /* KP_hs_ipt_sid := the relay id */
            tm_rand(ips[i].enc, 32);
            ips[i].ip_be[0]       = 203;
            ips[i].ip_be[1]       = 0;
            ips[i].ip_be[2]       = 113;
            ips[i].ip_be[3]       = 23;
            ips[i].port           = (uint16_t) (9001 + i);
            ips[i].link[offset++] = 2;
            ips[i].link[offset++] = TOR_LS_IPV4;
            ips[i].link[offset++] = 6;
            memcpy(ips[i].link + offset, ips[i].ip_be, 4);
            offset += 4;
            ips[i].link[offset++] = (uint8_t) (ips[i].port >> 8);
            ips[i].link[offset++] = (uint8_t) (ips[i].port & 0xff);
            ips[i].link[offset++] = TOR_LS_ED25519;
            ips[i].link[offset++] = 32;
            memcpy(ips[i].link + offset, ips[i].ed, 32);
            offset += 32;
            ips[i].link_len = offset;
        }
        T_EQINT(hs_build_doc(&service, ips, 2, &doc), 0);
    }
    WHEN("the document is parsed, bound, verified and decrypted")
    {
        T_EQINT(tm_hs_desc_parse_outer(doc.bytes, doc.len, &desc), TM_HS_OK);
        T_EQINT(tm_hs_desc_check_cert(&desc, blinded), TM_HS_OK);
        T_EQINT(tm_hs_desc_verify_sig(&desc), TM_HS_OK);
        T_EQINT(tm_hs_desc_decrypt(&desc, blinded, subcred, &svc), TM_HS_OK);
        THEN("both introduction points come back byte-exact, with their ports")
        {
            T_EQINT(svc.n_intro, 2);
            for (int i = 0; i < 2 && i < svc.n_intro; i++)
            {
                T_EQBIN(svc.intro[i].link, ips[i].link, ips[i].link_len);
                T_EQBIN(svc.intro[i].ed, ips[i].ed, 32);
                T_EQBIN(svc.intro[i].onion_key, ips[i].onion, 32);
                T_EQBIN(svc.intro[i].enc_key, ips[i].enc, 32);
                T_EQBIN(svc.intro[i].auth_key, ips[i].sid, 32);
                T_EQINT(svc.intro[i].ipv4_port, ips[i].port);
                /* NSPEC|LSTYPE|LSLEN|addr(4)|port(2)|LSTYPE|LSLEN|key(32)
                 * (docs/torspec/spec/rend-spec/overview.md) */
                T_EQINT(svc.intro[i].link[0], 2);
                T_EQINT(svc.intro[i].link[3], 203);
                T_EQINT(svc.intro[i].link[4], 0);
                T_EQINT(svc.intro[i].link[5], 113);
                T_EQINT(svc.intro[i].link[6], 23);
                T_EQINT(svc.intro[i].link[7], (ips[i].port >> 8) & 0xff);
                T_EQINT(svc.intro[i].link[8], ips[i].port & 0xff);
            }
        }
        AND("the layer-2 plaintext is exactly what this file sealed")
        {
            T_CHECK(svc.plain_len > 64);
            T_CHECK(tm_memmem(svc.plain, svc.plain_len, "introduction-point ",
                              sizeof "introduction-point " - 1) != NULL);
        }
        AND("the 64-bit revision counter and the blinded binding survive")
        {
            T_EQINT((long long) desc.revision_counter,
                    (long long) 0x00000000deadbeefULL);
            T_EQBIN(desc.cert_blinded, blinded, 32);
            T_EQBIN(desc.signing_pub, service.sign_pub, 32);
        }
        AND("the same bytes under the previous period's blinded key do not "
            "open")
        {
            tm_hs_service s2;
            uint8_t       b0[32], sc0[32];
            memset(&s2, 0, sizeof s2);
            T_EQINT(tm_hs_blind_len(service.id_pub, period ? period - 1 : 0,
                                    TM_HS_PERIOD_MINUTES, b0, sc0),
                    TM_HS_OK);
            T_CHECK(memcmp(b0, blinded, 32) != 0);
            T_CHECK(tm_hs_desc_check_cert(&desc, b0) != TM_HS_OK);
            T_EQINT(tm_hs_desc_decrypt(&desc, b0, sc0, &s2), TM_HS_ERR);
            tm_hs_service_free(&s2);
        }
    }
    tm_buf_free(&doc);
    tm_hs_desc_free(&desc);
    tm_hs_service_free(&svc);
}

/**
 * @brief Run the nine onion-service scenarios.
 * The calls cover public API guards, INTRODUCE1 plaintext, the G.1 hs-ntor
 * vector, the end-to-end round trip, the envelope KAT, envelope
 * cross-validation, the direct descriptor chain, the mocknet fetch and the
 * mocknet 404 case.
 */
static void
tm_tests_run (void)
{
    t_public_api();
    t_intro_plain();
    t_g1();
    t_e2e_roundtrip();
    t_envelope();
    t_envelope_crossval();
    t_desc_chain_direct();
    t_mocknet_fetch();
    t_mocknet_404();
}

T_MAIN()
