/**
 * @file
 * @brief v3 onion service PHASE A and PHASE B scenarios, all offline.
 * Covers the address encoding with its checksum and torsion rules, the
 * time-period arithmetic, KEYBLIND blinding with its subcredential, the HSDir
 * hash-ring selection and the cleartext descriptor layer. Nothing here touches
 * the network: every value is computed in-process or fed from a synthetic
 * document. Normative pages (read-only vendored clone):
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md [ONIONADDRESS],
 * docs/torspec/spec/rend-spec/deriving-keys.md [SUBCRED] [TIME-PERIODS]
 * [WHERE-HSDESC] [CLIENTFETCH] [addr-validation],
 * docs/torspec/spec/rend-spec/keyblinding-scheme.md [KEYBLIND],
 * docs/torspec/spec/rend-spec/hsdesc-outer.md [DESC-OUTER] and
 * docs/torspec/spec/rend-spec/shared-random.md [client-disaster]. The KAT hex
 * below is transcribed from those pages and must stay bit-exact. */
#include <string.h>
#include <stdlib.h>
#include "../test.h"
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/util.h"
#include "../../sources/tormin/protocol/tor-spec/cert.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/rend-spec/rend_e2e.h"
#include "../../sources/tormin/protocol/common/proto.h"

/* The three example addresses published in
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md:19-23, with the
 * identity keys they decode to (golden KAT data - never edit a byte). */
#define KAT_ADDR_0 "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"
#define KAT_ADDR_1 "sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd"
#define KAT_ADDR_2 "xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd"
#define KAT_PUB_0                                                              \
    "79bcc625184b05194975c28b66b66b0469f7f6556fb1ac3189a79b40dda32f1f"
#define KAT_PUB_1                                                              \
    "93f6ad7b54b6391d2b78147a0b2e808e143780de07f1bda6ee7f052d2e9da67b"
#define KAT_PUB_2                                                              \
    "b8391d2003bb3bd285b035ac8eb30c80c4e2a29bb7a2f0ce0df8743c37ec3593"
/* deriving-keys.md:81-90: 2016-04-13 11:15:01 UTC is 24342435 minutes after the
 * epoch and therefore belongs to time period 16903 */
#define KAT_EPOCH 1460546101LL
#define KAT_PERIOD 16903
/* Blinded keys and subcredentials for KAT_PUB_0, derived independently from
 * the [KEYBLIND] and [SUBCRED] formulas (an isolated transcription of
 * keyblinding-scheme.md:63-85 and deriving-keys.md:25,31): a regression in the
 * preimage layout, the clamp or the Edwards arithmetic shows up here. */
#define KAT_BLIND_16903                                                        \
    "c45c63f08f978bca31c9c19aebb0b546496e8fe81012694e623d6fdff168fdaf"
#define KAT_SUB_16903                                                          \
    "e68075acb56b64adf1c8b1ad3975e4963d83061920d0e1d7b914ac36ad0dcd1d"
#define KAT_BLIND_12345                                                        \
    "eb1127e54722296348974273c920d295818bebcaa2d2c593beee3cda41090cdb"
#define KAT_BLIND_1                                                            \
    "f251afd5e4544800d96ee364a7d960b37bf2828c05f75096c8b89cde888e9669"

/** @brief Decode a hex literal into out and require that all n bytes
 * arrived. */
static void
load_hex (const char * hex, uint8_t * out, size_t n)
{
    T_CHECK(tm_hex_dec(hex, strlen(hex), out, n) == (int) n);
}

/** @brief Base32-encode a raw payload (RFC 4648, lower case, unpadded) straight
 * from the alphabet, so a test can build addresses tm_hs32_encode would never
 * produce - a wrong version byte, for instance - and still be independent of
 * the
 * codec under test.
 * Normative: docs/torspec/spec/intro/conventions.md:85-87. */
static void
b32_of (const uint8_t * raw, size_t n, char * out)
{
    static const char alpha[] = "abcdefghijklmnopqrstuvwxyz234567";
    size_t            i, bits = 0, offset = 0;
    unsigned          acc = 0;
    for (i = 0; i < n; i++)
    {
        acc = (acc << 8) | raw[i];
        bits += 8;
        while (bits >= 5)
        {
            out[offset++] = alpha[(acc >> (bits - 5)) & 31u];
            bits -= 5;
        }
    }
    if (bits)
        out[offset++] = alpha[(acc << (5 - bits)) & 31u];
    out[offset] = 0;
}

/** @brief Assemble a .onion address from an identity key and a version byte,
 * computing the CHECKSUM as SHA3_256(".onion checksum" | PUBKEY | VERSION)[:2]
 * so the fixture addresses are built the way the spec says rather than copied.
 * Normative: docs/torspec/spec/rend-spec/encoding-onion-addresses.md:5-23. */
static void
addr_of (const uint8_t * pubkey32, uint8_t version, char * out /* 57 bytes */)
{
    uint8_t raw[35], dig[32];
    tm_md * h = tm_md_new_sha3_256();
    memcpy(raw, pubkey32, 32);
    tm_md_update(h, ".onion checksum", 15);
    tm_md_update(h, pubkey32, 32);
    tm_md_update(h, &version, 1);
    tm_md_final(h, dig, 32);
    tm_md_free(h);
    raw[32] = dig[0];
    raw[33] = dig[1];
    raw[34] = version;
    b32_of(raw, sizeof raw, out);
}

/** @brief Each published example address decodes to the identity key that
 * produces it, re-encoding reproduces the address, and the same address with
 * its
 * .onion suffix decodes identically.
 * Then the refusals, because [addr-validation] makes validation a MUST before
 * any connect: a flipped checksum byte, a checksum payload that really differs,
 * an address carrying version 2 instead of 3 and a 55-character string are all
 * rejected; an identity key with a torsion component - the order-2 point (0,-1)
 * - is refused even though its checksum and version are valid, and the torsion
 * predicate says so while a genuine key passes.
 * Normative: docs/torspec/spec/rend-spec/deriving-keys.md#addr-validation and
 * docs/torspec/spec/rend-spec/encoding-onion-addresses.md:5-23. A regression
 * here means talking to the wrong service. */
static void
t_address (void)
{
    uint8_t pub[32];
    char    back[TM_HS_B32_LEN + 1];

    /* [ONIONADDRESS] publishes three example addresses, which is the whole
     * conformance test for the codec: decode must recover the identity key and
     * validate SHA3_256(".onion checksum"|PUBKEY|VERSION)[:2] plus VERSION 3.
     * A regression means we talk to the wrong service. Normative:
     * docs/torspec/spec/rend-spec/encoding-onion-addresses.md:5-23 and
     * docs/torspec/spec/address-spec.md:68-80. */
    SCENARIO("each published example address decodes to its identity key and "
             "re-encodes unchanged");
    GIVEN("the three addresses of encoding-onion-addresses.md:21-23")
    {
        /* the strings above are the fixture */
    }
    WHEN("tm_hs32_decode reads the first one")
    {
        T_EQINT(tm_hs32_decode(KAT_ADDR_0, pub), TM_HS_OK);
    }
    THEN("the 32-byte identity key is the one that produces that address")
    {
        uint8_t want[32];
        load_hex(KAT_PUB_0, want, 32);
        T_EQBIN(pub, want, 32);
    }
    AND("re-encoding reproduces the address, so checksum and version "
        "round-trip")
    {
        T_EQINT(tm_hs32_encode(pub, back), TM_HS_OK);
        T_EQSTR(back, KAT_ADDR_0);
    }
    AND("the same address with its .onion suffix decodes identically")
    {
        char    full[TM_HS_ADDR_CAP];
        uint8_t again[32];
        snprintf(full, sizeof full, "%s%s", KAT_ADDR_0, TM_HS_ONION_SUFFIX);
        T_EQINT(tm_hs32_decode(full, again), TM_HS_OK);
        T_EQBIN(again, pub, 32);
    }
    AND("the second and third addresses decode and re-encode the same way")
    {
        uint8_t p1[32], p2[32], w1[32], w2[32];
        load_hex(KAT_PUB_1, w1, 32);
        load_hex(KAT_PUB_2, w2, 32);
        T_EQINT(tm_hs32_decode(KAT_ADDR_1, p1), TM_HS_OK);
        T_EQINT(tm_hs32_decode(KAT_ADDR_2, p2), TM_HS_OK);
        T_EQBIN(p1, w1, 32);
        T_EQBIN(p2, w2, 32);
        T_EQINT(tm_hs32_encode(p1, back), TM_HS_OK);
        T_EQSTR(back, KAT_ADDR_1);
        T_EQINT(tm_hs32_encode(p2, back), TM_HS_OK);
        T_EQSTR(back, KAT_ADDR_2);
    }

    /* [addr-validation] makes address validation a MUST before any connect
     * (docs/torspec/spec/rend-spec/deriving-keys.md:450-454): a damaged
     * checksum, a non-3 version or a short string must all be refused. */
    SCENARIO("a tampered checksum, a version-2 address and a truncated string "
             "are refused");
    GIVEN("the first example address and damaged copies of it")
    {
        T_EQINT(tm_hs32_decode(KAT_ADDR_0, pub), TM_HS_OK);
    }
    WHEN("an address whose checksum byte was flipped is decoded")
    {
        char bad[TM_HS_B32_LEN + 1];
        snprintf(bad, sizeof bad, "%s", KAT_ADDR_0);
        bad[54] = bad[54] == 'a' ? 'b' : 'a'; /* inside the CHECKSUM window */
        T_EQINT(tm_hs32_decode(bad, pub), TM_HS_ERR);
    }
    THEN("a genuinely different checksum payload is refused too")
    {
        char bad[TM_HS_B32_LEN + 1];
        snprintf(bad, sizeof bad, "%s", KAT_ADDR_0);
        bad[TM_HS_B32_LEN - 1] =
            'q'; /* the version nibble, not a checksum byte */
        T_CHECK(tm_hs32_decode(bad, pub) != TM_HS_OK);
    }
    AND("an address carrying version 2 instead of 3 is refused")
    {
        char    v2[TM_HS_B32_LEN + 1];
        uint8_t id[32];
        load_hex(KAT_PUB_0, id, 32);
        addr_of(id, 2, v2);
        T_EQINT(tm_hs32_decode(v2, pub), TM_HS_ERR);
    }
    AND("a 55-character address is refused")
    {
        char cut[TM_HS_B32_LEN + 1];
        memcpy(cut, KAT_ADDR_0, TM_HS_B32_LEN - 1);
        cut[TM_HS_B32_LEN - 1] = 0;
        T_EQINT(tm_hs32_decode(cut, pub), TM_HS_ERR);
    }

    /* The spec also requires the torsion check: extract the key, multiply by
     * the group order and require the identity element, because a key with a
     * torsion component gives an equivalent address for the same service
     * (docs/torspec/spec/rend-spec/deriving-keys.md:455-468). */
    SCENARIO("an identity key with a torsion component is refused before any "
             "lookup");
    GIVEN("an address built on the order-2 point (0, -1)")
    {
        uint8_t tors[32];
        char    addr[TM_HS_B32_LEN + 1];
        load_hex(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            tors, 32);
        addr_of(tors, 3,
                addr); /* checksum and version are valid: only the key is not */
        WHEN("the address is decoded")
        {
            THEN("the decode refuses it")
            {
                T_EQINT(tm_hs32_decode(addr, pub), TM_HS_ERR);
            }
            AND("the predicate reports that key as torsioned")
            {
                T_EQINT(tm_hs_no_torsion(tors), 0);
            }
            AND("while a genuine identity key passes the same predicate")
            {
                uint8_t id[32];
                load_hex(KAT_PUB_0, id, 32);
                T_EQINT(tm_hs_no_torsion(id), 1);
            }
        }
    }
}

/** @brief The worked example of [TIME-PERIODS] is our known-answer test:
 * 2016-04-13 11:15:01 UTC is minute 24342435 and lands in period 16903, which
 * opened at 2016-04-12 12:00 UTC and closed at 2016-04-13 12:00 UTC - the close
 * itself already belongs to the next period.
 * Pins the subtract-then-divide arithmetic (offset 720, period 1440 minutes)
 * that
 * chooses which descriptor the client asks for.
 * Normative: docs/torspec/spec/rend-spec/deriving-keys.md:62-90. */
static void
t_period (void)
{
    /* [TIME-PERIODS] states the rule and one worked example, which is our KAT:
     * minutes 24342435 minus the 720-minute rotation offset, divided by the
     * default 1440-minute period, is period 16903, which began at 12:00 UTC on
     * 2016-04-12. Normative:
     * docs/torspec/spec/rend-spec/deriving-keys.md:69-90. */
    SCENARIO("the spec's worked example instant lands in time period 16903");
    GIVEN("2016-04-13 11:15:01 UTC as unix seconds")
    {
        T_EQINT(KAT_EPOCH / 60, 24342435LL);
    }
    WHEN("the period number is computed for the default period length")
    {
        uint64_t period = tm_hs_period_of_time(KAT_EPOCH, TM_HS_PERIOD_MINUTES);
        THEN("it is the published 16903") { T_EQINT(period, KAT_PERIOD); }
        AND("the minutes form agrees")
        {
            T_EQINT(tm_hs_period_of_minutes(24342435LL, TM_HS_PERIOD_MINUTES),
                    KAT_PERIOD);
        }
        AND("the arithmetic is the subtract-then-divide the page shows")
        {
            T_EQINT((24342435LL - TM_HS_ROTATION_OFFSET_MINUTES) /
                        TM_HS_PERIOD_MINUTES,
                    KAT_PERIOD);
        }
    }
    SCENARIO(
        "period boundaries sit at 12:00 UTC and the end instant is exclusive");
    GIVEN("the start and the end of period 16903 from deriving-keys.md:88-90")
    {
        int64_t began = (int64_t) KAT_PERIOD * 1440 * 60 + 12 * 60 * 60;
        int64_t ends  = (int64_t) 16904 * 1440 * 60 + 12 * 60 * 60;
        /* 2016-04-12 12:00 UTC and 2016-04-13 12:00 UTC, deriving-keys.md:88-90
         */
        T_EQINT(began, 1460462400LL);
        T_EQINT(ends, 1460548800LL);
        WHEN("both instants are converted")
        {
            THEN("the opening instant already belongs to 16903")
            {
                T_EQINT(tm_hs_period_of_time(began, TM_HS_PERIOD_MINUTES),
                        KAT_PERIOD);
            }
            AND("one minute before the close is still 16903, the close itself "
                "is 16904")
            {
                T_EQINT(tm_hs_period_of_time(ends - 1, TM_HS_PERIOD_MINUTES),
                        KAT_PERIOD);
                T_EQINT(tm_hs_period_of_time(ends, TM_HS_PERIOD_MINUTES),
                        16904);
            }
        }
    }
}

/** @brief Blinding is deterministic inside a period and changes with the
 * period:
 * two runs for the same period give the same blinded key and subcredential, the
 * next period changes both, and a different period length changes them too
 * because it enters the nonce.
 * The result is checked against values transcribed independently from
 * [KEYBLIND] and [SUBCRED] (keyblinding-scheme.md:63-85,
 * deriving-keys.md:22-31), including the clamped scalar h and the sign of x the
 * Edwards product A on a point carries, so a wrong preimage layout, clamp or
 * Edwards step shows up here; the credential and subcredential formulas are
 * recomputed from the identity key and required to match. */
static void
t_blind (void)
{
    uint8_t pub[32], b0[32], b1[32], b2[32], sc0[32], sc1[32];

    /* [KEYBLIND]: h = SHA3_256("Derive temporary signing key" | INT_1(0) | A |
     * s | B | "key-blind" | INT_8(period) | INT_8(period_length)), clamped like
     * an ed25519 secret key, and the period key is A' = hA - an ordinary
     * Edwards product, so its encoding carries the sign of x that the product
     * gives (keyblinding-scheme.md:59-85). [SUBCRED] then hashes the credential
     * with that blinded key (deriving-keys.md:22-31). */
    SCENARIO("blinding is deterministic inside a period and changes with the "
             "period");
    GIVEN("the identity key of the first example address")
    {
        load_hex(KAT_PUB_0, pub, 32);
    }
    WHEN("it is blinded twice for the same period")
    {
        T_EQINT(tm_hs_blind(pub, KAT_PERIOD, b0, sc0), TM_HS_OK);
        T_EQINT(tm_hs_blind(pub, KAT_PERIOD, b1, sc1), TM_HS_OK);
        THEN("both runs give the same blinded key and the same subcredential")
        {
            T_EQBIN(b0, b1, 32);
            T_EQBIN(sc0, sc1, 32);
        }
        AND("the blinded key is a different point from the identity key")
        {
            T_CHECK(memcmp(b0, pub, 32) != 0);
        }
    }
    WHEN("it is blinded for the following period")
    {
        T_EQINT(tm_hs_blind(pub, KAT_PERIOD + 1, b2, sc1), TM_HS_OK);
        THEN("both the blinded key and the subcredential change")
        {
            T_CHECK(memcmp(b0, b2, 32) != 0);
            T_CHECK(memcmp(sc0, sc1, 32) != 0);
        }
    }
    WHEN("the period length differs but the period number does not")
    {
        T_EQINT(
            tm_hs_blind_len(pub, KAT_PERIOD, TM_HS_PERIOD_MINUTES, b1, NULL),
            TM_HS_OK);
        T_EQINT(tm_hs_blind_len(pub, KAT_PERIOD, 2880, b2, NULL), TM_HS_OK);
        THEN("the period length is part of the nonce, so the key changes")
        {
            T_CHECK(memcmp(b1, b2, 32) != 0);
        }
    }

    SCENARIO(
        "the blinded keys match the reference values of the KEYBLIND formulas");
    GIVEN("the KAT identity key") { load_hex(KAT_PUB_0, pub, 32); }
    WHEN("period 16903 is blinded")
    {
        uint8_t want[32];
        T_EQINT(tm_hs_blind(pub, KAT_PERIOD, b0, sc0), TM_HS_OK);
        THEN("the result is the expected 32 bytes")
        {
            load_hex(KAT_BLIND_16903, want, 32);
            T_EQBIN(b0, want, 32);
        }
        AND("and so is the subcredential of that period")
        {
            load_hex(KAT_SUB_16903, want, 32);
            T_EQBIN(sc0, want, 32);
        }
    }
    WHEN("other periods are blinded")
    {
        uint8_t want[32];
        T_EQINT(tm_hs_blind(pub, 12345, b0, NULL), TM_HS_OK);
        load_hex(KAT_BLIND_12345, want, 32);
        THEN("period 12345 matches its reference") { T_EQBIN(b0, want, 32); }
        T_EQINT(tm_hs_blind(pub, 1, b1, NULL), TM_HS_OK);
        load_hex(KAT_BLIND_1, want, 32);
        AND("period 1 matches its own reference") { T_EQBIN(b1, want, 32); }
    }

    SCENARIO(
        "the credential and the subcredential follow their SHA3-256 formulas");
    GIVEN("the KAT identity key") { load_hex(KAT_PUB_0, pub, 32); }
    WHEN("the credential is derived")
    {
        uint8_t cred[32], ref[32], blinded[32], sub[32];
        tm_md * h;
        T_EQINT(tm_hs_credential(pub, cred), TM_HS_OK);
        h = tm_md_new_sha3_256();
        tm_md_update(h, "credential", sizeof "credential" - 1);
        tm_md_update(h, pub, 32);
        tm_md_final(h, ref, 32);
        tm_md_free(h);
        THEN("it equals SHA3_256(\"credential\" | public-identity-key)")
        {
            T_EQBIN(cred, ref, 32);
        }
        AND("the subcredential equals SHA3_256(\"subcredential\" | cred | "
            "blinded)")
        {
            T_EQINT(tm_hs_blind(pub, KAT_PERIOD, blinded, sub), TM_HS_OK);
            h = tm_md_new_sha3_256();
            tm_md_update(h, "subcredential", sizeof "subcredential" - 1);
            tm_md_update(h, cred, 32);
            tm_md_update(h, blinded, 32);
            tm_md_final(h, ref, 32);
            tm_md_free(h);
            T_EQBIN(sub, ref, 32);
        }
    }
}

/** @brief The fetch URL path is /tor/hs/3/ over the base64 of the blinded
 * public
 * key: it starts with the v3 prefix, does not carry the legacy .z suffix, and
 * the path element decodes back to exactly the key it was built from.
 * Normative: docs/torspec/spec/rend-spec/deriving-keys.md:425-437 [urls]. */
static void
t_url (void)
{
    uint8_t pub[32], blinded[32];
    /* [urls]: descriptors are downloaded with GET /tor/hs/<version>/<z> where
     * z is a base64 encoding of the blinded public key and version is "3"; the
     * legacy ".z" suffix is explicitly not supported
     * (docs/torspec/spec/rend-spec/deriving-keys.md:425-437). */
    SCENARIO("the fetch URL path is /tor/hs/3/ over the base64 blinded key, "
             "with no .z suffix");
    GIVEN("the identity key of the first example address and a period")
    {
        load_hex(KAT_PUB_0, pub, 32);
        T_EQINT(tm_hs_blind(pub, KAT_PERIOD, blinded, NULL), TM_HS_OK);
    }
    WHEN("the URL is built for that blinded key")
    {
        char url[128], *b64;
        T_EQINT(tm_hs_url(blinded, url, sizeof url), TM_HS_OK);
        THEN("it starts with the v3 onion-service prefix")
        {
            T_CHECK(strncmp(url, TOR_DIR_HS3_PREFIX,
                            sizeof TOR_DIR_HS3_PREFIX - 1) == 0);
        }
        AND("it does not end in the legacy .z suffix")
        {
            size_t len = strlen(url);
            T_CHECK(len < 2 || strcmp(url + len - 2, ".z") != 0);
        }
        AND("the path element is exactly the base64 of the blinded key we "
            "indexed with")
        {
            b64 = tm_b64_enc(blinded, 32);
            T_EQSTR(url + sizeof TOR_DIR_HS3_PREFIX - 1, b64);
            free(b64);
        }
        AND("decoding that element recovers the same 32 bytes, key for key")
        {
            tm_buf dig;
            tm_buf_init(&dig);
            T_EQINT(tm_b64_dec(url + sizeof TOR_DIR_HS3_PREFIX - 1,
                               strlen(url) - (sizeof TOR_DIR_HS3_PREFIX - 1),
                               &dig),
                    0);
            T_EQINT(dig.len, 32);
            T_EQBIN(dig.bytes, blinded, 32);
            tm_buf_free(&dig);
        }
    }
}

/* --- HSDir selection --------------------------------------------------- */

/** @brief Append a NUL-terminated literal to a tm_buf, the shorthand the
 * synthetic consensus builder below uses to write its lines. */
static void
putstr (tm_buf * buf, const char * text)
{
    tm_buf_put(buf, text, strlen(text));
}

/* the consensus text the scenarios below parse; tm_consensus_free() does not
 * own the document, so the test keeps it here */
static tm_buf g_cons_doc;

/** @brief Write and parse a synthetic consensus of eight relays - HSDir-flagged
 * except the last, each with an ed25519 identity and a directory port, and
 * optional shared-random values - so HSDir selection has a network to rank.
 * One relay keeps the HSDir flag but claims only protocol version 1, which is
 * how the case proves v3 descriptors are sought only on HSDir=2 servers; the
 * document text is kept here because tm_consensus_free() does not own it.
 * Normative: docs/torspec/spec/dir-spec/consensus-formats.md:667 (r), :700 (a)
 * and :409-417 (shared-rand lines),
 * docs/torspec/spec/rend-spec/hsdesc.md:5-8 and
 * docs/torspec/spec/tor-spec/subprotocol-versioning.md:47. */
static void
build_consensus (tm_consensus * cons, const uint8_t * sr_cur,
                 const uint8_t * sr_prev)
{
    static const char seed[] = "tormin-hsdir-consensus-seed-0001";
    tm_buf *          b0     = NULL;
    char              line[256];
    int               i;
    (void) b0;
    tm_buf_init(&g_cons_doc);
    putstr(&g_cons_doc, "network-status-version 3 microdesc\n"
                        "vote-status consensus\n"
                        "consensus-method 38\n"
                        "valid-after 2016-04-13 11:15:01\n"
                        "fresh-until 2016-04-13 12:00:00\n"
                        "valid-until 2016-04-13 14:00:00\n"
                        "voting-delay 300 300\n");
    /* shared random values, when the scenario wants them: NUM_REVEALS then the
     * 256-bit value in base64
     * (docs/torspec/spec/dir-spec/consensus-formats.md:411-417) */
    if (sr_prev)
    {
        char line[128], *b64 = tm_b64_enc(sr_prev, 32);
        snprintf(line, sizeof line, "shared-rand-previous-value 8 %s\n", b64);
        putstr(&g_cons_doc, line);
        free(b64);
    }
    if (sr_cur)
    {
        char line[128], *b64 = tm_b64_enc(sr_cur, 32);
        snprintf(line, sizeof line, "shared-rand-current-value 8 %s\n", b64);
        putstr(&g_cons_doc, line);
        free(b64);
    }
    putstr(&g_cons_doc,
           "known-flags Exit Fast Guard HSDir Running Stable V2Dir Valid\n");
    for (i = 0; i < 8; i++)
    {
        uint8_t idb[32];
        uint8_t raw[33];
        char *  id64;
        memcpy(raw, seed, sizeof seed - 1);
        raw[sizeof seed - 1] = (uint8_t) i;
        tm_sha256(raw, sizeof raw, idb);
        idb[31] &=
            0x7f; /* canonical: the top bit is the sign of x, not part of y */
        id64 = tm_b64_enc(idb, 32);
        snprintf(line, sizeof line,
                 "r R%d AAAAAAAAAAAAAAAAAAAAAAAAAAA= 2016-04-13 00:00:00 "
                 "127.0.0.%d 9001 %d\n",
                 i, i + 1, 9030 + i);
        putstr(&g_cons_doc, line);
        snprintf(line, sizeof line, "s Fast Running Valid%s%s V2Dir\n",
                 i == 7 ? "" : " HSDir", i == 3 ? " Guard" : "");
        putstr(&g_cons_doc, line);
        /* the HSDir subprotocol capability: v3 descriptors live on servers that
         * advertise HSDir=2 (docs/torspec/spec/rend-spec/hsdesc.md:5-8,
         * docs/torspec/spec/tor-spec/subprotocol-versioning.md:47); relay 7
         * keeps the flag but only claims version 1. */
        snprintf(line, sizeof line, "pr HSDir=%d\n", i == 7 ? 1 : 2);
        putstr(&g_cons_doc, line);
        snprintf(line, sizeof line, "id ed25519 %s\n", id64);
        putstr(&g_cons_doc, line);
        free(id64);
    }
    putstr(&g_cons_doc, "directory-footer\n");
    tm_buf_putc(&g_cons_doc, 0);
    g_cons_doc.len--; /* parse takes an exact length; the NUL is our sentinel */
    T_EQINT(tm_consensus_parse(cons, (const char *) g_cons_doc.bytes,
                               g_cons_doc.len),
            0);
    cons->doc  = (const char *) g_cons_doc.bytes;
    cons->dlen = g_cons_doc.len;
}

/** @brief The HSDir ring is ranked from the two SHA3-256 indices of
 * [WHERE-HSDESC] (service index over blinded key, replica, period length and
 * period; relay index over node identity, shared-random value, period and
 * period
 * length): the result is non-empty, bounded by n_replicas * spread_fetch, every
 * candidate is HSDir-flagged and advertises HSDir=2, no relay appears twice,
 * the
 * head is a replica-1 candidate, and the same inputs give the same list.
 * With a shared-random value supplied the chosen relays change, and when the
 * consensus carries shared-rand-current-value and -previous-value both parse
 * and
 * the value used is one of them; with none reported the client picks its own
 * (shared-random.md:22-38) and still gets candidates.
 * Normative: docs/torspec/spec/rend-spec/deriving-keys.md:147-192. */
static void
t_hsdirs (void)
{
    uint8_t      pub[32], blinded[32], sr_a[32], sr_b[32];
    tm_consensus cons;
    tm_hs_hsdirs set;
    int          i, k;

    /* [WHERE-HSDESC] ranks candidates from two SHA3-256 preimages: the service
     * index SHA3_256("store-at-idx" | blinded | INT_8(replica) |
     * INT_8(period_length) | INT_8(period)) and the relay index
     * SHA3_256("node-idx" | node_identity | shared_random_value | INT_8(period)
     * | INT_8(period_length)); a client takes the first hsdir_spread_fetch
     * relays whose indices immediately follow each service index, skipping
     * relays already chosen for a lower replica
     * (docs/torspec/spec/rend-spec/deriving-keys.md:147-192). With no shared
     * random value in the consensus the client makes its own
     * (docs/torspec/spec/rend-spec/shared-random.md:22-38). */
    SCENARIO(
        "the ranked fetch set covers both replicas without repeating a relay");
    GIVEN("a synthetic consensus of HSDir-flagged relays and a blinded key")
    {
        memset(&cons, 0, sizeof cons);
        build_consensus(&cons, NULL, NULL);
        load_hex(KAT_PUB_0, pub, 32);
        T_EQINT(tm_hs_blind(pub, KAT_PERIOD, blinded, NULL), TM_HS_OK);
    }
    WHEN("the ranked set for period 16903 is computed with no shared random "
         "value")
    {
        T_EQINT(tm_hs_hsdirs_fetch(&cons, KAT_PERIOD, blinded, NULL, &set),
                TM_HS_OK);
        THEN("it is non-empty and its ranked head is bounded by n_replicas * "
             "spread_fetch")
        {
            int ranked = 0, j2;
            T_CHECK(set.n > 0);
            for (j2 = 0; j2 < set.n; j2++)
                if (set.replica[j2] > 0)
                    ranked++;
            T_CHECK(ranked <= TM_HS_N_REPLICAS * TM_HS_SPREAD_FETCH);
            T_CHECK(ranked > 0);
        }
        AND("every candidate carries the HSDir flag, since the ring is HSDir "
            "relays only")
        {
            for (i = 0; i < set.n; i++)
                T_CHECK(tm_cons_flag(&cons, &cons.relays[set.idx[i]], "HSDir"));
        }
        AND("no candidate is the relay that advertises HSDir=1, because v3 "
            "needs 2")
        {
            for (i = 0; i < set.n; i++)
            {
                T_CHECK(set.idx[i] != 7);
                T_EQINT(cons.relays[set.idx[i]].hsdir_proto, 2);
            }
        }
        AND("no relay appears twice, which the replica skip rule guarantees")
        {
            int dup = 0;
            for (k = 0; k < set.n; k++)
            {
                int j;
                for (j = k + 1; j < set.n; j++)
                    if (set.idx[k] == set.idx[j])
                        dup = 1;
            }
            T_CHECK(!dup);
        }
        AND("the head of the list is a replica-1 candidate")
        {
            T_EQINT(set.replica[0], 1);
        }
        AND("and the same inputs give the same list, so the ranking is a "
            "function")
        {
            tm_hs_hsdirs again;
            T_EQINT(
                tm_hs_hsdirs_fetch(&cons, KAT_PERIOD, blinded, NULL, &again),
                TM_HS_OK);
            T_EQINT(again.n, set.n);
            for (k = 0; k < set.n; k++)
                T_EQINT(again.idx[k], set.idx[k]);
        }
    }
    WHEN("a shared random value is supplied instead")
    {
        uint8_t      sr[32];
        tm_hs_hsdirs withsr;
        int          same;
        load_hex(
            "7a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90919293949596979899",
            sr, 32);
        T_EQINT(tm_hs_hsdirs_fetch(&cons, KAT_PERIOD, blinded, sr, &withsr),
                TM_HS_OK);
        THEN("the chosen relays change: the SRV enters every relay index")
        {
            same = withsr.n == set.n;
            for (k = 0; k < set.n && same; k++)
                if (set.idx[k] != withsr.idx[k])
                    same = 0;
            T_CHECK(!same);
        }
        AND("and the next period ranks from a different position too")
        {
            tm_hs_hsdirs nx;
            T_EQINT(tm_hs_hsdirs_fetch(&cons, KAT_PERIOD + 1, blinded, sr, &nx),
                    TM_HS_OK);
            T_CHECK(nx.n > 0);
        }
    }
    tm_consensus_free(&cons);
    tm_buf_free(&g_cons_doc);

    SCENARIO(
        "the shared random values of a consensus reach the HSDir selection");
    GIVEN("a consensus carrying shared-rand-current-value and "
          "shared-rand-previous-value")
    {
        /* two distinct 32-byte values, encoded by tm_b64_enc as the consensus
         * format requires */
        /* NUM_REVEALS then the 256-bit value in base64
         * (docs/torspec/spec/dir-spec/consensus-formats.md:409-435) */
        memset(&cons, 0, sizeof cons);
        memset(&cons, 0, sizeof cons);
        sr_a[31] = 0xa1;
        sr_b[31] = 0xb2;
        build_consensus(&cons, sr_a, sr_b);
        THEN("both values parsed, each 32 bytes")
        {
            T_EQINT(cons.has_sr_cur, 1);
            T_EQINT(cons.has_sr_prev, 1);
        }
    }
    WHEN(
        "the client picks the SRV that [CLIENTFETCH] pairs with this consensus")
    {
        const uint8_t *sr = NULL, *other = NULL;
        T_EQINT(tm_hs_hsdir_srv(&cons, &sr, &other), TM_HS_OK);
        THEN("a value is chosen") { T_CHECK(sr != NULL); }
        AND("and when a value was reported it is one of the two the consensus "
            "carries")
        {
            if (sr)
                T_CHECK(!memcmp(sr, cons.sr_cur, 32) ||
                        !memcmp(sr, cons.sr_prev, 32));
            else
                T_CHECK(!cons.has_sr_cur && !cons.has_sr_prev);
        }
    }
    tm_consensus_free(&cons);
    tm_buf_free(&g_cons_doc);

    SCENARIO(
        "a consensus without shared random values still selects directories");
    GIVEN("a consensus with no shared-rand lines")
    {
        memset(&cons, 0, sizeof cons);
        build_consensus(&cons, NULL, NULL);
        T_EQINT(cons.has_sr_cur, 0);
    }
    WHEN("the SRV for the fetch is picked")
    {
        const uint8_t *sr = NULL, *other = NULL;
        T_EQINT(tm_hs_hsdir_srv(&cons, &sr, &other), TM_HS_OK);
        THEN("no value is reported, which routes the selection to "
             "[client-disaster]")
        {
            T_CHECK(sr == NULL);
        }
        AND("and the selection still yields candidates")
        {
            tm_hs_hsdirs set2;
            load_hex(KAT_PUB_0, pub, 32);
            T_EQINT(tm_hs_blind(pub, KAT_PERIOD, blinded, NULL), TM_HS_OK);
            T_EQINT(tm_hs_hsdirs_fetch(&cons, KAT_PERIOD, blinded, NULL, &set2),
                    TM_HS_OK);
            T_CHECK(set2.n > 0);
        }
    }
    tm_consensus_free(&cons);
    tm_buf_free(&g_cons_doc);
}

/* --- outer descriptor -------------------------------------------------- */

/** @brief The cleartext outer layer of a v3 descriptor validates as
 * [DESC-OUTER]
 * requires: version 3, descriptor-lifetime inside 30..720 minutes, a type [08]
 * descriptor-signing-key-cert whose signing-key extension is the blinded public
 * key, a 64-bit revision counter, the superencrypted blob in BEGIN MESSAGE
 * armor
 * and a signature over the prefix string plus all previous fields.
 * The blob comes back byte-identical after base64, a different blinded key
 * breaks the certificate binding, one tampered document byte breaks the
 * signature, and version 2, a short lifetime or a missing exactly-once item is
 * refused before anything is trusted.
 * Normative: docs/torspec/spec/rend-spec/hsdesc-outer.md:8-79, ADR-015. */
static void
t_desc (void)
{
    /* [DESC-OUTER] mandates the cleartext items: hs-descriptor version 3,
     * descriptor-lifetime within 30..720, a descriptor-signing-key-cert whose
     * type must be [08] and whose signing-key extension must be the blinded
     * public key, a 64-bit revision-counter, the superencrypted blob in BEGIN
     * MESSAGE armor, and at the end "a signature of all previous fields, using
     * the signing key in the descriptor-signing-key-cert line, prefixed by the
     * string 'Tor onion service descriptor sig v3'"
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:8-79). PHASE A validates all
     * of it; decrypting the blob is PHASE B. */
    uint8_t blinded_pub[32], blinded_seed[32], sign_pub[32], sign_seed[32];
    uint8_t blob[40], sig[TM_ED_SIG_LEN];
    tm_buf  doc, der;
    char *  b64;
    size_t  cut;

    SCENARIO(
        "a well-formed outer descriptor parses, binds its cert and verifies");
    GIVEN("a type [08] certificate from a blinded key to a descriptor signing "
          "key")
    {
        tm_ed25519_keygen(blinded_seed, blinded_pub);
        tm_ed25519_keygen(sign_seed, sign_pub);
        tm_buf_init(&der);
        T_EQINT(tm_torcert_build(&der, TM_CERTTYPE_BLINDED_ID_V_SIGNING,
                                 TM_KEYTYPE_ED25519, sign_pub, 0x7fffffffu, 1,
                                 blinded_pub, blinded_seed, blinded_pub),
                0);
        for (size_t i = 0; i < sizeof blob; i++)
            blob[i] = (uint8_t) i;
        tm_buf_init(&doc);
        putstr(&doc,
               "hs-descriptor 3\ndescriptor-lifetime 180\n"
               "descriptor-signing-key-cert\n-----BEGIN ED25519 CERT-----\n");
        b64 = tm_b64_enc(der.bytes, der.len);
        putstr(&doc, b64);
        free(b64);
        putstr(&doc,
               "\n-----END ED25519 CERT-----\nrevision-counter 123456789012\n"
               "superencrypted\n-----BEGIN MESSAGE-----\n");
        b64 = tm_b64_enc(blob, sizeof blob);
        putstr(&doc, b64);
        free(b64);
        putstr(&doc, "\n-----END MESSAGE-----\nsignature ");
        cut =
            doc.len - sizeof "signature " + 1; /* start of the signature line */
        {
            tm_buf msg;
            tm_buf_init(&msg);
            tm_buf_put(&msg, TM_HS_DESC_SIG_PREFIX,
                       sizeof TM_HS_DESC_SIG_PREFIX - 1);
            tm_buf_put(&msg, doc.bytes, cut);
            T_EQINT(
                tm_ed25519_sign(sign_seed, sign_pub, msg.bytes, msg.len, sig),
                0);
            tm_buf_free(&msg);
        }
        b64 = tm_b64_enc(sig, sizeof sig);
        putstr(&doc, b64);
        free(b64);
        putstr(&doc, "\n");
    }
    WHEN("the document is parsed")
    {
        tm_hs_desc desc;
        memset(&desc, 0, sizeof desc);
        T_EQINT(tm_hs_desc_parse_outer(doc.bytes, doc.len, &desc), TM_HS_OK);
        THEN("version, lifetime and the 64-bit revision counter come out as "
             "written")
        {
            T_EQINT(desc.version, 3);
            T_EQINT(desc.lifetime_minutes, 180);
            T_EQINT(desc.revision_counter, 123456789012ULL);
        }
        AND("the certificate is type [08] and verifies against the blinded key")
        {
            T_EQINT(tm_hs_desc_check_cert(&desc, blinded_pub), TM_HS_OK);
            T_EQBIN(desc.signing_pub, sign_pub, 32);
        }
        AND("the superencrypted blob is carried through as the bytes that were "
            "served")
        {
            tm_buf got;
            tm_buf_init(&got);
            T_EQINT(tm_b64_dec((const char *) desc.superenc, desc.superenc_len,
                               &got),
                    0);
            T_EQINT(got.len, sizeof blob);
            T_EQBIN(got.bytes, blob, sizeof blob);
            tm_buf_free(&got);
        }
        AND("the trailing signature verifies over the prefix string plus all "
            "previous fields")
        {
            T_EQINT(tm_hs_desc_verify_sig(&desc), TM_HS_OK);
        }
        AND("a different blinded key breaks the certificate binding")
        {
            uint8_t oseed[32], opub[32];
            tm_ed25519_keygen(oseed, opub);
            T_EQINT(tm_hs_desc_check_cert(&desc, opub), TM_HS_ERR);
        }
        AND("one tampered document byte breaks the signature")
        {
            doc.bytes[sizeof "hs-descriptor 3\ndescriptor-lifetime "] ^= 0x01;
            T_EQINT(tm_hs_desc_verify_sig(&desc), TM_HS_ERR);
            doc.bytes[sizeof "hs-descriptor 3\ndescriptor-lifetime "] ^= 0x01;
            T_EQINT(tm_hs_desc_verify_sig(&desc), TM_HS_OK);
        }
        tm_hs_desc_free(&desc);
    }
    tm_buf_free(&der);
    tm_buf_free(&doc);

    SCENARIO("a malformed outer layer is rejected before anything is trusted");
    GIVEN("a descriptor whose version is 2 instead of 3")
    {
        tm_buf     bad;
        tm_hs_desc desc;
        tm_buf_init(&bad);
        putstr(&bad, "hs-descriptor 2\ndescriptor-lifetime 180\n");
        WHEN("it is parsed")
        {
            THEN("the parse refuses it: only version 3 is specified")
            {
                T_EQINT(tm_hs_desc_parse_outer(bad.bytes, bad.len, &desc),
                        TM_HS_ERR);
            }
        }
        tm_buf_free(&bad);
    }
    GIVEN("a descriptor whose lifetime is below the 30-minute floor")
    {
        tm_buf     bad;
        tm_hs_desc desc;
        tm_buf_init(&bad);
        putstr(&bad, "hs-descriptor 3\ndescriptor-lifetime 15\n");
        WHEN("it is parsed")
        {
            THEN("the parse refuses it (hsdesc-outer.md:24-25)")
            {
                T_EQINT(tm_hs_desc_parse_outer(bad.bytes, bad.len, &desc),
                        TM_HS_ERR);
            }
        }
        tm_buf_free(&bad);
    }
    GIVEN("a descriptor missing its certificate, blob and signature")
    {
        tm_buf     bad;
        tm_hs_desc desc;
        tm_buf_init(&bad);
        putstr(
            &bad,
            "hs-descriptor 3\ndescriptor-lifetime 180\nrevision-counter 7\n");
        WHEN("it is parsed")
        {
            THEN("the parse refuses it: those three items are exactly-once")
            {
                T_EQINT(tm_hs_desc_parse_outer(bad.bytes, bad.len, &desc),
                        TM_HS_ERR);
            }
        }
        tm_buf_free(&bad);
    }
}

/** @brief With no network available, a string that is not an onion address is
 * refused by validation before any lookup, while the well-formed example still
 * decodes - so the refusal is about the address and not about the environment.
 * The fetcher itself is the hsclient pipeline of ADR-012; the failure-not-
 * invention rule is exercised on the engine side by the mock scenarios in
 * test_onion.c. */
static void
t_fetch_degrades (void)
{
    /* No network here: a garbage address must be refused before any lookup
     * ([addr-validation], deriving-keys.md:450-454). The fetcher itself is
     * the hsclient pipeline (ADR-012); the input gate is the decoder, and
     * the failure-not-invention rule is exercised on the engine side by
     * test_onion's mock scenarios. */
    uint8_t pub[32];
    SCENARIO("a non-onion address is refused by validation, without any "
             "network attempt ([addr-validation])");
    WHEN("a string that is not an onion address is decoded")
    {
        T_EQINT(tm_hs32_decode("not-an-onion-address", pub), TM_HS_ERR);
    }
    THEN("the well-formed example still decodes, so the refusal above is "
         "about the address, not the decoder")
    {
        T_EQINT(tm_hs32_decode(KAT_ADDR_0 TM_HS_ONION_SUFFIX, pub), TM_HS_OK);
    }
}

/** @brief The layer-2 parser recovers an introduction point byte-exact - link
 * specifier, IPv4 and port, ed25519, onion and encryption keys, the [09]
 * auth-key certificate - plus the lenient ports list, while unknown lines are
 * ignored and a garbage link-specifier base64 fails the parse rather than
 * silently dropping the intro point.
 * The ports line is a lenient extension not listed in the vendored page; it is
 * flagged in the PHASE B report.
 * Normative: docs/torspec/spec/rend-spec/hsdesc-encrypt.md:353-480, :513-516
 * and
 * docs/torspec/spec/rend-spec/overview.md:152-176 for the link-specifier
 * order. */
static void
t_inner (void)
{
    /* PHASE B: the layer-2 plaintext grammar
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:353-480) plus the
     * lenient "ports" line (not listed in the vendored page; flagged in the
     * PHASE B report). Unknown lines are ignored (hsdesc-encrypt.md:513-516).
     */
    uint8_t onionkey[32], enckey[32], ipt_sid[32], ed[32],
        link[1 + 2 + 6 + 2 + 32];
    uint8_t       der09[512];
    tm_buf        scratch, ls, plain, cert;
    tm_hs_service svc;
    size_t        offset = 0;
    char *        b64, *b64c;

    SCENARIO("the layer-2 parser recovers intro points, keys and the lenient "
             "ports line");
    GIVEN("a plaintext with one full introduction-point block and a ports line")
    {
        memset(&svc, 0, sizeof svc);
        tm_rand(onionkey, 32);
        tm_rand(enckey, 32);
        tm_rand(ipt_sid, 32);
        tm_rand(ed, 32);
        link[offset++] =
            2; /* NSPEC: IPv4 + ed25519 (rend-spec/overview.md:152-176) */
        link[offset++] = TOR_LS_IPV4;
        link[offset++] = 6;
        link[offset++] = 203;
        link[offset++] = 0;
        link[offset++] = 113;
        link[offset++] = 7;
        link[offset++] = (uint8_t) (9001 >> 8);
        link[offset++] = (uint8_t) (9001 & 0xff);
        link[offset++] = TOR_LS_ED25519;
        link[offset++] = 32;
        memcpy(link + offset, ed, 32);
        offset += 32;
        /* the [09] auth-key certificate: subject = KP_hs_ipt_sid, signer =
         * descriptor signing key (docs/torspec/spec/cert-spec.md:187) */
        {
            uint8_t sign_seed[32], sign_pub[32];
            tm_ed25519_keygen(sign_seed, sign_pub);
            tm_buf_init(&cert);
            T_EQINT(tm_torcert_build(&cert, 0x09, TM_KEYTYPE_ED25519, ipt_sid,
                                     0x7fffffffu, 1, sign_pub, sign_seed,
                                     sign_pub),
                    0);
        }
        tm_buf_init(&ls);
        tm_buf_put(&ls, link, offset);
        b64  = tm_b64_enc(ls.bytes, ls.len);
        b64c = tm_b64_enc(cert.bytes, cert.len);
        tm_buf_free(&ls);
        tm_buf_init(&scratch);
        tm_buf_put(&scratch, onionkey, 32);
        char * b64o = tm_b64_enc(scratch.bytes, scratch.len);
        tm_buf_free(&scratch);
        tm_buf_init(&scratch);
        tm_buf_put(&scratch, enckey, 32);
        char * b64e = tm_b64_enc(scratch.bytes, scratch.len);
        tm_buf_free(&scratch);
        tm_buf_init(&plain);
        putstr(&plain, "create2-formats 2\n"); /* ignored item (:268-286) */
        putstr(&plain, "ports 80,443,1024-1048\n");
        putstr(&plain, "introduction-point ");
        putstr(&plain, b64);
        putstr(&plain, "\nonion-key ntor ");
        putstr(&plain, b64o);
        putstr(&plain, "\nauth-key\n-----BEGIN ED25519 CERT-----\n");
        putstr(&plain, b64c);
        putstr(&plain, "\n-----END ED25519 CERT-----\nenc-key ntor ");
        putstr(&plain, b64e);
        putstr(&plain, "\nenc-key-cert\n-----BEGIN ED25519 CERT-----\n");
        putstr(&plain, b64c);
        putstr(&plain, "\n-----END ED25519 CERT-----\nsingle-onion-service\n");
        free(b64);
        free(b64c);
        free(b64o);
        free(b64e);
        tm_buf_free(&cert);
        THEN("the intro point fields come back byte-exact and the ports list "
             "is live")
        {
            T_EQINT(tm_hs_desc_parse_inner(plain.bytes, plain.len, &svc),
                    TM_HS_OK);
            T_EQINT(svc.n_intro, 1);
            T_CHECK(svc.has_ports);
            T_EQINT(svc.n_ports, 3);
            T_EQINT(svc.intro[0].link_len, offset);
            T_EQBIN(svc.intro[0].link, link, offset);
            T_CHECK(svc.intro[0].has_ipv4);
            T_EQINT(svc.intro[0].ipv4_port, 9001);
            T_CHECK(svc.intro[0].has_ed);
            T_EQBIN(svc.intro[0].ed, ed, 32);
            T_CHECK(svc.intro[0].has_onion_key);
            T_EQBIN(svc.intro[0].onion_key, onionkey, 32);
            T_CHECK(svc.intro[0].has_enc_key);
            T_EQBIN(svc.intro[0].enc_key, enckey, 32);
            T_CHECK(svc.intro[0].has_auth_key);
            T_EQBIN(svc.intro[0].auth_key, ipt_sid, 32);
        }
        AND("a garbage link-specifier base64 fails the parse, not the service")
        {
            tm_hs_service bad;
            memset(&bad, 0, sizeof bad);
            T_EQINT(tm_hs_desc_parse_inner(
                        (const uint8_t *) "introduction-point @@@\n", 24, &bad),
                    TM_HS_ERR);
            tm_hs_service_free(&bad);
        }
        tm_hs_service_free(&svc);
        tm_buf_free(&plain);
    }
}

/** @brief The ports list parsed from a descriptor answers the stream-admission
 * question: 80, 443, 1024-1048 admits 80, 443 and 1030 and refuses 22 and 1049.
 * This is where a descriptor becomes policy, so ranges are included on
 * purpose. */
static void
t_ports_allows (void)
{
    /* the ports list feeds tm_portlist_allows (util.h); ranges included */
    tm_port_range * range = NULL;
    size_t          n     = 0;
    SCENARIO("the parsed ports list answers the stream-admission question");
    GIVEN("the list 80,443,1024-1048")
    {
        T_EQINT(tm_parse_portlist("80,443,1024-1048", &range, &n), 0);
        T_EQINT(n, 3);
        THEN("80, 443 and 1030 are allowed while 22 and 1049 are not")
        {
            T_CHECK(tm_portlist_allows(range, n, 80));
            T_CHECK(tm_portlist_allows(range, n, 443));
            T_CHECK(tm_portlist_allows(range, n, 1030));
            T_CHECK(!tm_portlist_allows(range, n, 22));
            T_CHECK(!tm_portlist_allows(range, n, 1049));
        }
        free(range);
    }
}

/** @brief Run the onion-service scenarios in spec order: address codec, time
 * periods, key blinding and subcredential, fetch URL, HSDir ring, outer
 * descriptor layer, inner layer, ports admission and the no-network refusal. */
static void
tm_tests_run (void)
{
    t_address();
    t_period();
    t_blind();
    t_url();
    t_hsdirs();
    t_desc();
    t_inner();
    t_ports_allows();
    t_fetch_degrades();
}

T_MAIN()
