/**
 * @file
 * @brief Consensus and authority key-certificate fixture tests.
 *
 * The captured v3 consensus and keys/all fixtures are parsed, their signature
 * counts are checked, and tampered or truncated inputs are refused. The
 * document references spec/dir-spec/consensus-formats.md and
 * ADR-004. tm_consensus_verify() counts valid signatures; the majority
 * assertion is separate from the parser. Fixture contents are test inputs, not
 * a general trust contract.
 * Specification paths beginning spec/ are relative to docs/torspec/.
 */
#include "../test.h"
#include "../../sources/tormin/protocol/dir-spec/consensus.h"
#include "../../sources/tormin/protocol/dir-spec/authcerts.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/**
 * @brief Parse the captured consensus and check selected fields.
 *
 * The assertions check method 38, 9500 relays, a forward validity window, eight
 * signature blocks, the first relay's nickname and identity digest, Exit/Guard
 * thresholds, a nonzero first microdescriptor-digest byte on most relays, and
 * positive first-relay bandwidth. The microdescriptor check does not test
 * Ed25519 IDs.
 */
static void
t_parse (void)
{
    /* The captured v3 consensus must parse end to end: preamble numbers, the
     * validity window, one signature block per authority, and r-lines with
     * nickname plus raw identity digest (ADR-004). Normative:
     * https://spec.torproject.org/dir-spec/consensus-formats.html: bootstrap,
     * pathsel and circuits all consume exactly this parse. The flag loop checks
     * mdigest[0], not the Ed25519 ID fields. */
    SCENARIO("the captured live consensus parses with its preamble, relays and "
             "flags intact");
    size_t       len = 0;
    tm_consensus cons;
    char *       doc = NULL;

    GIVEN("the captured consensus fixture file on disk")
    {
        doc = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &len);
        if (!doc)
        {
            printf("   (fixture missing  - skipping)\n");
            return;
        }
    }

    WHEN("the document is parsed")
    {
        T_CHECK(tm_consensus_parse(&cons, doc, len) == 0);
    }

    THEN("the preamble numbers and validity window come out as the document "
         "states")
    {
        T_EQINT(cons.method, 38);
        T_EQINT(cons.n, 9500);
        T_CHECK(cons.valid_after < cons.valid_until);
        T_CHECK(cons.nsig == 8);
    }

    AND("the first relay is BaumiMiddleRelays and its identity digest decodes "
        "to AARRU4FvZE54rWG9Lt78faKFh6Q")
    {
        T_EQSTR(cons.relays[0].nick, "BaumiMiddleRelays");
        tm_buf dig;
        tm_buf_init(&dig);
        tm_b64_dec("AARRU4FvZE54rWG9Lt78faKFh6Q", 27, &dig);
        T_EQBIN(cons.relays[0].digest, dig.bytes, 20);
        tm_buf_free(&dig);
    }

    AND("the s-lines populate Exit and Guard pools and most relays carry a "
        "microdescriptor digest")
    {
        /* Count Exit and Guard flags and nonzero mdigest[0] values. */
        int nexit = 0, nguard = 0, nm = 0;
        for (size_t i = 0; i < cons.n; i++)
        {
            if (tm_cons_flag(&cons, &cons.relays[i], "Exit"))
                nexit++;
            if (tm_cons_flag(&cons, &cons.relays[i], "Guard"))
                nguard++;
            if (cons.relays[i].mdigest[0])
                nm++;
        }
        T_CHECK(nexit > 100);
        T_CHECK(nguard > 500);
        T_CHECK(nm > cons.n / 2);
    }

    AND("the first relay has a positive bandwidth")
    {
        /* The first relay's parsed Bandwidth value must be positive. */
        T_CHECK(cons.relays[0].bandwidth > 0);
    }
    tm_consensus_free(&cons);
    free(doc);
}

/**
 * @brief Check keys/all coverage for hardcoded authority identities.
 *
 * The assertions require at least tm_n_authorities entries and find every
 * hardcoded v3ident with tm_authkeys_find(). They check presence, not a
 * recomputation of SHA-1 over the RSA DER. This single-document parse does not
 * exercise the ADR-005 merge/fetch union.
 */
static void
t_authkeys (void)
{
    /* The keys/all document must yield at least as many entries as there are
     * known authorities, and every hardcoded v3ident must be found.
     * tm_authkeys_find() compares the parsed fingerprint field; it does not
     * recompute SHA-1 over the RSA DER.
     * Normative:
     * https://spec.torproject.org/dir-spec/creating-key-certificates.html
     * + key-certs.md: quorum checks trust exactly these keys. */
    SCENARIO("the keys/all fixture covers every hardcoded authority v3ident");
    size_t      len = 0;
    tm_authkeys auth;
    char *      doc = NULL;

    GIVEN("an empty authority key set and the keys/all fixture on disk")
    {
        tm_authkeys_init(&auth);
        doc = tm_load_file(tm_fixture_dir(), "keys_all.txt", &len);
        if (!doc)
        {
            printf("   (fixture missing  - skipping)\n");
            return;
        }
    }

    WHEN("the concatenated certificates are parsed")
    {
        T_CHECK(tm_authkeys_parse(&auth, doc, len) == 0);
    }

    THEN("at least one entry per known authority is present")
    {
        T_CHECK(auth.n >= tm_n_authorities);
    }

    AND("every hardcoded v3ident exists in the parsed set")
    {
        /* Every hardcoded v3ident must be present in the parsed set. */
        for (int i = 0; i < tm_n_authorities; i++)
            T_CHECK(tm_authkeys_find(&auth, tm_authorities[i].v3ident) >= 0);
    }
    free(doc);
    tm_authkeys_free(&auth);
}

/**
 * @brief Check signature verification and the majority count.
 *
 * The captured fixture contains eight SHA-256 directory signatures. The test
 * checks that tm_consensus_verify() counts every row as valid and that the
 * count reaches the hardcoded-authority majority.
 */
static void
t_verify (void)
{
    /* Every signature block in the captured consensus must validate as RSA
     * PKCS#1 using the algorithm named by its row; this fixture uses SHA-256
     * against a keys/all authority key, and all 8 are expected to pass.
     * Normative:
     * spec/dir-spec/consensus-formats.md#section:signature
     * + ADR-004: a failing quorum means bootstrap would refuse the real network
     * outright. */
    SCENARIO("all eight directory signatures on the captured consensus "
             "validate against authority keys");
    size_t       clen = 0, klen = 0;
    tm_consensus consensus;
    tm_authkeys  auth;
    int          valid = 0;
    char *       doc = NULL, *keys = NULL;

    GIVEN("the parsed consensus and the parsed authority key set")
    {
        doc  = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &clen);
        keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
        if (!doc || !keys)
        {
            printf("   (fixtures missing  - skipping)\n");
            return;
        }
        T_CHECK(tm_consensus_parse(&consensus, doc, clen) == 0);
        tm_authkeys_init(&auth);
        T_CHECK(tm_authkeys_parse(&auth, keys, klen) == 0);
    }

    WHEN("the quorum verifier counts signatures that match authority keys")
    {
        valid = tm_consensus_verify(&consensus, &auth);
        printf("   valid signatures: %d/%d\n", valid, consensus.nsig);
    }

    THEN("every signature embedded in the document counts as valid")
    {
        T_EQINT(valid, consensus.nsig);
    }

    AND("that is a majority of the hardcoded authorities")
    {
        T_CHECK(valid >= tm_n_authorities / 2 + 1);
    }

    tm_consensus_free(&consensus);
    tm_authkeys_free(&auth);
    free(doc);
    free(keys);
}

/**
 * @brief Check that editing the signed consensus prefix invalidates signatures.
 *
 * The scenario changes one nickname byte in an r-line, reparses the document,
 * and requires tm_consensus_verify() to return zero.
 */
static void
t_verify_tamper (void)
{
    /* ADR-004 negative guard: a signature is RSA PKCS#1 over the RAW digest of
     * the document prefix ending at the
     * "directory-signature" keyword (spec/dir-spec/netdoc.md,
     * signature objects; consensus-formats.md#item:directory-signature).
     * One flipped byte inside the signed region must invalidate EVERY
     * authority signature - a verifier that still counted one would be
     * replaying edits over a quorum. */
    SCENARIO("a one-byte edit inside the signed prefix fails all directory "
             "signatures (ADR-004)");
    size_t       clen = 0, klen = 0;
    tm_consensus consensus;
    tm_authkeys  auth;
    int          valid = 0;
    char *       doc = NULL, *keys = NULL;
    char *       pos = NULL;

    GIVEN("the captured consensus with one r-line nickname byte tampered")
    {
        doc  = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &clen);
        keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
        if (!doc || !keys)
        {
            printf("   (fixtures missing  - skipping)\n");
            return;
        }
        pos = strstr(doc, "\nr "); /* an r-line: inside the signed prefix */
        T_CHECK(pos != NULL);
        pos[4] ^= 0x01; /* stays a printable token: parse must still succeed */
        T_CHECK(tm_consensus_parse(&consensus, doc, clen) == 0);
        tm_authkeys_init(&auth);
        T_CHECK(tm_authkeys_parse(&auth, keys, klen) == 0);
    }

    WHEN("the verifier counts signatures matching authority keys")
    {
        valid = tm_consensus_verify(&consensus, &auth);
    }

    THEN("not one signature counts") { T_EQINT(valid, 0); }

    tm_consensus_free(&consensus);
    tm_authkeys_free(&auth);
    free(doc);
    free(keys);
}

/**
 * @brief Check rejection of a truncated first authority certificate.
 *
 * The fixture is cut before its first dir-key-certification item. The parser
 * must return an error and this case requires auth.n == 0; it does not
 * establish that entries from earlier complete certificates would be discarded.
 */
static void
t_authkeys_trunc (void)
{
    /* netdoc.md#signing: a key certificate without a verified
     * dir-key-certification is NOT a certificate. Cutting at the first item
     * exercises fail-closed parsing (ADR-015 family); it is not a general
     * whole-document rollback contract for earlier complete certificates. */
    SCENARIO("a key certificate truncated before its certification line is "
             "refused whole");
    tm_authkeys auth;
    char *      keys = NULL;
    size_t      klen = 0;
    GIVEN("the authority keys document cut before dir-key-certification")
    {
        keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
        if (!keys)
        {
            printf("   (fixture missing  - skipping)`n");
            return;
        }
        char * pos = strstr(keys, "dir-key-certification");
        T_CHECK(pos != NULL);
        *pos = 0; /* the document now ends mid-cert: uncertified */
        klen = (size_t) (pos - keys);
    }
    WHEN("the truncated document is parsed")
    {
        tm_authkeys_init(&auth);
        T_CHECK(tm_authkeys_parse(&auth, keys, klen) != 0);
    }
    THEN("no key is held") { T_EQINT(auth.n, 0); }
    tm_authkeys_free(&auth);
    free(keys);
}

static void
check_datetime_case (const char * keyword, const char * suffix, int expected)
{
    char         doc[512];
    tm_consensus cons;
    int          written;

    written = snprintf(doc, sizeof doc,
                       "network-status-version 3 microdesc\n"
                       "vote-status consensus\n"
                       "known-flags Exit\n%s%s",
                       keyword, suffix);
    T_CHECK(written > 0 && (size_t) written < sizeof doc);
    if (written <= 0 || (size_t) written >= sizeof doc)
        return;
    tm_consensus_init(&cons);
    T_CHECK(tm_consensus_parse(&cons, doc, (size_t) written) == expected);
    tm_consensus_free(&cons);
}

static void
t_datetime_bounds (void)
{
    SCENARIO("datetime fields reject truncated input without reading past "
             "lines");
    check_datetime_case("fresh-until", "", 0);
    check_datetime_case("fresh-until ", "", 0);
    check_datetime_case("fresh-until\n", "", 0);
    check_datetime_case("fresh-until\r\n", "", 0);
    check_datetime_case("fresh-until 2026", "", 0);
    check_datetime_case("valid-after", "", -1);
    check_datetime_case("valid-after ", "", -1);
    check_datetime_case("valid-after\n", "", -1);
    check_datetime_case("valid-until", "", -1);
    check_datetime_case("valid-after", " 2026-01-01 00:00:0\n", -1);
    check_datetime_case("valid-after", " 2026-01-01 00:00:0\r\n", -1);
    check_datetime_case("valid-after", " 2026-01-01 00:00:00\n", 0);
    check_datetime_case("valid-after", " 2026-01-01 00:00:00\r\n", 0);
    check_datetime_case("fresh-until", " 2026-01-01 00:00:00\n", 0);
    check_datetime_case("valid-until", " 2026-01-01 00:00:00\r\n", 0);
    {
        static const char doc[] =
            "network-status-version 3 microdesc\n"
            "vote-status consensus\n"
            "valid-after\n"
            "known-flags Exit\n";
        tm_consensus cons;
        tm_consensus_init(&cons);
        T_CHECK(tm_consensus_parse(&cons, doc, sizeof doc - 1) == -1);
        tm_consensus_free(&cons);
    }
    {
        char         corpus_dir[1024];
        char *       doc = NULL;
        size_t       len = 0;
        tm_consensus cons;
        int          written;

        written = snprintf(corpus_dir, sizeof corpus_dir,
                           "%s/../fuzz/corpus/fuzz_consensus",
                           tm_fixture_dir());
        T_CHECK(written > 0 && (size_t) written < sizeof corpus_dir);
        if (written <= 0 || (size_t) written >= sizeof corpus_dir)
            return;
        doc = tm_load_file(corpus_dir,
                           "crash-587b48f129772e44f8ec9f53aa8f2e22b1a23730",
                           &len);
        T_CHECK(doc != NULL);
        if (!doc)
            return;
        T_CHECK(len == 162);
        tm_consensus_init(&cons);
        (void) tm_consensus_parse(&cons, doc, len);
        tm_consensus_free(&cons);
        free(doc);
    }
}

/**
 * @brief Run the consensus scenarios in order.
 *
 * The scenarios cover parsing, datetime boundaries, keys/all coverage,
 * signature quorum, tamper rejection and truncated-certification refusal.
 */
static void
tm_tests_run (void)
{
    t_parse();
    t_datetime_bounds();
    t_authkeys();
    t_verify();
    t_verify_tamper();
    t_authkeys_trunc();
}

T_MAIN()
