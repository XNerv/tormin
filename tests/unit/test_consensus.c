/* test_consensus — consensus and authority key-certificate parsing on the
   captured fixtures (tm_fixture_dir()). */
#include "../test.h"
#include "../../sources/tormin/protocol/dir-spec/consensus.h"
#include "../../sources/tormin/protocol/dir-spec/authcerts.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

static void
t_parse (void)
{
    /* The captured v3 consensus must parse end to end: preamble numbers, the
     * validity window, one signature block per authority, and r-lines with
     * nickname plus raw identity digest (ADR-004). Normative: https://spec.
     * torproject.org/dir-spec/consensus-formats.html: bootstrap, pathsel and
     * circuits all consume exactly this parse. */
    SCENARIO("the captured live consensus parses with its preamble, relays and "
             "flags intact");
    size_t       len = 0;
    tm_consensus c;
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
        T_CHECK(tm_consensus_parse(&c, doc, len) == 0);
    }

    THEN("the preamble numbers and validity window come out as the document "
         "states")
    {
        T_EQINT(c.method, 38);
        T_EQINT(c.n, 9500);
        T_CHECK(c.valid_after < c.valid_until);
        T_CHECK(c.nsig == 8);
    }

    AND("the first relay is BaumiMiddleRelays and its identity digest decodes "
        "to AARRU4FvZE54rWG9Lt78faKFh6Q")
    {
        T_EQSTR(c.relays[0].nick, "BaumiMiddleRelays");
        tm_buf d;
        tm_buf_init(&d);
        tm_b64_dec("AARRU4FvZE54rWG9Lt78faKFh6Q", 27, &d);
        T_EQBIN(c.relays[0].digest, d.bytes, 20);
        tm_buf_free(&d);
    }

    AND("the s-lines populate Exit and Guard pools and most relays carry an "
        "ed25519 id")
    {
        /* flags: there must be some with Exit and some with Guard */
        int nexit = 0, nguard = 0, nm = 0;
        for (size_t i = 0; i < c.n; i++)
        {
            if (tm_cons_flag(&c, &c.relays[i], "Exit"))
                nexit++;
            if (tm_cons_flag(&c, &c.relays[i], "Guard"))
                nguard++;
            if (c.relays[i].mdigest[0])
                nm++;
        }
        T_CHECK(nexit > 100);
        T_CHECK(nguard > 500);
        T_CHECK(nm > c.n / 2);
    }

    AND("the first relay has a positive bandwidth")
    {
        /* bandwidth of one relay */
        T_CHECK(c.relays[0].bw > 0);
    }
    tm_consensus_free(&c);
    free(doc);
}

static void
t_authkeys (void)
{
    /* The keys/all certificate union must yield one entry per authority, and
     * every hardcoded v3ident must appear there matching its fingerprint
     * (SHA-1 over the RSA DER). Normative: https://spec.torproject.org/dir-
     * spec/creating-key-certificates.html + key-certs.md: quorum checks
     * trust exactly these keys, so a wrong entry is a wrong trust root. */
    SCENARIO("the keys/all fixture yields one entry per authority and every "
             "hardcoded v3ident matches its fingerprint");
    size_t      len = 0;
    tm_authkeys a;
    char *      doc = NULL;

    GIVEN("an empty authority key set and the keys/all fixture on disk")
    {
        tm_authkeys_init(&a);
        doc = tm_load_file(tm_fixture_dir(), "keys_all.txt", &len);
        if (!doc)
        {
            printf("   (fixture missing  - skipping)\n");
            return;
        }
    }

    WHEN("the concatenated certificates are parsed")
    {
        T_CHECK(tm_authkeys_parse(&a, doc, len) == 0);
    }

    THEN("at least one entry per known authority is present")
    {
        T_CHECK(a.n >= tm_n_authorities);
    }

    AND("every hardcoded v3ident exists in the parsed set")
    {
        /* all hardcoded v3idents must exist and match their fingerprints */
        for (int i = 0; i < tm_n_authorities; i++)
            T_CHECK(tm_authkeys_find(&a, tm_authorities[i].v3ident) >= 0);
    }
    free(doc);
    tm_authkeys_free(&a);
}

static void
t_verify (void)
{
    /* Every signature block in the captured consensus must validate as RSA
     * PKCS#1-SHA1 over the document body against a keys/all authority key;
     * all 8 are expected to pass. Normative: https://spec.torproject.org/
     * dir-spec/consensus-formats.md#section:signature + ADR-004: a failing
     * quorum means bootstrap would refuse the real network outright. */
    SCENARIO("all eight directory signatures on the captured consensus "
             "validate against authority keys");
    size_t       clen = 0, klen = 0;
    tm_consensus c;
    tm_authkeys  a;
    int          v    = 0;
    char *       cons = NULL, *keys = NULL;

    GIVEN("the parsed consensus and the parsed authority key set")
    {
        cons = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &clen);
        keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
        if (!cons || !keys)
        {
            printf("   (fixtures missing  - skipping)\n");
            return;
        }
        T_CHECK(tm_consensus_parse(&c, cons, clen) == 0);
        tm_authkeys_init(&a);
        T_CHECK(tm_authkeys_parse(&a, keys, klen) == 0);
    }

    WHEN("the quorum verifier counts signatures that match authority keys")
    {
        v = tm_consensus_verify(&c, &a);
        printf("   valid signatures: %d/%d\n", v, c.nsig);
    }

    THEN("every signature embedded in the document counts as valid")
    {
        T_EQINT(v, c.nsig);
    }

    AND("that is a majority of the hardcoded authorities")
    {
        T_CHECK(v >= tm_n_authorities / 2 + 1);
    }

    tm_consensus_free(&c);
    tm_authkeys_free(&a);
    free(cons);
    free(keys);
}

static void
t_verify_tamper (void)
{
    /* ADR-004 negative guard (the missing one): a signature is RSA PKCS#1
     * over the RAW digest of the document prefix ending at the
     * "directory-signature" keyword (docs/torspec/spec/dir-spec/netdoc.md,
     * signature objects; consensus-formats.md#item:directory-signature).
     * One flipped byte inside the signed region must invalidate EVERY
     * authority signature - a verifier that still counted one would be
     * replaying edits over a quorum. */
    SCENARIO("a one-byte edit inside the signed prefix fails all directory "
             "signatures (ADR-004)");
    size_t       clen = 0, klen = 0;
    tm_consensus c;
    tm_authkeys  a;
    int          v    = 0;
    char *       cons = NULL, *keys = NULL;
    char *       q = NULL;

    GIVEN("the captured consensus with one r-line nickname byte tampered")
    {
        cons = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &clen);
        keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
        if (!cons || !keys)
        {
            printf("   (fixtures missing  - skipping)\n");
            return;
        }
        q = strstr(cons, "\nr "); /* an r-line: inside the signed prefix */
        T_CHECK(q != NULL);
        q[4] ^= 0x01; /* stays a printable token: parse must still succeed */
        T_CHECK(tm_consensus_parse(&c, cons, clen) == 0);
        tm_authkeys_init(&a);
        T_CHECK(tm_authkeys_parse(&a, keys, klen) == 0);
    }

    WHEN("the verifier counts signatures matching authority keys")
    {
        v = tm_consensus_verify(&c, &a);
    }

    THEN("not one signature counts") { T_EQINT(v, 0); }

    tm_consensus_free(&c);
    tm_authkeys_free(&a);
    free(cons);
    free(keys);
}

static void
t_authkeys_trunc (void)
{
    /* netdoc.md#signing: a key certificate without a verified
     * dir-key-certification is NOT a certificate. Cutting the fixture just
     * before that line must fail the whole parse (fail closed, ADR-015
     * family; regression guard for the 2026-12-11 authcerts fix). */
    SCENARIO("a key certificate truncated before its certification line is "
             "refused whole");
    tm_authkeys a;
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
        char * q = strstr(keys, "dir-key-certification");
        T_CHECK(q != NULL);
        *q   = 0; /* the document now ends mid-cert: uncertified */
        klen = (size_t) (q - keys);
    }
    WHEN("the truncated document is parsed")
    {
        tm_authkeys_init(&a);
        T_CHECK(tm_authkeys_parse(&a, keys, klen) != 0);
    }
    THEN("no key is held") { T_EQINT(a.n, 0); }
    tm_authkeys_free(&a);
    free(keys);
}
static void
tm_tests_run (void)
{
    t_parse();
    t_authkeys();
    t_verify();
    t_verify_tamper();
    t_authkeys_trunc();
}

T_MAIN()
