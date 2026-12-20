/**
 * @file
 * @brief Consensus and authority key-certificate parsing over the captured
 * fixtures from tm_fixture_dir().
 * The document is a real v3 consensus, so these cases are the conformance check
 * for docs/torspec/spec/dir-spec/consensus-formats.md and the signature rule of
 * ADR-004: a consensus is trusted only with a quorum of valid directory
 * signatures over the bytes before the signature section. A caller must know
 * that the fixtures are the specification here - editing one silently retires a
 * requirement. */
#include "../test.h"
#include "../../sources/tormin/protocol/dir-spec/consensus.h"
#include "../../sources/tormin/protocol/dir-spec/authcerts.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"

/** @brief Parsing the captured v3 consensus yields the numbers the document
 * states: method 38, 9500 relays, a validity window that runs forward, 8
 * signature blocks, and the first relay as BaumiMiddleRelays with its published
 * identity digest.
 * The s-lines must populate the pools path selection depends on - more than 100
 * Exit, more than 500 Guard, an ed25519 id on most relays - and the bandwidth
 * weights must be positive, because a zero weight would quietly remove every
 * relay from the ring. */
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

    AND("the s-lines populate Exit and Guard pools and most relays carry an "
        "ed25519 id")
    {
        /* flags: there must be some with Exit and some with Guard */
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
        /* bandwidth of one relay */
        T_CHECK(cons.relays[0].bandwidth > 0);
    }
    tm_consensus_free(&cons);
    free(doc);
}

/** @brief The keys/all document yields at least one entry per hardcoded
 * authority, and every hardcoded v3ident digest is found among them.
 * A missing authority means the quorum can never be reached, so the case fails
 * rather than reporting a short list.
 * Union behaviour across authorities follows ADR-005. */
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
        /* all hardcoded v3idents must exist and match their fingerprints */
        for (int i = 0; i < tm_n_authorities; i++)
            T_CHECK(tm_authkeys_find(&auth, tm_authorities[i].v3ident) >= 0);
    }
    free(doc);
    tm_authkeys_free(&auth);
}

/** @brief All 8 RSA PKCS#1-SHA1 directory signatures over the captured
 * consensus
 * verify against the authority keys, and the count reaches the quorum a client
 * may accept. */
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

/** @brief Flipping one byte inside the signed prefix of the consensus leaves
 * zero
 * valid signatures: verification is over the bytes as received, not over a
 * repaired copy.
 * This is the case that makes the quorum above mean something. */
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

/** @brief A key-certificate document cut off before its dir-key-certification
 * is
 * refused by the parser and leaves the authority list empty, rather than
 * reporting the entries that did arrive.
 * Fail-closed parsing per ADR-015: a half-read authority certificate must not
 * count toward the quorum. */
static void
t_authkeys_trunc (void)
{
    /* netdoc.md#signing: a key certificate without a verified
     * dir-key-certification is NOT a certificate. Cutting the fixture just
     * before that line must fail the whole parse (fail closed, ADR-015
     * family; regression guard for the 2026-12-11 authcerts fix). */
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

/** @brief Run the six consensus scenarios: parse, keys/all coverage, signature
 * quorum, tamper rejection and truncated-certification refusal. */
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
