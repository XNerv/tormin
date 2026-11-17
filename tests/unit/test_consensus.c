/* test_consensus — consensus and authority key-certificate parsing on the
   captured fixtures (tm_fixture_dir()). */
#include "test.h"
#include "tormin/consensus.h"
#include "tormin/authcerts.h"
#include "tormin/crypto.h"

/* dir-spec/consensus-formats.md */
static void t_parse(void) {
    SCENARIO("the real consensus fixture parses");
    size_t len;
    tm_consensus c;
    char *doc = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &len);
    if (!doc) { printf("   (fixture missing — skipping)\n"); return; }
    WHEN("the document is parsed") {
        T_CHECK(tm_consensus_parse(&c, doc, len) == 0);
    }
    THEN("the preamble fields are read") {
        T_EQINT(c.method, 38);
        T_EQINT(c.n, 9500);
        T_CHECK(c.valid_after < c.valid_until);
        T_CHECK(c.nsig == 8);
    }
    AND("the first relay is BaumiMiddleRelays with digest AARRU4FvZE54rWG9Lt78faKFh6Q") {
        T_EQSTR(c.r[0].nick, "BaumiMiddleRelays");
        tm_buf d; tm_buf_init(&d);
        tm_b64_dec("AARRU4FvZE54rWG9Lt78faKFh6Q", 27, &d);
        T_EQBIN(c.r[0].digest, d.b, 20);
        tm_buf_free(&d);
    }
    AND("Exit and Guard flags exist and most relays carry an ed25519 id") {
        /* flags: there must be some with Exit and some with Guard */
        int nexit = 0, nguard = 0, nm = 0;
        for (size_t i = 0; i < c.n; i++) {
            if (tm_cons_flag(&c, &c.r[i], "Exit")) nexit++;
            if (tm_cons_flag(&c, &c.r[i], "Guard")) nguard++;
            if (c.r[i].mdigest[0]) nm++;
        }
        T_CHECK(nexit > 100); T_CHECK(nguard > 500); T_CHECK(nm > c.n / 2);
    }
    AND("the first relay has a positive bandwidth") {
        /* bandwidth of one relay */
        T_CHECK(c.r[0].bw > 0);
    }
    tm_consensus_free(&c);
    free(doc);
}

/* dir-spec/creating-key-certificates.md */
static void t_authkeys(void) {
    SCENARIO("authority key certificates parse and match their fingerprints");
    size_t len;
    tm_authkeys a;
    char *doc = tm_load_file(tm_fixture_dir(), "keys_all.txt", &len);
    if (!doc) { printf("   (fixture missing — skipping)\n"); return; }
    GIVEN("an empty authority key set") {
        tm_authkeys_init(&a);
    }
    WHEN("the concatenated certificates are parsed") {
        T_CHECK(tm_authkeys_parse(&a, doc, len) == 0);
    }
    THEN("at least one entry per known authority is present") {
        T_CHECK(a.n >= tm_n_authorities);
    }
    AND("every hardcoded v3ident exists and matches its fingerprint") {
        /* all hardcoded v3idents must exist and match their fingerprints */
        for (int i = 0; i < tm_n_authorities; i++)
            T_CHECK(tm_authkeys_find(&a, tm_authorities[i].v3ident) >= 0);
    }
    free(doc);
    tm_authkeys_free(&a);
}

/* dir-spec/consensus-formats.md#section:signature */
static void t_verify(void) {
    SCENARIO("all consensus directory signatures verify (8 of 8)");
    size_t clen, klen;
    tm_consensus c; tm_authkeys a;
    int v;
    char *cons = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &clen);
    char *keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
    if (!cons || !keys) { printf("   (fixtures missing — skipping)\n"); return; }
    WHEN("consensus and certificates are parsed") {
        T_CHECK(tm_consensus_parse(&c, cons, clen) == 0);
        tm_authkeys_init(&a);
        T_CHECK(tm_authkeys_parse(&a, keys, klen) == 0);
    }
    THEN("every embedded signature counts as valid") {
        v = tm_consensus_verify(&c, &a);
        printf("   valid signatures: %d/%d\n", v, c.nsig);
        T_EQINT(v, c.nsig);
    }
    AND("that is a majority of the authorities") {
        T_CHECK(v >= tm_n_authorities / 2 + 1);
    }
    tm_consensus_free(&c);
    tm_authkeys_free(&a);
    free(cons);
    /* NOTE: is keys left leaked on purpose? no: */
    free(keys);
}

static void tm_tests_run(void) { printf("R1\n"); fflush(stdout); t_parse(); printf("R2\n"); fflush(stdout); t_authkeys(); printf("R3\n"); fflush(stdout); t_verify(); printf("R4\n"); fflush(stdout); }
static void tm_tests_run_unused(void) { t_parse(); t_authkeys(); t_verify(); }
T_MAIN()
