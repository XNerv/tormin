#include "test.h"
#include "tormin/consensus.h"
#include "tormin/authcerts.h"
#include "tormin/crypto.h"

static void t_parse(void) {
    T_CASE("consensus real (fixture): parse");
    size_t len;
    char *doc = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &len);
    if (!doc) { printf("   (fixture ausente — pulando)\n"); return; }
    tm_consensus c;
    T_CHECK(tm_consensus_parse(&c, doc, len) == 0);
    T_EQINT(c.method, 38);
    T_EQINT(c.n, 9500);
    T_CHECK(c.valid_after < c.valid_until);
    T_CHECK(c.nsig == 8);
    /* primeiro relay: BaumiMiddleRelays digest AARRU4FvZE54rWG9Lt78faKFh6Q */
    T_EQSTR(c.r[0].nick, "BaumiMiddleRelays");
    tm_buf d; tm_buf_init(&d);
    tm_b64_dec("AARRU4FvZE54rWG9Lt78faKFh6Q", 27, &d);
    T_EQBIN(c.r[0].digest, d.b, 20);
    tm_buf_free(&d);
    /* flags: existe algum com Exit e algum com Guard */
    int nexit = 0, nguard = 0, nm = 0;
    for (size_t i = 0; i < c.n; i++) {
        if (tm_cons_flag(&c, &c.r[i], "Exit")) nexit++;
        if (tm_cons_flag(&c, &c.r[i], "Guard")) nguard++;
        if (c.r[i].mdigest[0]) nm++;
    }
    T_CHECK(nexit > 100); T_CHECK(nguard > 500); T_CHECK(nm > c.n / 2);
    /* bw de algum */
    T_CHECK(c.r[0].bw > 0);
    tm_consensus_free(&c);
    free(doc);
}

static void t_authkeys(void) {
    T_CASE("key certificates das authorities: parse + validação");
    size_t len;
    char *doc = tm_load_file(tm_fixture_dir(), "keys_all.txt", &len);
    if (!doc) { printf("   (fixture ausente — pulando)\n"); return; }
    tm_authkeys a; tm_authkeys_init(&a);
    T_CHECK(tm_authkeys_parse(&a, doc, len) == 0);
    T_CHECK(a.n >= tm_n_authorities);
    /* todas as v3idents hardcoded devem existir e bater com fingerprint */
    for (int i = 0; i < tm_n_authorities; i++)
        T_CHECK(tm_authkeys_find(&a, tm_authorities[i].v3ident) >= 0);
    free(doc);
    tm_authkeys_free(&a);
}

static void t_verify(void) {
    T_CASE("consensus: assinaturas RSA sha256 válidas == 8");
    size_t clen, klen;
    char *cons = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &clen);
    char *keys = tm_load_file(tm_fixture_dir(), "keys_all.txt", &klen);
    if (!cons || !keys) { printf("   (fixtures ausentes — pulando)\n"); return; }
    tm_consensus c;
    T_CHECK(tm_consensus_parse(&c, cons, clen) == 0);
    tm_authkeys a; tm_authkeys_init(&a);
    T_CHECK(tm_authkeys_parse(&a, keys, klen) == 0);
    int v = tm_consensus_verify(&c, &a);
    printf("   assinaturas válidas: %d/%d\n", v, c.nsig);
    T_EQINT(v, c.nsig);
    T_CHECK(v >= tm_n_authorities / 2 + 1);
    tm_consensus_free(&c);
    tm_authkeys_free(&a);
    free(cons);
    /* NOTA: keys fica vazado de propósito? não: */
    free(keys);
}

static void tm_tests_run(void) { printf("R1\n"); fflush(stdout); t_parse(); printf("R2\n"); fflush(stdout); t_authkeys(); printf("R3\n"); fflush(stdout); t_verify(); printf("R4\n"); fflush(stdout); }
static void tm_tests_run_unused(void) { t_parse(); t_authkeys(); t_verify(); }
T_MAIN()
