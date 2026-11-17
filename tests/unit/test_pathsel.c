/* test_pathsel — path selection over the real consensus (fixtures). */
#include "test.h"
#include "tormin/pathsel.h"
#include "tormin/util.h"
#include <stdlib.h>
#include <string.h>

static tm_consensus C;
static char *doc;
static size_t dlen;

static void tm_tests_run(void) {
    int guards = 0, exits = 0;

    /* dir-spec/consensus-formats.md */
    SCENARIO("the real consensus fixture loads");
    GIVEN("a consensus fixture in the test directory") {
        doc = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &dlen);
        T_CHECK(doc != NULL);
    }
    if (!doc) return;
    WHEN("the document is parsed") {
        T_CHECK(tm_consensus_parse(&C, doc, dlen) == 0);
    }
    THEN("it holds a usable number of relays") {
        T_CHECK(C.n > 1000);
    }

    /* dir-spec/assigning-flags-vote.md */
    SCENARIO("guards and exits exist in the real consensus");
    WHEN("every relay is classified by its flags") {
        /* NB: in the microdesc flavor there is no p-line in the consensus —
           the exit policy lives in the microdescriptor and is checked by the
           builder, not here */
        for (size_t i = 0; i < C.n; i++) {
            if (tm_cons_flag(&C, &C.r[i], "Guard") && tm_cons_flag(&C, &C.r[i], "Stable")
                && tm_cons_flag(&C, &C.r[i], "V2Dir") && tm_cons_flag(&C, &C.r[i], "Fast")
                && tm_cons_flag(&C, &C.r[i], "Running") && tm_cons_flag(&C, &C.r[i], "Valid")) guards++;
            if (tm_cons_flag(&C, &C.r[i], "Exit") && tm_cons_flag(&C, &C.r[i], "Fast")) exits++;
        }
    }
    THEN("both pools are large enough to build paths from") {
        printf("   guards=%d exits=%d of %zu\n", guards, exits, C.n);
        T_CHECK(guards > 100 && exits > 50);
    }

    /* path-spec/path-selection-constraints.md; path-spec/detecting-route-manipulation.md#pathbias */
    SCENARIO("path pick respects roles, flags and /16 separation (25 trials)");
    WHEN("a guard, a middle and an exit are picked for port 80, 25 times over") {
        for (int trial = 0; trial < 25; trial++) {
            int already[3] = {-1, -1, -1};   /* one slot per role (0..2) — role=2 used to overflow */
            for (int role = 0; role < 3; role++) {
                int pick = tm_path_pick_one(&C, role, 80, already, role);
                if (pick < 0) { T_CHECK(0); break; }
                tm_cons_relay *r = &C.r[pick];
                T_CHECK(tm_cons_flag(&C, r, "Running") && tm_cons_flag(&C, r, "Valid")
                        && tm_cons_flag(&C, r, "Fast"));
                if (role == 0)
                    T_CHECK(tm_cons_flag(&C, r, "Guard") && tm_cons_flag(&C, r, "Stable")
                            && tm_cons_flag(&C, r, "V2Dir"));
                if (role == 1)
                    T_CHECK(!tm_cons_flag(&C, r, "Guard") && !tm_cons_flag(&C, r, "Exit"));
                if (role == 2)
                    T_CHECK(tm_cons_flag(&C, r, "Exit"));
                for (int k = 0; k < role; k++)
                    if (already[k] >= 0)
                        T_CHECK(!tm_same_subnet16(r, &C.r[already[k]]));
                already[role] = pick;
            }
        }
    }
}
T_MAIN()
