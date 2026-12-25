/**
 * @file
 * @brief Path selection over the real consensus fixture, repeated until the
 * constraints exercised by the test are shown to hold on every trial.
 * Guards, middles and exits are picked from the captured consensus. Each
 * trial checks the role flags, Running/Valid/Fast flags and /16 separation
 * described below; the test does not claim to cover family membership,
 * bandwidth weighting or exit-port policy.
 * The file-scope consensus is parsed once and 25 trials re-pick against it.
 * See docs/torspec/spec/path-spec/path-selection-constraints.md and
 * docs/torspec/spec/path-spec/detecting-route-manipulation.md#pathbias.
 */
#include "../test.h"
#include "../../sources/tormin/protocol/path-spec/pathsel.h"
#include "../../sources/tormin/protocol/common/util.h"
#include <stdlib.h>
#include <string.h>

static tm_consensus g_cons;
static char *       doc;
static size_t       dlen;

/**
 * @brief Parse the fixture consensus (n over 1000), count the guard and exit
 * pools, then run 25 trials over the three roles.
 * Each successful pick is checked for Running, Valid and Fast; guards also
 * carry Guard, Stable and V2Dir, middles are neither Guard nor Exit, and
 * exits carry Exit. Earlier hops are checked for /16 collisions. The test
 * does not assert BadExit, family, weighting, microdescriptor or port-policy
 * behavior. The /16 check is a network-range separation check, not a proof
 * about AS ownership
 * (docs/torspec/spec/path-spec/detecting-route-manipulation.md#pathbias,
 * ADR-011).
 */
static void
tm_tests_run (void)
{
    int guards = 0, exits = 0;

    /* The selector runs over the consensus captured from the live network, so
     * the parse must retain the relay rows and flags used by selection before
     * the pool checks and path picks mean anything. Normative:
     * https://spec.torproject.org/dir-spec/consensus-formats.html. */
    SCENARIO("the captured live consensus fixture loads and parses into a "
             "usable relay set");
    GIVEN("a consensus fixture in the test directory")
    {
        doc = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &dlen);
        T_CHECK(doc != NULL);
    }
    if (!doc)
        return;
    WHEN("the document is parsed")
    {
        T_CHECK(tm_consensus_parse(&g_cons, doc, dlen) == 0);
    }

    THEN("it holds a usable number of relays") { T_CHECK(g_cons.n > 1000); }

    /* The test counts Guard+Stable+V2Dir+Fast+Running+Valid guards and
     * Exit+Fast exits. The selector additionally requires Running and Valid
     * for every role; empty pools would make the path picks fail. Normative:
     * https://spec.torproject.org/dir-spec/assigning-flags-vote.html. */
    SCENARIO("the live consensus offers guard and exit pools large enough to "
             "build paths from");

    GIVEN("the parsed live consensus from the scenario above")
    {
        /* g_cons holds the relay set; doc keeps the document alive */
    }

    WHEN("every relay is classified by its flags")
    {
        /* NB: in the microdesc flavor there is no p-line in the consensus --
           the exit policy lives in the microdescriptor and is checked by the
           builder, not here */
        for (size_t i = 0; i < g_cons.n; i++)
        {
            if (tm_cons_flag(&g_cons, &g_cons.relays[i], "Guard") &&
                tm_cons_flag(&g_cons, &g_cons.relays[i], "Stable") &&
                tm_cons_flag(&g_cons, &g_cons.relays[i], "V2Dir") &&
                tm_cons_flag(&g_cons, &g_cons.relays[i], "Fast") &&
                tm_cons_flag(&g_cons, &g_cons.relays[i], "Running") &&
                tm_cons_flag(&g_cons, &g_cons.relays[i], "Valid"))
                guards++;
            if (tm_cons_flag(&g_cons, &g_cons.relays[i], "Exit") &&
                tm_cons_flag(&g_cons, &g_cons.relays[i], "Fast"))
                exits++;
        }
    }

    THEN("both pools are large enough to build paths from")
    {
        printf("   guards=%d exits=%d of %zu\n", guards, exits, g_cons.n);
        T_CHECK(guards > 100 && exits > 50);
    }

    /* Guards must hold Guard+Stable+V2Dir, middles be neither Guard nor Exit,
     * exits carry Exit, all on Running+Valid+Fast relays, and no two hops may
     * share a /16. Normative: https://spec.torproject.org/path-spec/path-
     * selection-constraints.html. The /16 assertion is only a network-range
     * collision check; it does not establish AS ownership or prove pathbias
     * resistance (detecting-route-manipulation.md#pathbias). */
    SCENARIO("every guard, middle and exit pick satisfies its role flags and "
             "/16-separation over 25 fresh trials");

    GIVEN("the parsed live consensus from the scenarios above")
    {
        /* g_cons is the relay set tm_path_pick_one draws from */
    }

    WHEN("a guard, a middle and an exit are picked for port 80 in 25 "
         "independent trials, each pick validated as it is made")
    {
        for (int trial = 0; trial < 25; trial++)
        {
            int already[3] = {
                -1, -1,
                -1}; /* one slot per role (0..2) -- role=2 used to overflow */
            for (int role = 0; role < 3; role++)
            {
                int pick = tm_path_pick_one(&g_cons, role, 80, already, role);
                if (pick < 0)
                {
                    T_CHECK(0);
                    break;
                }
                tm_cons_relay * relay = &g_cons.relays[pick];
                T_CHECK(tm_cons_flag(&g_cons, relay, "Running") &&
                        tm_cons_flag(&g_cons, relay, "Valid") &&
                        tm_cons_flag(&g_cons, relay, "Fast"));
                if (role == 0)
                    T_CHECK(tm_cons_flag(&g_cons, relay, "Guard") &&
                            tm_cons_flag(&g_cons, relay, "Stable") &&
                            tm_cons_flag(&g_cons, relay, "V2Dir"));
                if (role == 1)
                    T_CHECK(!tm_cons_flag(&g_cons, relay, "Guard") &&
                            !tm_cons_flag(&g_cons, relay, "Exit"));
                if (role == 2)
                    T_CHECK(tm_cons_flag(&g_cons, relay, "Exit"));
                for (int k = 0; k < role; k++)
                    if (already[k] >= 0)
                        T_CHECK(!tm_same_subnet16(relay,
                                                  &g_cons.relays[already[k]]));
                already[role] = pick;
            }
        }
    }

    THEN("no pick violated a role flag or shared a /16 with an earlier hop, or "
         "the miss was recorded at that pick")
    {
        /* checks run inside the loop so a bad pick cannot poison the /16
         * bookkeeping of later roles in the same trial */
    }
}
T_MAIN()
