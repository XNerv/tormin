/**
 * @file
 * @brief Path selection over the real consensus fixture, repeated until the
 * constraints are shown to hold rather than to have held once.
 * Guards, middles and exits are picked from the captured consensus and every
 * role, flag and /16-spacing rule of
 * docs/torspec/spec/path-spec/path-selection-constraints.md is asserted on each
 * trial. A caller must know first that one successful path proves nothing: the
 * file-scope consensus is parsed once and 25 trials re-pick against it. */
#include "../test.h"
#include "../../sources/tormin/protocol/path-spec/pathsel.h"
#include "../../sources/tormin/protocol/common/util.h"
#include <stdlib.h>
#include <string.h>

static tm_consensus g_cons;
static char *       doc;
static size_t       dlen;

/** @brief Parse the fixture consensus (n over 1000), require the guard and exit
 * pools to be large enough to choose from, then run 25 trials over the three
 * roles and assert each path is usable: the guard carries Guard, Stable and
 * V2Dir, the middle is neither Guard nor Exit, the exit carries Exit, all three
 * are Running, Valid and Fast, and no two hops share a /16.
 * The /16 rule is the one that stops an exit from correlating a guard and a
 * middle in one hosting subnet
 * (docs/torspec/spec/path-spec/detecting-route-manipulation.md#pathbias,
 * ADR-011). */
static void
tm_tests_run (void)
{
    int guards = 0, exits = 0;

    /* The selector runs over the consensus captured from the live network, so
     * the parse must yield a usable relay set before any path claim means
     * anything. Normative: https://spec.torproject.org/dir-spec/consensus-
     * formats.html: a missed line type makes relays vanish from selection
     * and silently thins every pool. */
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

    /* A live consensus must carry a usable Guard pool (Guard+Stable+V2Dir+
     * Fast+Running+Valid) and Exit pool (Exit+Fast) - the raw input of path
     * selection. Normative: https://spec.torproject.org/dir-spec/assigning-
     * flags-vote.html: empty pools mean no circuit can ever be built from
     * real data. */
    SCENARIO("the live consensus offers guard and exit pools large enough to "
             "build paths from");

    GIVEN("the parsed live consensus from the scenario above")
    {
        /* C holds the relay set; doc keeps it alive */
    }

    WHEN("every relay is classified by its flags")
    {
        /* NB: in the microdesc flavor there is no p-line in the consensus —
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
     * selection-constraints.html + detecting-route-manipulation.md#pathbias:
     * same-/16 hops collapse to one observable AS - the pathbias failure. */
    SCENARIO("every guard, middle and exit pick satisfies its role flags and "
             "/16-separation over 25 fresh trials");

    GIVEN("the parsed live consensus from the scenarios above")
    {
        /* C is the relay set tm_path_pick_one draws from */
    }

    WHEN("a guard, a middle and an exit are picked for port 80 in 25 "
         "independent trials, each pick validated as it is made")
    {
        for (int trial = 0; trial < 25; trial++)
        {
            int already[3] = {
                -1, -1,
                -1}; /* one slot per role (0..2) — role=2 used to overflow */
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
