/* test_pathsel — seleção de caminho sobre consensus real (fixtures) */
#include "test.h"
#include "tormin/pathsel.h"
#include "tormin/util.h"
#include <stdlib.h>
#include <string.h>

static tm_consensus C;
static char *doc;
static size_t dlen;

static void tm_tests_run(void) {
    T_CASE("carrega consenso real");
    doc = tm_load_file(tm_fixture_dir(), "consensus_live.txt", &dlen);
    T_CHECK(doc != NULL);
    if (!doc) return;
    T_CHECK(tm_consensus_parse(&C, doc, dlen) == 0);
    T_CHECK(C.n > 1000);

    T_CASE("população de guards/exits no consenso real");
    int guards = 0, exits = 0;
    for (size_t i = 0; i < C.n; i++) {
        if (tm_cons_flag(&C, &C.r[i], "Guard") && tm_cons_flag(&C, &C.r[i], "Stable")
            && tm_cons_flag(&C, &C.r[i], "V2Dir") && tm_cons_flag(&C, &C.r[i], "Fast")
            && tm_cons_flag(&C, &C.r[i], "Running") && tm_cons_flag(&C, &C.r[i], "Valid")) guards++;
        if (tm_cons_flag(&C, &C.r[i], "Exit") && tm_cons_flag(&C, &C.r[i], "Fast")) exits++;
    }
    /* NB: no flavor microdesc não há linha p no consenso — a política vive no
       microdescritor e é checada no builder, não aqui */
    printf("   guards=%d exits=%d de %zu\n", guards, exits, C.n);
    T_CHECK(guards > 100 && exits > 50);

    T_CASE("pick respeita papéis, flags e colisão de /16 (25 trilhas)");
    for (int trial = 0; trial < 25; trial++) {
        int already[3] = {-1, -1, -1};   /* um slot por papel (0..2) — antes overflowava em role=2 */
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
T_MAIN()
