/* exitprobe — why does the mock exit fail exit_allows? */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../sources/tormin/protocol/dir-spec/consensus.h"
#include "../../sources/tormin/protocol/common/util.h"

int
main (int argc, char ** argv)
{
    size_t n;
    FILE * f = fopen(argc > 2 ? argv[2] : "mock_cons.txt", "rb");
    if (!f)
    {
        printf("sem arquivo\n");
        return 1;
    }
    fseek(f, 0, SEEK_END);
    n = (size_t) ftell(f);
    fseek(f, 0, SEEK_SET);
    char * doc = malloc(n + 1);
    fread(doc, 1, n, f);
    doc[n] = 0;
    fclose(f);
    tm_consensus c;
    if (tm_consensus_parse(&c, doc, n))
    {
        printf("parse fail\n");
        return 1;
    }
    printf("relays=%zu flags=%d\n", c.n, c.n_flags);
    for (size_t i = 0; i < c.n; i++)
    {
        printf("%s addr=%s or=%u naccept=%d nreject=%d Exit=%d Fast=%d Run=%d "
               "Valid=%d allows80=%d\n",
               c.r[i].nick, c.r[i].address, c.r[i].orport, c.r[i].n_accept,
               c.r[i].n_reject, tm_cons_flag(&c, &c.r[i], "Exit"),
               tm_cons_flag(&c, &c.r[i], "Fast"),
               tm_cons_flag(&c, &c.r[i], "Running"),
               tm_cons_flag(&c, &c.r[i], "Valid"), tm_exit_allows(&c.r[i], 80));
    }
    return 0;
}
