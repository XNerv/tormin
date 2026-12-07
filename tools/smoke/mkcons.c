/* mkcons — generates the synthetic documents for inspection */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../tests/support/mocknet_backend.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/util.h"

int
main (void)
{
    static mocknet_material mm;
    mocknet_build_material(&mm, 3);
    char     mds[3][2048];
    size_t   mdl[3];
    uint8_t  mdd[3][32];
    uint16_t ports[3] = {9101, 9102, 9103};
    for (int i = 0; i < 3; i++)
    {
        mm.r[i].orport = ports[i];
        mdl[i] = mocknet_microdesc(&mm.r[i], mds[i], sizeof mds[i], mdd[i]);
    }
    size_t cl, kl;
    char * cons = mocknet_consensus(&mm, mdl, mdd, ports, &cl);
    char * keys = mocknet_keys_all(&mm, &kl);
    FILE * f    = fopen("mock_cons.txt", "wb");
    fwrite(cons, 1, cl, f);
    fclose(f);
    f = fopen("mock_keys.txt", "wb");
    fwrite(keys, 1, kl, f);
    fclose(f);
    for (int i = 0; i < 3; i++)
    {
        char nm[32];
        snprintf(nm, sizeof nm, "mock_md%d.txt", i);
        f = fopen(nm, "wb");
        fwrite(mds[i], 1, mdl[i], f);
        fclose(f);
    }
    printf("cons=%zu keys=%zu ok\n", cl, kl);
    return 0;
}
