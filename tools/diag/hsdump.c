/* hsdump - offline forensic: run the outer parse chain against a captured
 * descriptor. Usage: hsdump <file> <onion56[.onion]> [period]
 * Links the tormin library; prints each stage rc and the fields the spec
 * defines. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "../../sources/tormin/protocol/rend-spec/rend_e2e.h"

static const char *
hx (const uint8_t * k)
{
    static char buf[8][68];
    static int  slot;
    char *      b = buf[slot++ & 7];
    for (int y = 0; y < 32; y++)
        snprintf(b + 2 * y, 3, "%02x", (unsigned) k[y]);
    return b;
}
int
main (int argc, char ** argv)
{
    if (argc < 3)
    {
        fprintf(stderr, "usage: hsdump file onion [period]\n");
        return 2;
    }
    FILE * f = fopen(argv[1], "rb");
    if (!f)
    {
        perror("open");
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char * doc = malloc((size_t) n + 1);
    if (fread(doc, 1, (size_t) n, f) != (size_t) n)
        return 1;
    fclose(f);
    uint8_t pk[32];
    if (tm_hs32_decode(argv[2], pk))
    {
        printf("decode FAILED\n");
        return 1;
    }
    uint8_t  blinded[32], subcred[32];
    uint64_t period = argc > 3 ? strtoull(argv[3], NULL, 10) : 20775;
    int      rcb    = tm_hs_blind(pk, period, blinded, subcred);
    printf("blind rc=%d\n", rcb);
    tm_hs_desc d;
    memset(&d, 0, sizeof d);
    int rc = tm_hs_desc_parse_outer((const uint8_t *) doc, (size_t) n, &d);
    printf("parse_outer rc=%d version=%llu lifetime=%llu rev=%llu "
           "super_len=%zu has_bl=%d "
           "has_sign=%d\n",
           rc, (unsigned long long) d.version,
           (unsigned long long) d.lifetime_minutes,
           (unsigned long long) d.revision_counter, d.superenc_len,
           d.has_cert_blinded, d.has_signing_pub);
    if (rc == 0)
    {
        printf("check_cert rc=%d\n", tm_hs_desc_check_cert(&d, blinded));
        printf("verify_sig rc=%d\n", tm_hs_desc_verify_sig(&d));
        {
            tm_hs_service svc;
            memset(&svc, 0, sizeof svc);
            int rd = tm_hs_desc_decrypt(&d, blinded, subcred, &svc);
            printf("decrypt rc=%d n_intro=%d n_ports=%d\n", rd, svc.n_intro,
                   svc.n_ports);
            for (int q = 0; q < svc.n_intro && q < 4; q++)
            {
                char   hexb[140];
                size_t o2 = 0;
                for (int y = 0; y < 32 && svc.intro[q].has_ed; y++)
                    o2 += (size_t) snprintf(hexb + o2, sizeof hexb - o2, "%02x",
                                            svc.intro[q].ed[y]);
                printf("   keys enc=%s\n        auth=%s\n        onion=%s\n",
                       hx(svc.intro[q].enc_key), hx(svc.intro[q].auth_key),
                       hx(svc.intro[q].onion_key));
                printf("intro[%d] ed=%s linklen=%zu ipv4=%d:%d\n", q,
                       svc.intro[q].has_ed ? hexb : "-", svc.intro[q].link_len,
                       (int) svc.intro[q].has_ipv4,
                       (int) svc.intro[q].ipv4_port);
            }
            for (size_t q = 0; q < svc.n_ports && q < 6; q++)
                printf("port %u-%u\n", (unsigned) svc.ports[q].lo,
                       (unsigned) svc.ports[q].hi);
            tm_hs_service_free(&svc);
        }
    }
    tm_hs_desc_free(&d);
    free(doc);
    return 0;
}
