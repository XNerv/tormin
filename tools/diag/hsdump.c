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
hx (const uint8_t * bytes)
{
    static char buf[8][68];
    static int  slot;
    char *      line = buf[slot++ & 7];
    for (int i = 0; i < 32; i++)
        snprintf(line + 2 * i, 3, "%02x", (unsigned) bytes[i]);
    return line;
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
    tm_hs_desc desc;
    memset(&desc, 0, sizeof desc);
    int rc = tm_hs_desc_parse_outer((const uint8_t *) doc, (size_t) n, &desc);
    printf("parse_outer rc=%d version=%llu lifetime=%llu rev=%llu "
           "super_len=%zu has_bl=%d "
           "has_sign=%d\n",
           rc, (unsigned long long) desc.version,
           (unsigned long long) desc.lifetime_minutes,
           (unsigned long long) desc.revision_counter, desc.superenc_len,
           desc.has_cert_blinded, desc.has_signing_pub);
    if (rc == 0)
    {
        printf("check_cert rc=%d\n", tm_hs_desc_check_cert(&desc, blinded));
        printf("verify_sig rc=%d\n", tm_hs_desc_verify_sig(&desc));
        {
            tm_hs_service svc;
            memset(&svc, 0, sizeof svc);
            int rd = tm_hs_desc_decrypt(&desc, blinded, subcred, &svc);
            printf("decrypt rc=%d n_intro=%d n_ports=%d\n", rd, svc.n_intro,
                   svc.n_ports);
            for (int i = 0; i < svc.n_intro && i < 4; i++)
            {
                char   hexb[140];
                size_t o2 = 0;
                for (int j = 0; j < 32 && svc.intro[i].has_ed; j++)
                    o2 += (size_t) snprintf(hexb + o2, sizeof hexb - o2, "%02x",
                                            svc.intro[i].ed[j]);
                printf("   keys enc=%s\n        auth=%s\n        onion=%s\n",
                       hx(svc.intro[i].enc_key), hx(svc.intro[i].auth_key),
                       hx(svc.intro[i].onion_key));
                printf("intro[%d] ed=%s linklen=%zu ipv4=%d:%d\n", i,
                       svc.intro[i].has_ed ? hexb : "-", svc.intro[i].link_len,
                       (int) svc.intro[i].has_ipv4,
                       (int) svc.intro[i].ipv4_port);
            }
            for (size_t i = 0; i < svc.n_ports && i < 6; i++)
                printf("port %u-%u\n", (unsigned) svc.ports[i].lo,
                       (unsigned) svc.ports[i].hi);
            tm_hs_service_free(&svc);
        }
    }
    tm_hs_desc_free(&desc);
    free(doc);
    return 0;
}
