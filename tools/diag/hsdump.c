/**
 * @file
 * @brief Offline forensic: run the descriptor parse chain over a captured
 * hs-descriptor.
 * Usage: hsdump <file> <onion56[.onion]> [period]. Links the tormin library
 * and drives the chain the client itself runs (rend_client.c:2213-2232) -
 * blind, parse_outer,
 * check_cert, verify_sig, decrypt (line 50-69) - printing each stage rc and
 * the fields the spec defines; see
 * docs/torspec/spec/rend-spec/hsdesc-outer.md:8-57 and
 * docs/torspec/spec/rend-spec/keyblinding-scheme.md:59-91.
 * The period falls back to 20775 when argv[3] is absent (line 49); nothing
 * is asserted here, the reader is the operator. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "../../sources/tormin/protocol/rend-spec/rend_e2e.h"

/** @brief Lowercase hex of the first 32 bytes, in one of eight rotating
 * slots. */
static const char *
to_hex (const uint8_t * bytes)
{
    static char hex_lines[8][68];
    static int  slot;
    char *      line = hex_lines[slot++ & 7];
    for (int i = 0; i < 32; i++)
        snprintf(line + 2 * i, 3, "%02x", (unsigned) bytes[i]);
    return line;
}

/** @brief Read a captured descriptor, run each parse stage, print its rc and
 * fields.
 * Exits 2 when file and onion are not both given, 1 when the file cannot be
 * read or the onion56 does not decode, 0 once the chain was reported. */
int
main (int argc, char ** argv)
{
    if (argc < 3)
    {
        fprintf(stderr, "usage: hsdump file onion [period]\n");
        return 2;
    }
    FILE * fp = fopen(argv[1], "rb");
    if (!fp)
    {
        perror("open");
        return 1;
    }
    fseek(fp, 0, SEEK_END);
    long n = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char * doc = malloc((size_t) n + 1);
    if (fread(doc, 1, (size_t) n, fp) != (size_t) n)
        return 1;
    fclose(fp);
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
            int rc_dec = tm_hs_desc_decrypt(&desc, blinded, subcred, &svc);
            printf("decrypt rc=%d n_intro=%d n_ports=%d\n", rc_dec, svc.n_intro,
                   svc.n_ports);
            for (int i = 0; i < svc.n_intro && i < 4; i++)
            {
                char   hexb[140];
                size_t offset = 0;
                for (int j = 0; j < 32 && svc.intro[i].has_ed; j++)
                    offset +=
                        (size_t) snprintf(hexb + offset, sizeof hexb - offset,
                                          "%02x", svc.intro[i].ed[j]);
                printf("   keys enc=%s\n        auth=%s\n        onion=%s\n",
                       to_hex(svc.intro[i].enc_key),
                       to_hex(svc.intro[i].auth_key),
                       to_hex(svc.intro[i].onion_key));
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
