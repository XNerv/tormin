/**
 * @file
 * @brief Offline diagnostic for a captured v3 hs-descriptor.
 * Usage: hsdump <file> <onion56[.onion]> [period]. It calls tm_hs_blind() and
 * tm_hs_desc_parse_outer(), then calls tm_hs_desc_check_cert(),
 * tm_hs_desc_verify_sig() and tm_hs_desc_decrypt() only when the outer parse
 * returns 0. It prints each stage result and selected outer-descriptor and
 * introduction-point fields
 * (docs/torspec/spec/rend-spec/hsdesc-outer.md and
 * docs/torspec/spec/rend-spec/hsdesc-encrypt.md).
 * The optional period is a time-period index passed to tm_hs_blind(), not a
 * duration in minutes; it defaults to 20775 and is parsed with strtoull()
 * without validation. Stage return codes are printed rather than asserted.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "../../sources/tormin/protocol/rend-spec/rend_e2e.h"

/**
 * @brief Format the first 32 bytes as lowercase hexadecimal.
 * The result uses one of eight rotating static buffers; later calls can
 * overwrite earlier results. The caller does not own or free the buffer.
 * @param bytes Source bytes (in; at least 32 bytes must be readable).
 * @return Pointer to 64 hexadecimal characters followed by a NUL in a static
 * rotating slot.
 */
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

/**
 * @brief Read a captured descriptor and print the parse-chain results.
 * @param argc Argument count (in; at least 3 is required).
 * @param argv Argument vector (in; file, onion56 and optional period).
 * @return 2 for missing file/onion arguments; 1 for an open/read failure or
 * an onion address that does not decode; 0 after reporting the chain, even
 * when an individual crypto or parse stage returns an error.
 */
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
