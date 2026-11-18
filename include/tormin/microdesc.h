/* tormin — microdescriptors */
#ifndef TORMIN_MICRODESC_H
#define TORMIN_MICRODESC_H
#include <stdint.h>
#include "tormin/util.h"

typedef struct {
    uint8_t ntor_onion[32];    int has_ntor;
    uint8_t ed_pub[32];        int has_ed;
    uint8_t rsa_id_digest[20]; int has_rsa_digest; /* id rsa1024 = SHA1(DER(K_rsa)) */
    tm_port_range *accept; size_t n_accept;
    tm_port_range *reject; size_t n_reject;
    /* raw body kept so the document can be re-digested to verify */
    char *raw; size_t raw_len;
} tm_microdesc;

void tm_microdesc_free(tm_microdesc *md);
int  tm_microdesc_parse(tm_microdesc *md, const char *doc, size_t len);

/* fetches microdescriptors for the given digests (any order; batched
   into URLs of <= TOR_MD_BATCH_MAX digests). out is parallel to digests. */
int  tm_microdesc_fetch(const uint8_t (*digests)[32], int n, tm_microdesc *out, int use_cache);

#endif
