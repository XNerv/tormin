/* tormin — microdescritores */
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
    /* corpo bruto p/ digester se quiser conferir */
    char *raw; size_t raw_len;
} tm_microdesc;

void tm_microdesc_free(tm_microdesc *md);
int  tm_microdesc_parse(tm_microdesc *md, const char *doc, size_t len);

/* baixa microdescritores p/ os digestos dados (ordem qualquer; agrupa em
   URLs de <=100 dig). out_array paralela a digests (has_ntor etc). */
int  tm_microdesc_fetch(const uint8_t (*digests)[32], int n, tm_microdesc *out, int use_cache);

#endif
