/* tormin — microdescriptors
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md) */
#ifndef TORMIN_MICRODESC_H
#define TORMIN_MICRODESC_H
#include <stdint.h>
#include "../common/util.h"
#include "policy.h"

typedef struct
{
    uint8_t ntor_onion[32];
    int     has_ntor;
    uint8_t ed_pub[32];
    int     has_ed;
    uint8_t rsa_id_digest[20];
    int     has_rsa_digest; /* id rsa1024 = SHA1(DER(K_rsa)) */
    /* full policy engine (document order of p-lines) */
    tm_policy       pol;
    tm_port_range * accept;
    size_t          n_accept;
    tm_port_range * reject;
    size_t          n_reject;
    /* raw body kept so the document can be re-digested to verify */
    char * raw;
    size_t raw_len;
} tm_microdesc;

/* release fields and the raw buffer; md in/out: zeroed on return.
 * md->raw is the document adopted by parse/fetch (ownership: the
 * parse/fetch paths keep no other reference)
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md) */
void tm_microdesc_free (tm_microdesc * md);
/* parse one microdescriptor document into *md; md out: zeroed first,
 * then filled; doc in: document bytes, ADOPTED - md->raw aliases it
 * and md frees it, so callers must pass owned memory (the fetch paths
 * hand in their copies; ADR-008 digest rule). Returns 0
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md) */
int tm_microdesc_parse (tm_microdesc * md, const char * doc, size_t len);

/* fetches microdescriptors for the given digests (any order; batched
   into URLs of <= TOR_MD_BATCH_MAX digests). out is parallel to digests.
   digests in: n rows; n in: element count; out out: array of n
   tm_microdesc, caller-owned (fill or zero, freed per element with
   tm_microdesc_free); use_cache in: 1 consults/fills the on-disk cache
   first. Returns 0 when every slot holds a digest-verified document,
   -1 on a still-missing digest or allocation failure.
   URL form: docs/torspec/spec/dir-spec/general-use-http-urls.md;
   batching: docs/decisions/ADR-008-md-batching.md */
int tm_microdesc_fetch (const uint8_t (*digests)[32], int n, tm_microdesc * out,
                        int use_cache);

#endif
