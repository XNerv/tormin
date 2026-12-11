/* tormin — directory bootstrap (authorities, consensus, microdescs) */
#ifndef TORMIN_BOOTSTRAP_H
#define TORMIN_BOOTSTRAP_H
#include "consensus.h"
#include "authcerts.h"
#include "microdesc.h"

typedef struct
{
    char *       doc; /* consensus text (signed over this buffer) */
    size_t       doc_len;
    tm_consensus cons;
    tm_authkeys  keys;
    int          loaded;
} tm_bootstrap;

/* override for integration tests (mock dir on localhost) — see dirhttp.h */
int tm_boot_init (tm_bootstrap * b); /* keys via fetch (or override) */
/* fetch or refresh the consensus, verified against the authority keys */
int tm_boot_load_consensus (tm_bootstrap * b, int timeout_ms, int * sigs_ok);
/* fetch microdescriptors for the given relay indices (parallel arrays) */
int tm_boot_fetch_mds (tm_bootstrap * b, const int * idx, int n,
                       tm_microdesc * out);
/* one microdescriptor by relay index */
int tm_boot_fetch_one_md (tm_consensus * cons, int idx, tm_microdesc * out);
/* release all owned storage */
void tm_boot_free (tm_bootstrap * b);

#include "cache.h" /* on-disk directory-document cache */

#endif
