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

/* cold-start: load authority key certificates from the on-disk cache,
 * unioning every cached /tor/keys/all view (ADR-005). boot in/out:
 * zeroed handle, keys filled. Returns 0 when a majority of authority
 * keys is ready, -1 otherwise. Override for integration tests (mock
 * dir on localhost) — see dirhttp.h: keys come from tm_authkeys_fetch
 * against the overrides instead of cache + authorities
 * (keys via fetch (or override)).
 * docs/torspec/spec/dir-spec/client-operation.md */
int tm_boot_init (tm_bootstrap * boot);
/* fetch or refresh the consensus, verified against the authority keys;
 * boot in/out: keys must be loaded (tm_boot_init), doc/cons are
 * refilled and owned by boot on success; timeout_ms in: whole-fetch
 * budget (default 240000 when <= 0); sigs_ok out: optional (NULL ok),
 * receives the number of signatures that verified (the majority gate,
 * more than half of known authorities, is applied here, ADR-005/010).
 * Returns 0 on success (in-window consensus with majority signatures),
 * -1 on fetch, parse, window or quorum failure. (live consensus:
 * docs/torspec/spec/dir-spec/client-operation.md) */
int tm_boot_load_consensus (tm_bootstrap * boot, int timeout_ms, int * sigs_ok);
/* fetch microdescriptors for the given relay indices (parallel arrays);
 * boot in: loaded consensus; idx in: relay indices into boot->cons.relays,
 * n entries; n in: element count; out out: array of n tm_microdesc,
 * caller-owned, release each with tm_microdesc_free. Returns 0 on
 * success, -1 on allocation or fetch failure */
int tm_boot_fetch_mds (tm_bootstrap * boot, const int * idx, int n,
                       tm_microdesc * out);
/* one microdescriptor by relay index; cons in: loaded consensus;
 * idx in: index into cons->relays; out out: filled microdescriptor,
 * caller-owned. Returns 0 on success, -1 on fetch failure */
int tm_boot_fetch_one_md (tm_consensus * cons, int idx, tm_microdesc * out);
/* release all owned storage; boot out: zeroed, unusable until re-init */
void tm_boot_free (tm_bootstrap * boot);

#include "cache.h" /* on-disk directory-document cache */

#endif
