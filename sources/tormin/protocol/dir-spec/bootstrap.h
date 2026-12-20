/**
 * @file
 * @brief Bootstrap handle: authority keys, live consensus, microdesc fetch -
 * the cold-start surface.
 *
 * One handle (tm_bootstrap) carries the whole cold-start state and the call
 * order is fixed:
 * tm_boot_init loads or fetches the authority keys (ADR-005);
 * tm_boot_load_consensus needs those keys to
 * gate a document on the validity window
 * (docs/torspec/spec/dir-spec/client-operation.md) and the
 * signature majority (docs/torspec/spec/dir-spec/computing-consensus.md); only
 * then may tm_boot_fetch_mds
 * pull microdescriptors. Documents are read from the on-disk cache when
 * present;
 * tm_dir_set_overrides redirects and uncaches everything for tests. */
#ifndef TORMIN_BOOTSTRAP_H
#define TORMIN_BOOTSTRAP_H
#include "consensus.h"
#include "authcerts.h"
#include "microdesc.h"

/** @brief Caller-owned cold-start state: signed consensus text, its parsed
 * table, authority keys. */
typedef struct
{
    /** @brief Signed consensus text; the signature quorum is verified over
     * this buffer (NUL-terminated). */
    char * doc; /* consensus text (signed over this buffer) */
    size_t doc_len /**< Byte length of doc, written whenever doc is. */;
    /** @brief Parsed relay table of the accepted consensus (owned by boot). */
    tm_consensus cons;
    /** @brief Authority keys the signature quorum counts (cache union or
     * fetch). */
    tm_authkeys keys;
    /** @brief 1 once a consensus passed both the validity window and the
     * signature-quorum gate. */
    int loaded;
} tm_bootstrap;

/** @brief Fill the authority-key set: union every cached /tor/keys/all view,
 * fetch when the cache lacks a majority.
 * @param boot Cold-start state (in/out; zeroed first; keys filled;
 *             caller-owned).
 * @return 0 when more than half the known authority keys are ready (cached
 * majority, or the fetch reached one); -1 when neither path does. With
 * directory overrides installed, only the fetch path runs. */
int tm_boot_init (tm_bootstrap * boot);
/** @brief Keep the cached consensus while live, else fetch, cache and gate a
 * fresh one on window and signature majority.
 * @param boot Cold-start state (in/out; keys must be loaded; doc and cons
 *             refilled and owned by boot on success).
 * @param timeout_ms Whole-fetch budget (in; milliseconds; 240000 when 0 or
 *                   less).
 * @param sigs_ok Verified-signature count (out; may be NULL; the majority gate
 *                itself is applied here, ADR-005).
 * @return 0 when a window-valid consensus carries signatures from more than
 * half the known authorities (sets loaded); -1 on fetch, parse, window or
 * quorum failure. */
int tm_boot_load_consensus (tm_bootstrap * boot, int timeout_ms, int * sigs_ok);
/** @brief Fetch the microdescriptors of selected consensus relays, batching
 * their digests into /tor/micro/d/ URLs.
 * @param boot Cold-start state (in; loaded consensus; relay mdigest rows feed
 *             the batch).
 * @param idx Relay indices (in; each indexes boot->cons.relays; n entries).
 * @param n Element count (in; idx and out are parallel arrays of n).
 * @param out Microdescriptor array (out; n slots, caller-owned; release each
 *            with tm_microdesc_free).
 * @return 0 when every slot holds a digest-verified document; -1 on
 * digest-table allocation failure, empty selection, or fetch failure (the
 * cache is bypassed while overrides are installed). */
int tm_boot_fetch_mds (tm_bootstrap * boot, const int * idx, int n,
                       tm_microdesc * out);
/** @brief Fetch one relay microdescriptor by consensus row index.
 * @param cons Consensus (in; rows indexed by idx).
 * @param idx Row index (in) into cons->relays whose mdigest is wanted.
 * @param out Microdescriptor (out; filled on success, caller-owned; release
 *            with tm_microdesc_free).
 * @return 0 when out holds the digest-verified document; -1 on fetch failure
 * (cache bypassed while overrides are installed). */
int tm_boot_fetch_one_md (tm_consensus * cons, int idx, tm_microdesc * out);
/** @brief Release every owned document and table, leaving the handle
 * re-initializable.
 * @param boot Cold-start state (out; zeroed, unusable until tm_boot_init
 *             runs again). */
void tm_boot_free (tm_bootstrap * boot);

#include "cache.h" /* on-disk directory-document cache */

#endif
