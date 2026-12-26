/**
 * @file
 * @brief Bootstrap handle: authority keys, live consensus, microdesc fetch -
 * the cold-start surface.
 *
 * Terminology: microdesc (microdescriptor) and ADR (architecture decision
 * record) are used below.
 *
 * One handle (tm_bootstrap) carries the whole cold-start state and the call
 * order is fixed:
 * tm_boot_init loads or fetches the authority keys
 * (docs/decisions/ADR-005-keys-all-union.md). tm_boot_load_consensus then
 * gates a document on its validity window and a signature-row majority. Only
 * then may tm_boot_fetch_mds pull microdescriptors. Documents are read from
 * the document cache when present; tm_dir_set_overrides() redirects fetches
 * and disables cache use for tests.
 * @par Spec
 * - docs/torspec/spec/dir-spec/client-operation.md#download-ns: bootstrap
 *   fetch order.
 * - docs/torspec/spec/dir-spec/computing-consensus.md: signature majority.
 */
#ifndef TORMIN_BOOTSTRAP_H
#define TORMIN_BOOTSTRAP_H
#include "consensus.h"
#include "authcerts.h"
#include "microdesc.h"
#include "cache.h"

/**
 * @brief Caller-owned cold-start state: signed consensus text, its parsed
 * table, authority keys.
 */
typedef struct
{
    /**
     * @brief Consensus document bytes owned by boot once assigned.
     *
     * The parsed consensus borrows this buffer for signature verification.
     * While boot->doc is non-NULL, boot owns it and tm_boot_free releases it;
     * rejected cached documents are freed and cleared before a network fetch.
     */
    char * doc;

    /**
     * @brief Byte length of doc, maintained with doc on the load paths.
     */
    size_t doc_len;

    /**
     * @brief Parsed consensus state owned by boot; its document pointer
     * borrows doc.
     */
    tm_consensus cons;

    /**
     * @brief Authority keys used for signature verification; owned by boot.
     */
    tm_authkeys keys;

    /**
     * @brief Set to 1 after a successful consensus load; zeroed by init/free.
     *
     * Later failed loads do not clear this flag.
     */
    int loaded;
} tm_bootstrap;

/**
 * @brief Fill the authority-key set: union every successfully parsed cached
 * /tor/keys/all view, fetch when the cache lacks a majority.
 * @param boot Cold-start state (in/out; zeroed at entry without releasing
 *             prior allocations; keys filled; caller-owned).
 * @return 0 when cached keys already form a majority, or when
 *         tm_authkeys_fetch returns 0; -1 otherwise. With directory overrides
 *         installed, only the fetch path runs and its single-valid-key rule
 *         applies instead of the cached-majority path.
 * @note If the cache lacks a majority, tm_authkeys_fetch() rebuilds the set
 *       from the directory and discards the partial cached union first.
 */
int tm_boot_init (tm_bootstrap * boot);

/**
 * @brief Try a cached consensus, or fetch and cache a fresh one, then gate on
 * the validity window and signature-row majority.
 * @param boot Cold-start state (in/out; keys must be initialized and loaded
 *             for meaningful verification; on success doc and the cons
 *             allocations are owned by boot).
 * @param timeout_ms Requested network-fetch budget (in; milliseconds; 240000
 *                   when 0 or less; unused for a cache hit and for override
 *                   requests).
 * @param sigs_ok Verified signature-row count (out; may be NULL; written after
 *                the verification attempt, including -1 when no signed prefix
 *                exists; untouched on earlier fetch, parse or window failures).
 * @return 0 when the parsed consensus satisfies valid_after <= now <
 *         valid_until and the verified-row count is a strict majority of the
 *         known key count (capped at tm_n_authorities, with zero treated as
 *         one); sets loaded. -1 on fetch, parse, window or quorum failure.
 *         The count is per signature row, not per distinct authority.
 * @note In production, a cached consensus is considered only when its length
 *       exceeds 10000 bytes. A freshly fetched document is cached before
 *       parsing and validation; cache failures do not affect the fetch result,
 *       and overrides bypass the cache. A cached window-valid document is not
 *       replaced after a later signature-quorum failure.
 */
int tm_boot_load_consensus (tm_bootstrap * boot, int timeout_ms, int * sigs_ok);

/**
 * @brief Fetch the microdescriptors of selected consensus relays, batching
 * their digests into /tor/micro/d/ URLs.
 * @param boot Cold-start state (in; must contain a parsed consensus; loaded
 *             state and relay indices are not validated here).
 * @param idx Relay indices (in; n valid indices into boot->cons.relays; no
 *            bounds check is performed).
 * @param n Element count (in; idx and out are parallel arrays of n entries;
 *          zero or a negative value returns -1).
 * @param out Microdescriptor array (out; n writable slots, caller-owned;
 *            release each with tm_microdesc_free. On the fetch path, out is
 *            zeroed without releasing prior allocations; scratch-allocation
 *            failure and an empty selection leave it untouched).
 * @return 0 when every slot holds a digest-verified document; -1 on scratch
 *         digest-table allocation failure, an empty selection, or fetch
 *         failure. A failed fetch can leave some slots filled. The cache is
 *         bypassed while overrides are installed.
 */
int tm_boot_fetch_mds (tm_bootstrap * boot, const int * idx, int n,
                       tm_microdesc * out);

/**
 * @brief Fetch one relay microdescriptor by consensus row index.
 * @param cons Parsed consensus (in; idx must be a valid row index; no bounds
 *             check is performed).
 * @param idx Row index (in) into cons->relays whose mdigest is wanted.
 * @param out Microdescriptor (out; one writable slot, zeroed at entry without
 *            releasing prior allocations; caller-owned; release with
 *            tm_microdesc_free).
 * @return 0 when out holds the digest-verified document; -1 on fetch failure
 *         (the cache is bypassed while overrides are installed).
 */
int tm_boot_fetch_one_md (tm_consensus * cons, int idx, tm_microdesc * out);

/**
 * @brief Release the handle's consensus, authority keys and document, then
 * zero the handle.
 * @param boot Cold-start state (in/out; releases cons, keys and doc, then
 *             zeroes the handle; safe to call again, but not NULL).
 * @note The static digest scratch used by tm_boot_fetch_mds has process
 *       lifetime and is not released here.
 */
void tm_boot_free (tm_bootstrap * boot);

#endif
