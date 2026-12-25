/**
 * @file
 * @brief Path selection API: weighted guard/middle/exit choice under the
 * consensus-flag constraints.
 * Sampling lives in sources/tormin/protocol/path-spec/pathsel.c; this header
 * declares the hop holders and the two entry points. Relay eligibility in
 * tm_path_pick_one uses consensus FLAGS only: with the microdescriptor flavor
 * the exit port policy is not in the consensus, so want_port is carried for the
 * builder; sources/tormin/protocol/tor-spec/build.c applies exit-port policy
 * under docs/decisions/ADR-011-exit-policy.md. Roles are 0 guard, 1 middle and
 * 2 exit throughout. Nonnegative entries in already are excluded; a drawn relay
 * is banned after a /16 collision when ban-list capacity remains, and the
 * comparison is skipped when both address strings begin with "127.".
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md
 */
#ifndef TORMIN_PATHSEL_H
#define TORMIN_PATHSEL_H
#include "../dir-spec/consensus.h"
#include "../dir-spec/microdesc.h"

/**
 * @brief Three hop slots held per role: consensus index, relay pointer and
 * microdescriptor pointer. The arrays are parallel, with role 0 guard, 1 middle
 * and 2 exit.
 */
typedef struct
{
    /**
     * @brief Consensus relay index associated with each hop slot.
     */
    int idx[3];

    /**
     * @brief Pointer to the consensus relay row backing each hop, parallel to
     * idx.
     */
    tm_cons_relay * relay[3];

    /**
     * @brief Pointer to the fetched microdescriptor for each hop, parallel to
     * idx.
     */
    tm_microdesc * md[3];
} tm_path;

/**
 * @brief One fetched microdescriptor row paired with its consensus relay index.
 * Rows are matched by idx rather than by array position.
 */
typedef struct
{
    /**
     * @brief Consensus relay index associated with this row's microdescriptor.
     */
    int idx;

    /**
     * @brief Fetched microdescriptor; eligible() requires the first matching
     * row to have has_ntor (ntor/onion-handshake presence) set when a row set
     * is supplied.
     */
    tm_microdesc md;
} tm_mdx;

/**
 * @brief Draw one relay for a role, skipping bans and retrying /16 collisions.
 * The public path passes no microdescriptor cache, so eligibility uses
 * consensus flags only: Running, Valid and Fast are required; BadExit rejects
 * every role in this implementation. Guard also requires Guard, Stable and
 * V2Dir; middle requires neither Guard nor Exit; exit requires Exit. The
 * BadExit rule is broader than the cited specification's exit-position
 * majority rule. Weighting uses raw relay bandwidth, with zero treated as 1;
 * published consensus bandwidth weights are not applied.
 * Nonnegative entries in already are banned. On a collision with a banned
 * relay's textual /16 prefix, the drawn index is added to the ban list when
 * capacity remains; another draw is attempted, up to 24 attempts. The check is
 * skipped when both address strings begin with "127.". The bandwidth draw and
 * ban-list skip are in pick_weighted.
 * want_port is carried for the builder and is not used here; port policy is
 * left to sources/tormin/protocol/tor-spec/build.c under
 * docs/decisions/ADR-011-exit-policy.md.
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md#weights
 * docs/torspec/spec/path-spec/path-selection-constraints.md
 * @param cons Consensus to sample (in; read-only here).
 * @param role Hop role (in; 0 guard, 1 middle, 2 exit; other values fail).
 * @param want_port Requested exit port carried for the builder (in; unused
 *                  here; 0 = unspecified).
 * @param already Consensus indexes not to reuse (in; negative entries ignored;
 *                each retained entry must be a valid consensus relay index;
 *                NULL requires n_already <= 0).
 * @param n_already Number of entries to inspect (in; <= 0 means none; at most
 *                  80 nonnegative indexes are retained).
 * @return A consensus index, or -1 when no eligible relay is available, the
 *         total weight is zero, allocation fails, the weighted draw exhausts
 *         its 32 attempts, or the 24 collision attempts are exhausted.
 */
int tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                      const int * already, int n_already);

/**
 * @brief Compare textual prefixes through the second octet of two addresses.
 * Both relay rows and their fixed address arrays are read, never written. At
 * most 31 address bytes are copied into each prefix buffer. The compared text
 * ends before the second dot encountered while copying; if no second dot is
 * encountered within that limit, the copied text is compared in full. No
 * numeric address normalization or address-family detection is performed.
 * Both relay pointers must be non-NULL.
 * @param left First relay (in).
 * @param right Second relay (in).
 * @return 1 when the two textual prefixes are identical, else 0.
 */
int tm_same_subnet16 (const tm_cons_relay * left, const tm_cons_relay * right);

#endif
