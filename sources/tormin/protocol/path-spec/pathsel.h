/**
 * @file
 * @brief Path selection API: weighted guard/middle/exit choice under the
 * consensus-flag constraints.
 * Sampling lives in pathsel.c; this header declares the hop holders and the two
 * entry points. Relay eligibility in tm_path_pick_one uses consensus FLAGS
 * only: with the microdescriptor flavor the exit port policy is not in the
 * consensus, so want_port is carried for the builder and the port check happens
 * in build.c (ADR-002). Roles are 0 guard, 1 middle, 2 exit throughout.
 * Nonnegative entries in already are excluded; a drawn relay is banned after a
 * /16 collision when ban-list capacity remains, and the comparison is skipped
 * when both relays are loopback.
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md
 */
#ifndef TORMIN_PATHSEL_H
#define TORMIN_PATHSEL_H
#include "../dir-spec/consensus.h"
#include "../dir-spec/microdesc.h"

/**
 * @brief Three hop slots held per role: index, relay row and microdescriptor.
 * The arrays are parallel, with role 0 guard, 1 middle and 2 exit.
 */
typedef struct
{
    /**
     * @brief Consensus index of each chosen hop; -1 when none.
     */
    int idx[3];

    /**
     * @brief Consensus relay row backing each hop, parallel to idx.
     */
    tm_cons_relay * relay[3];

    /**
     * @brief Fetched microdescriptor for each hop, parallel to idx.
     */
    tm_microdesc * md[3];
} tm_path;

/**
 * @brief One fetched microdescriptor row paired with its consensus index.
 * Rows are matched by idx rather than by array position.
 */
typedef struct
{
    /**
     * @brief Consensus index associated with this row's microdescriptor.
     */
    int idx;

    /**
     * @brief Fetched microdescriptor; eligible() requires the first matching
     * row's ntor key when a row set is supplied.
     */
    tm_microdesc md;
} tm_mdx;

/**
 * @brief Draw one relay for a role, skipping bans and retrying /16 collisions.
 * The public path passes no microdescriptor cache, so eligibility uses
 * consensus flags only: Running, Valid and Fast are required; BadExit rejects
 * every role in this implementation. Guard also requires Guard, Stable and
 * V2Dir; middle requires neither Guard nor Exit; exit requires Exit.
 * Nonnegative entries in already are banned. On a collision with a banned
 * relay's textual /16 prefix, the drawn index is added to the ban list when
 * capacity remains; another draw is attempted, up to 24 attempts. The check is
 * skipped when both relays are loopback. The bandwidth draw and ban-list skip
 * are in pick_weighted.
 * want_port is carried for the builder and is not used here; port policy is
 * left to the builder (ADR-002).
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md#weights
 * docs/torspec/spec/path-spec/path-selection-constraints.md
 * @param cons Consensus to sample (in; read-only here).
 * @param role Hop role (in; 0 guard, 1 middle, 2 exit; other values fail).
 * @param want_port Requested exit port carried for the builder (in; unused
 *                  here; 0 = unspecified).
 * @param already Consensus indexes not to reuse (in; negative entries ignored;
 *                NULL requires n_already <= 0).
 * @param n_already Number of entries to inspect (in; <= 0 means none; at most
 *                  80 nonnegative indexes are retained).
 * @return A consensus index, or -1 when no eligible relay is available,
 *         allocation fails, or the 24 collision attempts are exhausted.
 */
int tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                      const int * already, int n_already);

/**
 * @brief Compare textual prefixes through the second octet of two addresses.
 * Both relays and their NUL-terminated address strings are read, never written.
 * The compared text ends before the second dot, when present; an address with
 * fewer than two octets is compared as its whole string. No numeric address
 * normalization is performed. Both relay pointers must be non-NULL.
 * @param left First relay (in).
 * @param right Second relay (in).
 * @return 1 when the two textual prefixes are identical, else 0.
 */
int tm_same_subnet16 (const tm_cons_relay * left, const tm_cons_relay * right);

#endif
