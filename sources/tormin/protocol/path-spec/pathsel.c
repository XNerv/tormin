/**
 * @file
 * @brief Path selection: the bandwidth-weighted candidate draw behind
 * guard/middle/exit choice.
 * The sampling engine in
 * sources/tormin/protocol/path-spec/pathsel.h provides consensus-flag
 * eligibility per role, the optional microdescriptor ntor (onion handshake)
 * filter, ban lists, weighted draws and the /16 collision retry. Exit-port
 * policy is NOT checked here; sources/tormin/protocol/tor-spec/build.c
 * enforces it under docs/decisions/ADR-011-exit-policy.md.
 * docs/decisions/ADR-002-microdesc-policy.md explains the flag-only split for
 * the microdescriptor flavor. This file applies no address-family detection or
 * identity-digest rules either. Only the two entry points in that header reach
 * this code.
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md (module map:
 * docs/spec-map.md)
 */
#include <stdlib.h>
#include <string.h>
#include "pathsel.h"
#include "../tor-spec/crypto.h"

/**
 * @brief Maximum number of nonnegative consensus indexes retained in one
 * selection's ban list.
 */
#define PATHSEL_BAN_MAX 80

/*
 * Compare textual prefixes through the second octet; both relays are read only.
 * At most 31 address bytes are copied; relay pointers must be non-NULL.
 */
int
tm_same_subnet16 (const tm_cons_relay * left, const tm_cons_relay * right)
{
    /* textual prefix through the second octet, before the second dot */
    char   left_prefix[32] = {0}, right_prefix[32] = {0};
    int    dots = 0;
    size_t j, left_len, right_len;
    for (j = 0, left_len = 0;
         left->address[j] && dots < 2 && left_len < sizeof left_prefix - 1; j++)
    {
        if (left->address[j] == '.')
            dots++;
        if (dots < 2)
            left_prefix[left_len++] = left->address[j];
    }
    dots = 0;
    for (j = 0, right_len = 0;
         right->address[j] && dots < 2 && right_len < sizeof right_prefix - 1;
         j++)
    {
        if (right->address[j] == '.')
            dots++;
        if (dots < 2)
            right_prefix[right_len++] = right->address[j];
    }
    return left_len == right_len &&
           !memcmp(left_prefix, right_prefix, left_len);
}

/**
 * @brief Find the first fetched-microdescriptor row with relay index idx.
 * @param mds Microdescriptor set (mds; in; non-NULL when n > 0).
 * @param n Number of rows in mds (in).
 * @param idx Consensus relay index to find (in).
 * @return The first matching slot in mds, or -1 when no row has that index.
 */
static int
md_slot (const tm_mdx * mds, int n, int idx)
{
    for (int i = 0; i < n; i++)
        if (mds[i].idx == idx)
            return i;
    return -1;
}

/**
 * @brief Decide whether consensus relay i may hold role under the flag rules.
 * Running, Valid and Fast are required, and BadExit rejects every role in this
 * implementation. If mds is non-NULL, the first matching row must have
 * has_ntor (the ntor/onion-handshake key presence flag).
 * Guard requires Guard, Stable and V2Dir; middle requires neither Guard nor
 * Exit; exit requires Exit. Port policy is not checked here; the builder
 * applies it under docs/decisions/ADR-011-exit-policy.md.
 * @param cons Consensus (in; read-only here).
 * @param i Candidate index into cons->relays (in; size_t; must be < cons->n).
 * @param role Hop role (in; 0 guard, 1 middle, 2 exit; other values fail).
 * @param port Wanted port, host order (in; unused here; builder checks policy).
 * @param mds Fetched microdescriptors (in; NULL skips the ntor check).
 * @param n_mds Count of mds (in; ignored when mds is NULL).
 * @return 1 eligible, 0 not eligible or for an invalid role.
 */
static int
eligible (tm_consensus * cons, size_t i, int role, uint16_t port,
          const tm_mdx * mds, int n_mds)
{
    tm_cons_relay * relay = &cons->relays[i];
    if (!tm_cons_flag(cons, relay, "Running") ||
        !tm_cons_flag(cons, relay, "Valid"))
        return 0;
    if (!tm_cons_flag(cons, relay, "Fast"))
        return 0;
    /* docs/torspec/spec/path-spec/path-selection-constraints.md: relays
     * flagged BadExit are believed unusable; this implementation rejects any
     * such relay for every role, while the cited spec describes a
     * majority-based exit rule. */
    if (tm_cons_flag(cons, relay, "BadExit"))
        return 0;
    if (mds)
    { /* refined filter when mds are cached */
        int md_idx = md_slot(mds, n_mds, (int) i);
        if (md_idx < 0 || !mds[md_idx].md.has_ntor)
            return 0;
    }
    switch (role)
    {
        case 0: /* guard */
            return tm_cons_flag(cons, relay, "Guard") &&
                   tm_cons_flag(cons, relay, "Stable") &&
                   tm_cons_flag(cons, relay, "V2Dir");
        case 1: /* middle: neither guard nor exit (simple preference) */
            return !tm_cons_flag(cons, relay, "Guard") &&
                   !tm_cons_flag(cons, relay, "Exit");
        case 2: /* exit: policy lives in microdescriptors (md flavour) */
            return tm_cons_flag(cons, relay, "Exit");
    }
    return 0;
}

/**
 * @brief Draw one relay by cumulative raw bandwidth weight for a role.
 * Eligible, non-banned relays contribute their bandwidth, with zero treated as
 * 1. Four random bytes are combined with shifts of 32, 24, 8 and 0 bits and
 * reduced modulo the total weight; the draw loop is capped at 32 attempts.
 * Published consensus bandwidth weights are not applied. /16 collision handling
 * belongs to the caller.
 * @param cons Consensus to sample (in; read-only here).
 * @param role Hop role (in; 0 guard, 1 middle, 2 exit).
 * @param port Wanted port, host order (in; unused here; policies checked
 *             later).
 * @param mds Fetched microdescriptors (in; NULL skips the ntor filter; a
 *            non-NULL array requires a first matching row with has_ntor set).
 * @param n_mds Count of mds (in; ignored when mds is NULL).
 * @param banned Consensus indexes ruled out (in; NULL requires nbanned <= 0).
 * @param nbanned Count of banned (in).
 * @param n_sub_ok Reserved /16 hook (in; a nonzero value enters an empty block
 *                 and performs no filtering).
 * @return A consensus index, or -1 on allocation failure, no eligible
 *         non-banned relay, a zero total weight, or exhaustion of the
 *         32-attempt draw loop.
 */
static int
pick_weighted (tm_consensus * cons, int role, uint16_t port, const tm_mdx * mds,
               int n_mds, const int * banned, int nbanned, int n_sub_ok)
{
    /* cumulative weights by bandwidth;
       docs/torspec/spec/path-spec/path-selection-constraints.md#weights */
    size_t     unused_total = 0;
    uint64_t * cum_weights  = tm_malloc(sizeof(*cum_weights) * cons->n);
    if (!cum_weights)
        return -1;
    uint64_t total_weight = 0;
    for (size_t i = 0; i < cons->n; i++)
    {
        int ok = eligible(cons, i, role, port, mds, n_mds);
        for (int j = 0; ok && j < nbanned; j++)
            if (banned[j] == (int) i)
                ok = 0;
        if (ok && n_sub_ok)
        {
            /* Reserved /16 hook; no filtering is performed here.
               docs/torspec/spec/path-spec/path-selection-constraints.md */
        }
        if (ok)
        {
            total_weight +=
                (cons->relays[i].bandwidth ? cons->relays[i].bandwidth : 1);
        }
        cum_weights[i] = total_weight;
    }
    int chosen = -1;
    if (total_weight)
    {
        /* weighted sampling; /16 collisions are handled by the caller */
        for (int attempt = 0; attempt < 32 && chosen < 0; attempt++)
        {
            uint8_t rand_bytes[4];
            tm_rand(rand_bytes, 4);
            uint64_t pick = ((uint64_t) rand_bytes[0] << 32 |
                             (uint64_t) rand_bytes[1] << 24 |
                             (uint64_t) rand_bytes[2] << 8 | rand_bytes[3]) %
                            total_weight;
            for (size_t i = 0; i < cons->n; i++)
                if (cum_weights[i] > pick)
                {
                    chosen = (int) i;
                    break;
                }
        }
    }
    free(cum_weights);
    return chosen;
}

/**
 * @brief Tell whether the relay address begins with the text "127.".
 * This is a textual prefix test, not a complete loopback classification.
 * @param relay Candidate relay (in; read only; must be non-NULL).
 * @return 1 when the prefix matches, 0 otherwise.
 */
static int
is_loopback (const tm_cons_relay * relay)
{
    return !strncmp(relay->address, "127.", 4);
}

/*
 * Role 0 is guard, 1 middle and 2 exit; returns a consensus index or -1.
 */
int
tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                  const int * already, int n_already)
{
    int ban[PATHSEL_BAN_MAX];
    int n_ban = 0;
    for (int i = 0; i < n_already && n_ban < PATHSEL_BAN_MAX; i++)
        if (already[i] >= 0)
            ban[n_ban++] = already[i];
    for (int attempt = 0; attempt < 24; attempt++)
    { /* role retry cap */
        int cand = pick_weighted(cons, role, want_port, NULL, 0, ban, n_ban, 0);
        if (cand < 0)
            return -1;
        int collided = 0;
        for (int k = 0; k < n_ban; k++)
            /* Skip the /16 check only when both addresses begin with "127."
               (docs/torspec/spec/path-spec/path-selection-constraints.md) */
            if (!is_loopback(cons->relays + cand) ||
                !is_loopback(cons->relays + ban[k]))
                if (tm_same_subnet16(&cons->relays[cand],
                                     &cons->relays[ban[k]]))
                    collided = 1;
        if (!collided)
            return cand;
        if (n_ban < PATHSEL_BAN_MAX)
            ban[n_ban++] = cand;
    }
    return -1;
}
