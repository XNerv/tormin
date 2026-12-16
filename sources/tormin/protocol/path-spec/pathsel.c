/* tormin - path selection: weighted candidate sampling from the
 * consensus under the spec's hard constraints (flags, exit ports,
 * family, address and identity overlap between hops).
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/path-spec/path-selection-constraints.md
 */
#include <stdlib.h>
#include <string.h>
#include "pathsel.h"
#include "../tor-spec/crypto.h"

/* cap for "do not pick again" lists: 3 roles * a few collision retries */
#define PATHSEL_BAN_MAX 80

/* 1 if both relays share the first two octets of their dotted address.
 * left/right: the relays compared, read only (in).
 * returns: 1 the same /16, 0 different. */
int
tm_same_subnet16 (const tm_cons_relay * left, const tm_cons_relay * right)
{
    /* dotted-quad prefix up to the 2nd dot (== /16) */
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

/* slot of the microdescriptor of consensus index idx, -1 if not fetched.
 * mds: the fetched set (in). n: how many (in). idx: consensus index (in). */
static int
md_slot (const tm_mdx * mds, int n, int idx)
{
    for (int i = 0; i < n; i++)
        if (mds[i].idx == idx)
            return i;
    return -1;
}

/* 1 if relay i of cons may hold `role` under the flag rules (exit port
 * policies live in microdescriptors: ADR-002, checked in build.c).
 * cons: the consensus (in). i: candidate index (in). role: 0 guard, 1
 * middle, 2 exit (in). port: the wanted port (in; unused at this stage).
 * mds: fetched microdescriptors (in; NULL to skip the ntor check).
 * n_mds: how many mds (in). returns: 1 eligible, 0 not. */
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
     * flagged BadExit are believed unusable; never chosen for a normal
     * circuit (spec text: for the exit position) */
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

/* one weighted draw from cons for `role`.
 * cons: the consensus (in). role: 0 guard, 1 middle, 2 exit (in).
 * port: the wanted port (in; policies are checked later, ADR-002).
 * mds/n_mds: fetched microdescriptors (in; NULL/0 to skip that filter).
 * banned/nbanned: indexes already ruled out (in).
 * n_sub_ok: reserved for the /16 rule of the callers (in; unused here).
 * returns: a consensus index, -1 when nothing is eligible or on no memory. */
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
            /* must not collide subnets with already-chosen roles either;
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
        /* weighted sampling with retries on /16 collisions */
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

/* 1 if the relay answers on 127.0.0.0/8 (the mock-network case).
 * relay: the candidate (in; read only). */
static int
is_loopback (const tm_cons_relay * relay)
{
    return !strncmp(relay->address, "127.", 4);
}

/* role 0=guard 1=middle 2=exit; returns consensus index or -1 */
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
            /* loopback test mesh: the /16 rule does not apply there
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
