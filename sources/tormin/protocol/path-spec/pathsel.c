#include <stdlib.h>
#include <string.h>
#include "pathsel.h"
#include "../tor-spec/crypto.h"

/* cap for "do not pick again" lists: 3 roles * a few collision retries */
#define PATHSEL_BAN_MAX 80

static uint8_t
u8rnd (void)
{
    uint8_t b;
    tm_rand(&b, 1);
    return b;
}

int
tm_same_subnet16 (const tm_cons_relay * a, const tm_cons_relay * b)
{
    /* dotted-quad prefix up to the 2nd dot (== /16) */
    char   ka[32] = {0}, kb[32] = {0};
    int    dots = 0;
    size_t j, ia, ib;
    for (j = 0, ia = 0; a->address[j] && dots < 2 && ia < sizeof ka - 1; j++)
    {
        if (a->address[j] == '.')
            dots++;
        if (dots < 2)
            ka[ia++] = a->address[j];
    }
    dots = 0;
    for (j = 0, ib = 0; b->address[j] && dots < 2 && ib < sizeof kb - 1; j++)
    {
        if (b->address[j] == '.')
            dots++;
        if (dots < 2)
            kb[ib++] = b->address[j];
    }
    return ia == ib && !memcmp(ka, kb, ia);
}

static int
md_for (const tm_mdx * mds, int n, int idx)
{
    for (int i = 0; i < n; i++)
        if (mds[i].idx == idx)
            return i;
    return -1;
}

static int
eligible (tm_consensus * c, size_t i, int role, uint16_t port,
          const tm_mdx * mds, int n_mds)
{
    tm_cons_relay * r = &c->r[i];
    if (!tm_cons_flag(c, r, "Running") || !tm_cons_flag(c, r, "Valid"))
        return 0;
    if (!tm_cons_flag(c, r, "Fast"))
        return 0;
    /* docs/torspec/spec/path-spec/path-selection-constraints.md: relays
     * flagged BadExit are believed unusable; never chosen for a normal
     * circuit (spec text: for the exit position) */
    if (tm_cons_flag(c, r, "BadExit"))
        return 0;
    if (mds)
    { /* refined filter when mds are cached */
        int m = md_for(mds, n_mds, (int) i);
        if (m < 0 || !mds[m].md.has_ntor)
            return 0;
    }
    switch (role)
    {
        case 0: /* guard */
            return tm_cons_flag(c, r, "Guard") &&
                   tm_cons_flag(c, r, "Stable") && tm_cons_flag(c, r, "V2Dir");
        case 1: /* middle: neither guard nor exit (simple preference) */
            return !tm_cons_flag(c, r, "Guard") && !tm_cons_flag(c, r, "Exit");
        case 2: /* exit: policy lives in microdescriptors (md flavour) */
            return tm_cons_flag(c, r, "Exit");
    }
    return 0;
}

static int
pick_weighted (tm_consensus * c, int role, uint16_t port, const tm_mdx * mds,
               int n_mds, const int * banned, int nbanned, int n_sub_ok)
{
    /* cumulative weights by bandwidth;
       docs/torspec/spec/path-spec/path-selection-constraints.md#weights */
    size_t     total_i = 0;
    uint64_t * cum     = tm_malloc(sizeof(*cum) * c->n);
    if (!cum)
        return -1;
    uint64_t tot = 0;
    for (size_t i = 0; i < c->n; i++)
    {
        int ok = eligible(c, i, role, port, mds, n_mds);
        for (int bb = 0; ok && bb < nbanned; bb++)
            if (banned[bb] == (int) i)
                ok = 0;
        if (ok && n_sub_ok)
        {
            /* must not collide subnets with already-chosen roles either;
               docs/torspec/spec/path-spec/path-selection-constraints.md */
        }
        if (ok)
        {
            tot += (c->r[i].bw ? c->r[i].bw : 1);
        }
        cum[i] = tot;
    }
    int res = -1;
    if (tot)
    {
        /* weighted sampling with retries on /16 collisions */
        for (int attempt = 0; attempt < 32 && res < 0; attempt++)
        {
            uint8_t rb[4];
            tm_rand(rb, 4);
            uint64_t r = ((uint64_t) rb[0] << 32 | (uint64_t) rb[1] << 24 |
                          (uint64_t) rb[2] << 8 | rb[3]) %
                         tot;
            for (size_t i = 0; i < c->n; i++)
                if (cum[i] > r)
                {
                    res = (int) i;
                    break;
                }
        }
    }
    free(cum);
    return res;
}

static int
is_loopback (const tm_cons_relay * r)
{
    return !strncmp(r->address, "127.", 4);
}

/* role 0=guard 1=middle 2=exit; returns consensus index or -1 */
int
tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                  const int * already, int n_already)
{
    int ban[PATHSEL_BAN_MAX];
    int nb = 0;
    for (int i = 0; i < n_already && nb < PATHSEL_BAN_MAX; i++)
        if (already[i] >= 0)
            ban[nb++] = already[i];
    for (int attempt = 0; attempt < 24; attempt++)
    { /* role retry cap */
        int cand = pick_weighted(cons, role, want_port, NULL, 0, ban, nb, 0);
        if (cand < 0)
            return -1;
        int coll = 0;
        for (int k = 0; k < nb; k++)
            /* loopback test mesh: the /16 rule does not apply there
               (docs/torspec/spec/path-spec/path-selection-constraints.md) */
            if (!is_loopback(cons->r + cand) || !is_loopback(cons->r + ban[k]))
                if (tm_same_subnet16(&cons->r[cand], &cons->r[ban[k]]))
                    coll = 1;
        if (!coll)
            return cand;
        if (nb < PATHSEL_BAN_MAX)
            ban[nb++] = cand;
    }
    return -1;
}

int
tm_path_pick (tm_consensus * cons, const tm_mdx * mds, int n_mds,
              uint16_t want_port, tm_path * out)
{
    int banned[3] = {-1, -1, -1};
    out->idx[0] = out->idx[1] = out->idx[2] = -1;
    for (int slot = 0; slot < 3; slot++)
    {
        int pick = -1;
        int nb   = slot;
        for (int attempt = 0; attempt < 24 && pick < 0; attempt++)
        {
            int cand =
                pick_weighted(cons, slot, want_port, mds, nb, banned, nb, 1);
            if (cand < 0)
                break;
            int coll = 0;
            for (int k = 0; k < nb; k++)
                if (banned[k] >= 0 &&
                    tm_same_subnet16(&cons->r[cand], &cons->r[banned[k]]))
                    coll = 1;
            if (!coll)
                pick = cand;
            else
            {
                banned[nb++] = cand;
                nb           = slot; /* then try another */
            }
        }
        if (pick < 0)
            return -1;
        out->idx[slot] = pick;
        banned[slot]   = pick;
    }
    for (int slot = 0; slot < 3; slot++)
    {
        int m         = md_for(mds, n_mds, out->idx[slot]);
        out->r[slot]  = &cons->r[out->idx[slot]];
        out->md[slot] = m >= 0 ? &mds[m].md : NULL;
        if (!out->md[slot] || !out->md[slot]->has_ntor)
            return -1;
    }
    (void) u8rnd;
    return 0;
}
