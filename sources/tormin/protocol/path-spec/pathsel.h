/* tormin — path selection (guard/middle/exit)
 * (constraints, incl. same-subnet/family reuse:
 *  docs/torspec/spec/path-spec/path-selection-constraints.md) */
#ifndef TORMIN_PATHSEL_H
#define TORMIN_PATHSEL_H
#include "../dir-spec/consensus.h"
#include "../dir-spec/microdesc.h"

typedef struct
{
    int idx[3]; /* index into cons->r: guard, middle, exit; -1 none */
    tm_cons_relay * r[3];
    tm_microdesc *  md[3];
} tm_path;

/* microdescriptors already fetched (aligned with cons->r by idx) */
typedef struct
{
    int          idx;
    tm_microdesc md;
} tm_mdx;

/* choose guard/middle/exit by consensus FLAGS only (ADR-002: with the
   microdesc flavor the port policy is not in the consensus - it is checked
   against the microdescriptor at the builder stage, build.c), present ntor
   keys, no relay or /16 reuse, weighted by bandwidth. Returns the consensus
   index for one role, or -1; already = indexes not to reuse
   (path-selection-constraints.md). tm_path_pick's whole-path variant was
   dead (superseded by role-wise use) and removed 2026-12-11. */
int tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                      const int * already, int n_already);

/* /16 subnet (first two octets) comparison for IPv4 */
int tm_same_subnet16 (const tm_cons_relay * a, const tm_cons_relay * b);

#endif
