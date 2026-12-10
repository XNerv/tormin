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
   against the microdescriptor at the builder stage, build.c; want_port is
   carried for that downstream use, present ntor keys, no relay or /16 reuse,
   weighted by bandwidth */
int tm_path_pick (tm_consensus * cons, const tm_mdx * mds, int n_mds,
                  uint16_t want_port, tm_path * out);

/* /16 subnet (first two octets) comparison for IPv4 */
int tm_same_subnet16 (const tm_cons_relay * a, const tm_cons_relay * b);

#endif
