/**
 * @file
 * @brief Path selection API: weighted guard/middle/exit choice under the
 * consensus-flag constraints.
 * Sampling lives in pathsel.c; this header declares the hop holders and the two
 * entry points. Selection is by consensus FLAGS only: with the microdescriptor
 * flavor the exit port policy is not in the consensus, so want_port is carried
 * for the builder and the port check happens in build.c (ADR-002). Roles are 0
 * guard, 1 middle, 2 exit throughout. Reuse rules: no banned consensus index
 * twice, no shared /16 between hops, the all-loopback mock mesh excepted.
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md */
#ifndef TORMIN_PATHSEL_H
#define TORMIN_PATHSEL_H
#include "../dir-spec/consensus.h"
#include "../dir-spec/microdesc.h"

/** @brief The three hops of one circuit held per role: index, relay row and
 * microdescriptor, parallel arrays with 0 guard, 1 middle, 2 exit. */
typedef struct
{
    /** @brief Consensus index of each chosen hop (guard, middle, exit; -1
     * when none). */
    int idx[3]; /* index into cons->relays: guard, middle, exit; -1 none */
    /** @brief Consensus relay row backing each hop, parallel to idx. */
    tm_cons_relay * relay[3];
    /** @brief Fetched microdescriptor for each hop, parallel to idx. */
    tm_microdesc * md[3];
} tm_path;

/** @brief One already-fetched microdescriptor paired with the consensus
 * index it answers for; sets of these align with cons->relays through idx. */
typedef struct
{
    /** @brief Consensus index whose microdescriptor this row carries. */
    int idx;
    /** @brief The fetched microdescriptor itself (its ntor key gates
     * eligibility). */
    tm_microdesc md;
} tm_mdx;

/** @brief Weighted draw of one relay for one role, skipping every banned index
 * and redrawing on /16 collisions.
 * Eligibility is consensus flags only (see eligible in pathsel.c): Running,
 * Valid, Fast, not BadExit, plus the role's own flags. The bandwidth-weighted
 * draw and ban-list skip happen in pick_weighted; a draw sharing a /16 with a
 * banned hop (all-loopback mock mesh excepted) is banned and redrawn, up to 24
 * attempts. This path passes no microdescriptor cache, so the ntor-key filter
 * does NOT run here, and port policy is left to the builder (ADR-002).
 * @note The whole-path variant tm_path_pick() was dead, superseded by this
 * role-wise call, and removed 2026-12-11.
 * @par Spec
 * docs/torspec/spec/path-spec/path-selection-constraints.md#weights
 * docs/torspec/spec/path-spec/path-selection-constraints.md:15-39
 * @param cons Consensus to sample (in; read-only here).
 * @param role Hop role (in; 0 guard, 1 middle, 2 exit).
 * @param want_port Port the circuit must reach (in; 0 = no particular port).
 * @param already Consensus indexes not to reuse (in; NULL when none).
 * @param n_already Count of already (in).
 * @return A consensus index for the role, or -1 when nothing satisfies the
 * constraints or the 24 attempts run out. */
int tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                      const int * already, int n_already);

/** @brief Compare the /16 (first two octets) of two relays' dotted addresses;
 * both relays are read, neither written.
 * An address shorter than two octets compares as its whole string.
 * @param left First relay (in).
 * @param right Second relay (in).
 * @return 1 when both relays sit in the same /16, else 0. */
int tm_same_subnet16 (const tm_cons_relay * left, const tm_cons_relay * right);

#endif
