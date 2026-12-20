/**
 * @file
 * @brief Declares the exit-policy engine: ordered first-match rules plus
 * compact-summary defaults.
 *
 * Microdescriptors carry a port summary - p accept|reject PortList, at most
 * once: accept means those
 * ports open to public space (default closed), reject means those ports closed
 * everywhere else (default
 * open). Exact descriptor-form exitpatterns are honored as ordered first-match
 * rules with default-accept,
 * explicit addrspecs first. No p-lines at all: the relay is not an exit and
 * every destination is denied
 * (ADR-011). tm_policy_add fails closed - -1 means treat the exit as
 * allowing nothing. */
#ifndef TORMIN_POLICY_H
#define TORMIN_POLICY_H
#include <stdint.h>

/** @brief One parsed exitpattern: verdict, optional network and mask,
 * inclusive port range. */
typedef struct
{
    /** @brief Rule verdict: 1 accept, 0 reject - the first matching rule
     * decides. */
    int allow; /* 1 = accept rule, 0 = reject rule */
    /** @brief Explicit addrspec present; 0 means the bare addrspec, every
     * public IPv4 only. */
    int has_net; /* explicit addrspec present */
    /** @brief Network address, big-endian-valued bits, host bits already
     * cleared. */
    /** @brief Prefix mask for net_be, big-endian-valued bits of the same
     * width. */
    uint32_t net_be, mask_be; /* network + mask, big-endian bits */
    /** @brief Lower port bound, inclusive; with port_hi it spans the matched
     * range. */
    /** @brief Upper port bound, inclusive; 0 here marks the star wildcard,
     * any port. */
    uint16_t port_lo, port_hi; /* port range, inclusive; phi==0 means "*" */
} tm_pol_rule;

/** @brief Ordered rule table with summary state: style, count, capacity and
 * the not-an-exit flag. */
typedef struct
{
    /** @brief Growable rule array in document order; the first match
     * decides. */
    tm_pol_rule * rules;
    /** @brief Allocated slots of rules; n reaching cap triggers the doubling
     * grow. */
    int n /**< Rules parsed so far - the valid prefix of rules. */, cap;
    /** @brief 1 once any p accept|reject line parsed; 0 means no policy -
     * not an exit, deny all (ADR-011). */
    int saw_any; /* at least one p-line parsed */
    /** @brief Summary style: 0 accept-list default-closed, 1 reject-list
     * default-open; the last p-line kind wins. */
    int mode; /* 0 = accept-list default-closed, 1 = reject-list default-open */
} tm_policy;

/** @brief Reset a policy to the empty, not-an-exit state.
 * @param pol Policy (out; rules NULL, n, cap and saw_any zeroed - valid
 *            input to add, free and allow4). */
void tm_policy_init (tm_policy * pol);
/** @brief Release the ordered rule table only; summary flags survive this call.
 * @param pol Policy (in/out; rules freed and NULLed and n and cap zeroed;
 *            saw_any and mode keep their values - use tm_policy_init for a
 *            full reset). */
void tm_policy_free (tm_policy * pol);
/** @brief Parse one p-line comma-separated exitpattern list, appending rules in
 * document order.
 * @param pol Policy (in/out; rules appended; saw_any set; mode set from this
 *            line kind - last list-kind wins).
 * @param allow Line kind (in; 1 accept, 0 reject; selects each pushed rule
 *              verdict).
 * @param list Pattern list (in; comma-separated exitpatterns with optional
 *             addrspec prefix; NULL fails immediately).
 * @return 0 on success; -1 on malformed input - fail closed and treat the
 * exit as allowing nothing. */
int tm_policy_add (tm_policy * pol, int allow, const char * list);
/** @brief Evaluate an IPv4 destination and port against the parsed policy.
 * @param pol Policy (in; parsed rules and summary state).
 * @param ip_be Destination (in; big-endian-valued address, 8.8.8.8 is
 *              0x08080808).
 * @param port Destination port (in).
 * @return 1 allowed, 0 denied: the first matching rule decides; unmatched,
 * an accept summary denies and a reject summary allows unless the address is
 * private-use; with no p-line at all (saw_any 0) the relay is not an exit -
 * deny (ADR-011). */
int tm_policy_allow4 (const tm_policy * pol, uint32_t ip_be, uint16_t port);
/** @brief Test an address against the special-use list the compact p form
 * excludes.
 * @param ip_be Address (in; big-endian-valued IPv4).
 * @return 1 for private or special-use space (the RFC table in policy.c
 * mirrors the spec private-network list); 0 for public. */
int tm_policy_bogon4 (uint32_t ip_be);
/** @brief Path-selection filter: does the policy allow this port for some
 * public address?
 * @param pol Policy (in; parsed rules).
 * @param port Candidate port (in).
 * @return 1 or 0 - the tm_policy_allow4 verdict for the public probe address
 * 8.8.8.8. */
int tm_policy_allows_public_port (const tm_policy * pol, uint16_t port);
#endif
