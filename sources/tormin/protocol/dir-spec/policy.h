/**
 * @file
 * @brief Declares the exit-policy engine: ordered first-match rules plus
 * compact-summary defaults.
 *
 * Microdescriptors carry p accept|reject PortList lines. Each nonempty list
 * item is appended as an ordered first-match rule; the last line kind selects
 * compact fallback mode. Accept-list fallback denies unmatched destinations;
 * reject-list fallback allows unmatched public IPv4 and denies special-use
 * addresses. Bare or wildcard address rules match public IPv4 only. No p-lines
 * at all: the relay is not an exit and every destination is denied (ADR-011).
 * tm_policy_add reports malformed input or allocation failure with -1; callers
 * must treat the policy as allowing nothing on error.
 */
#ifndef TORMIN_POLICY_H
#define TORMIN_POLICY_H
#include <stdint.h>

/**
 * @brief One parsed exitpattern: verdict, optional network and mask,
 * inclusive port range.
 */
typedef struct
{
    /**
     * @brief Rule verdict: 1 accept, 0 reject - the first matching rule
     * decides.
     */
    int allow;

    /**
     * @brief Explicit addrspec present; 0 means no explicit network (wildcard
     * or port-only), which matches public IPv4 only.
     */
    int has_net;

    /**
     * @brief Network address and prefix mask for an explicit addrspec.
     *
     * net_be contains the network address with host bits cleared, using
     * big-endian-valued bits; mask_be is the corresponding prefix mask of the
     * same width.
     */
    uint32_t net_be, mask_be;

    /**
     * @brief Inclusive port range.
     *
     * port_lo is the lower bound; port_hi is the upper bound, and the matcher
     * treats port_hi == 0 as the star wildcard (any port).
     */
    uint16_t port_lo, port_hi;
} tm_pol_rule;

/**
 * @brief Ordered rule table with summary state: style, count, capacity and the
 * not-an-exit flag.
 */
typedef struct
{
    /**
     * @brief Growable rule array in document order; the first match decides.
     */
    tm_pol_rule * rules;

    /**
     * @brief Valid rule count and allocated capacity.
     *
     * n is the number of initialized entries in rules; cap is the allocated
     * slot count. Appending when n == cap doubles cap (starting at 16).
     */
    int n, cap;

    /**
     * @brief 1 after tm_policy_add is called with a non-NULL list; 0 means no
     * policy - not an exit, deny all (ADR-011).
     */
    int saw_any;

    /**
     * @brief Summary style: 0 accept-list default-closed, 1 reject-list
     * default-open; the last non-NULL list kind wins.
     */
    int mode;
} tm_policy;

/**
 * @brief Initialize rule-table fields and the no-policy state.
 * @param pol Policy (in/out; must not own a rule array; rules set to NULL and
 *            n, cap and saw_any zeroed; mode is left unchanged).
 * @see tm_policy_free
 */
void tm_policy_init (tm_policy * pol);

/**
 * @brief Release the ordered rule table only; summary flags survive this call.
 * @param pol Policy (in/out; rules freed and NULLed and n and cap zeroed;
 *            saw_any and mode keep their values. tm_policy_init resets the
 *            rule-table fields and saw_any, but not mode).
 * @see tm_policy_init
 */
void tm_policy_free (tm_policy * pol);

/**
 * @brief Parse one p-line comma-separated exitpattern list, appending rules in
 * document order.
 * @param pol Policy (in/out; rules appended; saw_any set and mode set from this
 *            line kind for a non-NULL list; earlier entries may remain on
 *            error).
 * @param allow Line kind (in; 1 accept, 0 reject; selects each pushed rule
 *              verdict).
 * @param list Pattern list (in; NUL-terminated comma-separated exitpatterns
 *             with optional addrspec prefix; NULL fails immediately).
 * @return 0 when every nonempty item was parsed and appended; -1 on a NULL
 *         list, malformed item, or allocation failure. On -1, callers must
 *         treat the policy as deny-all.
 * @see tm_policy_allow4
 */
int tm_policy_add (tm_policy * pol, int allow, const char * list);

/**
 * @brief Evaluate an IPv4 destination and port against the parsed policy.
 * @param pol Policy (in; parsed rules and summary state).
 * @param ip_be Destination (in; big-endian-valued address, 8.8.8.8 is
 *              0x08080808).
 * @param port Destination port (in; host byte order).
 * @return 1 allowed, 0 denied: the first matching rule decides; if no rule
 *         matches, an accept summary denies and a reject summary allows only
 *         public IPv4. With no p-line at all (saw_any 0), deny (ADR-011).
 * @see tm_policy_bogon4
 */
int tm_policy_allow4 (const tm_policy * pol, uint32_t ip_be, uint16_t port);

/**
 * @brief Test an address against the special-use list used by the policy.
 * @param ip_be Address (in; big-endian-valued IPv4).
 * @return 1 when the address matches the RFC table in policy.c (private or
 *         special-use space); 0 otherwise.
 * @see tm_policy_allow4
 */
int tm_policy_bogon4 (uint32_t ip_be);

/**
 * @brief Path-selection filter: does the policy allow this port for the public
 * probe address 8.8.8.8?
 * @param pol Policy (in; parsed rules and summary state).
 * @param port Candidate port (in; host byte order).
 * @return The tm_policy_allow4 verdict for ip_be 0x08080808 and port.
 * @see tm_policy_allow4
 */
int tm_policy_allows_public_port (const tm_policy * pol, uint16_t port);
#endif
