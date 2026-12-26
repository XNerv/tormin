/**
 * @file
 * @brief Declares the exit-policy engine: ordered first-match rules plus
 * compact-summary defaults.
 *
 * Microdescriptors carry p accept|reject PortList (port list) lines. Each
 * successfully parsed nonempty item is appended as an ordered first-match rule;
 * the most recent non-NULL list's accept/reject kind selects compact fallback
 * mode. Accept-list fallback denies unmatched destinations; reject-list
 * fallback allows unmatched addresses outside the listed private/special-use
 * ranges (the implementation's public-address proxy) and denies those ranges.
 * Bare or wildcard address rules match only addresses outside those ranges. A
 * newly initialized policy (saw_any == 0) is not an exit and denies every
 * destination (ADR-011). The parser supports the Internet Protocol version 4
 * (IPv4)/port subset described by tm_policy_add, not the full IPv6 descriptor
 * grammar.
 * tm_policy_add reports malformed or unsupported input and allocation failure
 * with -1; callers must treat the policy as allowing nothing on error.
 * @par Spec
 * - docs/torspec/spec/dir-spec/computing-microdescriptors.md: p summary
 *   (#item:p) and private ranges (#item:p:public-ipv4).
 * - docs/torspec/spec/dir-spec/server-descriptor-format.md: exitpattern
 *   grammar (#item:accept).
 */
#ifndef TORMIN_POLICY_H
#define TORMIN_POLICY_H
#include <stdint.h>

/**
 * @brief One parsed IPv4 exitpattern or port-only item: verdict, optional
 * network and mask, and inclusive port range.
 */
typedef struct
{
    /**
     * @brief Rule verdict: 1 accept, 0 reject - the first matching rule
     * decides.
     */
    int allow;

    /**
     * @brief Explicit IPv4 network present; 0 means no explicit network
     * (wildcard or port-only), and such rules never match an address in the
     * private ranges tested by tm_policy_bogon4().
     */
    int has_net;

    /**
     * @brief Network address and prefix mask for an explicit IPv4 addrspec
     * (address specifier).
     *
     * net_be contains the network address with host bits cleared; mask_be is
     * the corresponding prefix mask. Both use big-endian-valued bits: the
     * first octet occupies the high bits. They are ignored when has_net is 0.
     */
    uint32_t net_be, mask_be;

    /**
     * @brief Inclusive port range in host byte order.
     *
     * port_lo is the lower bound and port_hi the upper bound. port_hi == 0 is
     * the star wildcard (any port); a parsed zero-only range (0 or 0-0) has
     * the same representation. Tor forbids connections to port 0; callers
     * must not use it.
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
     * @brief Owned growable rule array in document order; first match decides.
     *
     * The valid prefix contains n entries; tm_policy_free releases the array.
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
     * @brief 1 after any non-NULL list is passed to tm_policy_add, even if
     * parsing later fails; 0 after initialization means no policy - not an
     * exit, deny all (ADR-011).
     */
    int saw_any;

    /**
     * @brief Summary style: 0 accept-list default-closed, 1 reject-list
     * default-open; the most recent non-NULL list's kind wins, even if that
     * list later fails to parse.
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
 * @brief Parse one comma-separated policy list, appending rules in document
 * order.
 *
 * Items may be compact PortList entries (a port, port-port, or *) or IPv4
 * exitpatterns (addrspec:portspec, where portspec means port specifier). Empty
 * items are ignored. The accepted address forms are ipv4,
 * ipv4/num_ip4_bits, and * before a colon; without a colon, the item is a
 * portspec. IPv6 addrspecs and dotted IPv4 masks are not supported.
 * @param pol Policy (in/out; rules appended; saw_any set and mode set from this
 *            list's accept/reject kind for a non-NULL list; earlier entries may
 *            remain on error).
 * @param allow Line kind (in; 1 accept, 0 reject; selects each pushed rule
 *              verdict).
 * @param list Pattern list (in; NUL-terminated comma-separated items. Leading
 *             spaces and trailing spaces, carriage return (CR), or line feed
 *             (LF) are trimmed around each item;
 *             NULL fails immediately).
 * @return 0 when every nonempty item was parsed and appended; -1 on a NULL
 *         list, malformed or unsupported item, or allocation failure. For a
 *         non-NULL list, earlier rules and summary changes remain on error;
 *         callers must treat the policy as deny-all.
 * @see tm_policy_allow4
 */
int tm_policy_add (tm_policy * pol, int allow, const char * list);

/**
 * @brief Evaluate an IPv4 destination and port against the parsed policy.
 * @param pol Policy (in; parsed rules and summary state).
 * @param ip_be Destination (in; big-endian-valued address, 8.8.8.8 is
 *              0x08080808).
 * @param port Destination port (in; host byte order; port 0 must not be used).
 * @return 1 allowed, 0 denied: the first matching rule decides; if no rule
 *         matches, an accept summary denies and a reject summary allows only
 *         addresses outside the BOGONS table. With no p-line at all (saw_any
 *         0), deny (ADR-011).
 * @see tm_policy_bogon4
 */
int tm_policy_allow4 (const tm_policy * pol, uint32_t ip_be, uint16_t port);

/**
 * @brief Test against the private/special-use IPv4 ranges for Tor p summaries.
 *
 * This is the table at
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p:public-ipv4,
 * not a general Internet Assigned Numbers Authority (IANA) special-purpose
 * registry or a safe local-traffic filter.
 * @param ip_be Address (in; big-endian-valued IPv4; first octet in high bits).
 * @return 1 when ip_be matches an entry in the private-range table used by
 *         tm_policy_allow4; 0 otherwise.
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
