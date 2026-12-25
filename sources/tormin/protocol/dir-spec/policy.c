/**
 * @file
 * @brief Exit-policy engine: exitpattern (exit-policy pattern) parsing,
 * ordered first-match rules, and compact-summary defaults.
 *
 * Implements the IPv4 (Internet Protocol version 4) subset used by the p
 * summary
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p) and the
 * descriptor-form accept/reject exitpatterns
 * (docs/torspec/spec/dir-spec/server-descriptor-format.md#item:accept). IPv6
 * addrspecs and dotted IPv4 masks are not parsed. Malformed or unsupported
 * patterns and allocation failures are reported with -1; callers must treat
 * the policy as deny-all on error because rules and summary flags may already
 * have changed - choosing another exit beats sending a stream to a relay that
 * will reject it.
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "policy.h"
#include "../common/util.h"
#include "../common/proto.h"

void
tm_policy_init (tm_policy * pol)
{
    pol->rules = NULL;
    pol->n = pol->cap = 0;
    pol->saw_any      = 0;
}

void
tm_policy_free (tm_policy * pol)
{
    free(pol->rules);
    pol->rules = NULL;
    pol->n = pol->cap = 0;
}

/**
 * @brief Append a value copy of one rule, growing the ordered table
 * geometrically.
 * @param pol Policy (in/out; rules array grown to 16 then doubled).
 * @param rule Rule (in; value-copied; caller keeps its own).
 * @return 0 when appended; -1 on allocation failure, with the old array and
 *         counts unchanged.
 */
static int
rule_push (tm_policy * pol, tm_pol_rule * rule)
{
    if (pol->n == pol->cap)
    {
        int           new_cap = pol->cap ? pol->cap * 2 : 16;
        tm_pol_rule * new_rules =
            tm_realloc(pol->rules, (size_t) new_cap * sizeof *new_rules);
        if (!new_rules)
            return -1;
        pol->rules = new_rules;
        pol->cap   = new_cap;
    }
    pol->rules[pol->n++] = *rule;
    return 0;
}

/**
 * @brief Parse a dotted-quad without requiring NUL termination.
 * @param text Text (in; len bytes; digits and dots only).
 * @param len Byte count (in).
 * @param out Parsed address (out; big-endian-valued uint32 with the first octet
 *            in the high bits and host bits kept; caller masks; untouched on
 *            failure).
 * @return 0 on four complete octets of at most 255; -1 on a stray character,
 *         empty octet, too few or too many octets, or an oversized octet.
 */
static int
parse_ip4 (const char * text, size_t len, uint32_t * out)
{
    unsigned octet[4]  = {0, 0, 0, 0};
    int      octet_idx = 0, dots = 0, digits = 0;
    for (size_t k = 0; k < len; k++)
    {
        char ch = text[k];
        if (ch == '.')
        {
            if (octet_idx >= 3 || digits == 0 || dots != octet_idx)
                return -1;
            octet_idx++;
            dots++;
            digits = 0;
            continue;
        }
        if (ch < '0' || ch > '9')
            return -1;
        octet[octet_idx] = octet[octet_idx] * 10u + (unsigned) (ch - '0');
        if (octet[octet_idx] > 255u)
            return -1;
        digits++;
    }
    if (octet_idx != 3 || digits == 0)
        return -1;
    *out = (octet[0] << 24) | (octet[1] << 16) | (octet[2] << 8) | octet[3];
    return 0;
}

/**
 * @brief Test that a byte slice is non-empty ASCII digits only.
 * @param text Text (in; first n bytes inspected; no NUL required).
 * @param n Byte count (in; 0 is not digits).
 * @return 1 when n is positive and every byte is 0-9; 0 otherwise - strict
 *         digits, so a /bits suffix cannot be silently misread.
 */
static int
all_digits (const char * text, size_t n)
{
    if (!n)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (text[i] < '0' || text[i] > '9')
            return 0;
    return 1;
}

/**
 * @brief Parse one supported IPv4 exitpattern or port-only item into a rule.
 *
 * The accepted address forms are ipv4, ipv4/num_ip4_bits, and * before a
 * colon; without a colon, pattern is a portspec. IPv6 addrspecs and dotted
 * IPv4 masks are rejected. A numeric port 0 is accepted for grammar
 * compatibility, but port_hi == 0 is the wildcard sentinel and port 0 must
 * not be used for connections.
 * @param pattern Pattern text (in; pattern_len-byte slice of one comma-split
 *                list item from a NUL-terminated list).
 * @param pattern_len Byte count (in).
 * @param allow Rule kind (in; 1 accept, 0 reject; stamped into the rule).
 * @param rule Output rule (out; zeroed then filled; on failure it may be
 *             partially filled; a bare or star addrspec leaves has_net 0,
 *             excluding addresses in the BOGONS table).
 * @return 0 when the supported pattern was parsed (inclusive port range; star
 *         means any port); -1 on malformed or unsupported input - the caller
 *         must fail closed.
 */
static int
parse_pattern (const char * pattern, size_t pattern_len, int allow,
               tm_pol_rule * rule)
{
    memset(rule, 0, sizeof *rule);
    rule->allow        = allow;
    const char * colon = NULL;
    /* The last colon splits addr from ports (an IPv4 dotted-quad has no colon
     * of its own beyond the separator). */
    for (size_t i = pattern_len; i-- > 0;)
        if (pattern[i] == ':')
        {
            colon = pattern + i;
            break;
        }
    const char * ports_text;
    size_t       ports_len;
    if (colon)
    {
        ports_text      = colon + 1;
        ports_len       = pattern_len - (size_t) (colon - pattern) - 1;
        size_t addr_len = (size_t) (colon - pattern);
        if (addr_len == 1 && pattern[0] == '*')
        {
            rule->has_net = 0;
        } /* "*:..." == any */
        else
        {
            const char * slash = NULL;
            for (size_t i = 0; i < addr_len; i++)
                if (pattern[i] == '/')
                {
                    slash = pattern + i;
                    break;
                }
            uint32_t ip;
            int      bits = 32;
            if (parse_ip4(pattern,
                          slash ? (size_t) (slash - pattern) : addr_len, &ip))
                return -1;
            if (slash)
            {
                /* Reject malformed or out-of-range prefix lengths instead of
                 * silently treating them as /0 = any-address (CERT INT32-C). */
                uint64_t bits_val;
                if (tm_parse_num(slash + 1,
                                 (size_t) (pattern + addr_len - slash - 1), 0,
                                 32, &bits_val))
                    return -1;
                bits = (int) bits_val;
            }
            uint32_t mask =
                bits == 0
                    ? 0u
                    : (0xFFFFFFFFu
                       << (32 - bits)); /* numeric MSB: first octet in high bits
                                           (policy big-endian convention) */
            rule->has_net = 1;
            rule->net_be  = ip & mask;
            rule->mask_be = mask; /* clear host bits */
        }
    }
    else
    {
        ports_text = pattern;
        ports_len  = pattern_len;
    }
    if (ports_len == 1 && ports_text[0] == '*')
    {
        rule->port_lo = 0;
        rule->port_hi = 0;
        return 0;
    } /* "*"/any port */
    /* portspec: single or range here (lists are split by the caller) */
    const char * dash = NULL;
    for (size_t i = 0; i < ports_len; i++)
        if (ports_text[i] == '-')
        {
            dash = ports_text + i;
            break;
        }
    long lo, hi;
    if (dash)
    {
        size_t lo_len = (size_t) (dash - ports_text),
               hi_len = ports_len - lo_len - 1;
        char tmp[8];
        if (lo_len == 0 || lo_len > 5 || hi_len == 0 || hi_len > 5)
            return -1;
        if (!all_digits(ports_text, lo_len) || !all_digits(dash + 1, hi_len))
            return -1;
        memcpy(tmp, ports_text, lo_len);
        tmp[lo_len] = 0;
        lo          = strtol(tmp, NULL, 10);
        hi          = strtol(dash + 1, NULL, 10);
    }
    else
    {
        char tmp[8];
        if (ports_len == 0 || ports_len > 5)
            return -1;
        if (!all_digits(ports_text, ports_len))
            return -1;
        memcpy(tmp, ports_text, ports_len);
        tmp[ports_len] = 0;
        lo = hi = strtol(tmp, NULL, 10);
    }
    if (lo < 0 || hi > 65535 || lo > hi)
        return -1;
    rule->port_lo = (uint16_t) lo;
    rule->port_hi = (uint16_t) hi;
    return 0;
}

int
tm_policy_add (tm_policy * pol, int allow, const char * list)
{
    if (!list)
        return -1;
    pol->saw_any = 1;
    pol->mode = allow ? 0 : 1; /* compact summary style (last list-kind wins) */
    const char * cur = list;
    for (;;)
    {
        const char * end = strchr(cur, ',');
        size_t       len = end ? (size_t) (end - cur) : strlen(cur);
        while (len && (cur[0] == ' '))
        {
            cur++;
            len--;
        }
        while (len && (cur[len - 1] == ' ' || cur[len - 1] == '\r' ||
                       cur[len - 1] == '\n'))
            len--;
        tm_pol_rule rule;
        if (len == 0)
        {
            if (!end)
                break;
            cur = end + 1;
            continue;
        }
        if (parse_pattern(cur, len, allow, &rule))
            return -1;
        if (rule_push(pol, &rule))
            return -1;
        if (!end)
            break;
        cur = end + 1;
    }
    return 0;
}

/**
 * @brief Private/special-use IPv4 ranges for the Tor p-summary calculation.
 *
 * This table mirrors
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p:public-ipv4;
 * it is not a general IANA special-purpose registry. net is big-endian-valued;
 * bits is the prefix length used to construct the mask. These ranges are
 * excluded from bare/star rules and the reject-summary fallback.
 */
static const struct
{
    uint32_t net;
    int      bits;
} BOGONS[] = {
    {0x00000000u, 8},  /* RFC791 3.2 "This Network"            */
    {0x0A000000u, 8},  /* RFC1918                              */
    {0xAC100000u, 12}, /* RFC1918                              */
    {0xC0A80000u, 16}, /* RFC1918                              */
    {0x64400000u, 10}, /* RFC6598 Shared Address Space         */
    {0x7F000000u, 8},  /* RFC1122 loopback                     */
    {0xA9FE0000u, 16}, /* RFC3927 link-local                   */
    {0xC0000000u, 24}, /* RFC6890 IETF Protocol Assignments    */
    {0xC0000200u, 24}, /* RFC5737 TEST-NET-1 (192.0.2.0)     */
    {0xC6336400u, 24}, /* RFC5737 TEST-NET-2 (198.51.100.0)  */
    {0xCB007100u, 24}, /* RFC5737 TEST-NET-3 (203.0.113.0)     */
    {0xC6120000u, 15}, /* RFC2544 benchmarking (198.18.0.0/15)  */
    {0xC01FC400u, 24}, /* RFC7535 AS112-v4                     */
    {0xC0AF3000u, 24}, /* RFC5734 AS112 direct                 */
    {0xFFFFFFFFu, 32}, /* RFC919 limited broadcast             */
};

int
tm_policy_bogon4 (uint32_t ip_be)
{
    for (size_t i = 0; i < sizeof BOGONS / sizeof BOGONS[0]; i++)
    {
        uint32_t mask =
            BOGONS[i].bits == 0 ? 0u : (0xFFFFFFFFu << (32 - BOGONS[i].bits));
        if ((ip_be & mask) == (BOGONS[i].net & mask))
            return 1;
    }
    return 0;
}

/**
 * @brief Test one rule against a destination address and port.
 * @param rule Parsed rule (in; port range plus optional net and mask).
 * @param ip_be Destination (in; big-endian-valued IPv4).
 * @param port Destination port (in; host byte order).
 * @return 1 when the rule matches: port is inside the inclusive range, or
 *         port_hi == 0 selects any port; an explicit network must match
 *         net_be under mask_be. A rule without an explicit network rejects
 *         addresses in the BOGONS table. 0 otherwise.
 */
static int
rule_match (const tm_pol_rule * rule, uint32_t ip_be, uint16_t port)
{
    if (rule->port_hi && (port < rule->port_lo || port > rule->port_hi))
        return 0;
    if (rule->has_net)
    {
        if ((ip_be & rule->mask_be) != rule->net_be)
            return 0;
    }
    else if (tm_policy_bogon4(ip_be))
    {
        return 0; /* no explicit network = public IPv4 only */
    }
    return 1;
}

int
tm_policy_allow4 (const tm_policy * pol, uint32_t ip_be, uint16_t port)
{
    if (!pol->saw_any)
        return 0; /* no policy lines: not an exit */
    for (int i = 0; i < pol->n; i++)
        if (rule_match(&pol->rules[i], ip_be, port))
            return pol->rules[i].allow;
    /* No ordered rule matched. A reject summary (mode 1) allows only addresses
     * outside BOGONS; an accept summary denies. Bare/star rules exclude
     * BOGONS, while explicit network rules use their mask. See ADR-011 and
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md
     * (#item:p:public-ipv4). */
    if (pol->mode == 1)
        return !tm_policy_bogon4(ip_be);
    return 0;
}

int
tm_policy_allows_public_port (const tm_policy * pol, uint16_t port)
{
    /* 8.8.8.8: public IPv4 probe */
    return tm_policy_allow4(pol, 0x08080808u, port);
}
