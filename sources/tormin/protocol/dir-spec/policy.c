/* tormin - exit policy evaluation. See policy.h for the spec anchors.
 *
 * Fail-closed by design: a malformed pattern yields -1 and the caller must
 * treat the exit as allowing nothing (choosing another exit beats sending a
 * stream a relay will reject with REASON_EXITPOLICY). */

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

/* append a copy of rule to pol's ordered table (pol in/out: growing
 * array; rule in: value-copied). Returns 0, -1 on OOM */
static int
rule_push (tm_policy * pol, tm_pol_rule * rule)
{
    if (pol->n == pol->cap)
    {
        int           nc = pol->cap ? pol->cap * 2 : 16;
        tm_pol_rule * nr = tm_realloc(pol->rules, (size_t) nc * sizeof *nr);
        if (!nr)
            return -1;
        pol->rules = nr;
        pol->cap   = nc;
    }
    pol->rules[pol->n++] = *rule;
    return 0;
}

/* dotted-quad -> big-endian-valued uint32 (host bits kept; caller masks).
 * text in: len bytes (no NUL required), out out: parsed address.
 * Returns 0 on four complete octets, -1 otherwise */
static int
parse_ip4 (const char * text, size_t len, uint32_t * out)
{
    unsigned octet[4] = {0, 0, 0, 0};
    int      oct = 0, dots = 0, digits = 0;
    for (size_t k = 0; k < len; k++)
    {
        char c = text[k];
        if (c == '.')
        {
            if (oct >= 3 || digits == 0 || dots != oct)
                return -1;
            oct++;
            dots++;
            digits = 0;
            continue;
        }
        if (c < '0' || c > '9')
            return -1;
        octet[oct] = octet[oct] * 10u + (unsigned) (c - '0');
        if (octet[oct] > 255u)
            return -1;
        digits++;
    }
    if (oct != 3 || digits == 0)
        return -1;
    *out = (octet[0] << 24) | (octet[1] << 16) | (octet[2] << 8) | octet[3];
    return 0;
}

/* 1 if text[0..n) is non-empty and all ASCII digits (n in: count) */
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

/* one exitpattern: [addspec:]portspec (server-descriptor-format.md#item:accept
 * grammar). Port 0 is accepted but never generated (that page's note).
 * pattern in: sl bytes of one list item; allow in: 1 accept, 0 reject;
 * rule out: zeroed then filled. Returns 0, -1 malformed (fail closed) */
static int
parse_pattern (const char * pattern, size_t sl, int allow, tm_pol_rule * rule)
{
    memset(rule, 0, sizeof *rule);
    rule->allow        = allow;
    const char * colon = NULL;
    /* the LAST top-level colon splits addr from ports (IPv4 dotted-quad has
     * no colon of its own beyond the separator) */
    for (size_t i = sl; i-- > 0;)
        if (pattern[i] == ':')
        {
            colon = pattern + i;
            break;
        }
    const char * ps;
    size_t       pl;
    if (colon)
    {
        ps        = colon + 1;
        pl        = sl - (size_t) (colon - pattern) - 1;
        size_t al = (size_t) (colon - pattern);
        if (al == 1 && pattern[0] == '*')
        {
            rule->has_net = 0;
        } /* "*:..." == any */
        else
        {
            const char * slash = NULL;
            for (size_t i = 0; i < al; i++)
                if (pattern[i] == '/')
                {
                    slash = pattern + i;
                    break;
                }
            uint32_t ip;
            int      bits = 32;
            if (parse_ip4(pattern, slash ? (size_t) (slash - pattern) : al,
                          &ip))
                return -1;
            if (slash)
            {
                /* strict digits only: "1.2.3.4/abc" must fail closed, not
                   atoi's silent 0 = /0 = any-address (CERT INT32-C) */
                uint64_t bv;
                if (tm_parse_num(slash + 1, (size_t) (pattern + al - slash - 1),
                                 0, 32, &bv))
                    return -1;
                bits = (int) bv;
            }
            uint32_t mask =
                bits == 0
                    ? 0u
                    : (0xFFFFFFFFu
                       << (32 - bits)); /* numeric MSB: octet0 in high bits
                                           (tm_ip4_parse convention) */
            rule->has_net = 1;
            rule->net_be  = ip & mask;
            rule->mask_be = mask; /* clear host bits */
        }
    }
    else
    {
        ps = pattern;
        pl = sl;
    }
    if (pl == 1 && ps[0] == '*')
    {
        rule->plo = 0;
        rule->phi = 0;
        return 0;
    } /* "*"/any port */
    /* portspec: single or range here (lists are split by the caller) */
    const char * dash = NULL;
    for (size_t i = 0; i < pl; i++)
        if (ps[i] == '-')
        {
            dash = ps + i;
            break;
        }
    long lo, hi;
    if (dash)
    {
        size_t n1 = (size_t) (dash - ps), n2 = pl - n1 - 1;
        char   tmp[8];
        if (n1 == 0 || n1 > 5 || n2 == 0 || n2 > 5)
            return -1;
        if (!all_digits(ps, n1) || !all_digits(dash + 1, n2))
            return -1;
        memcpy(tmp, ps, n1);
        tmp[n1] = 0;
        lo      = strtol(tmp, NULL, 10);
        hi      = strtol(dash + 1, NULL, 10);
    }
    else
    {
        char tmp[8];
        if (pl == 0 || pl > 5)
            return -1;
        if (!all_digits(ps, pl))
            return -1;
        memcpy(tmp, ps, pl);
        tmp[pl] = 0;
        lo = hi = strtol(tmp, NULL, 10);
    }
    if (lo < 0 || hi > 65535 || lo > hi)
        return -1;
    rule->plo = (uint16_t) lo;
    rule->phi = (uint16_t) hi;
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

/* computing-microdescriptors.md#item:p:public-ipv4 — the private-use list
 * the compact accept form implicitly excludes. net is big-endian-valued;
 * bits is the prefix length matched with a mask of that width. */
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

/* 1 if rule matches the destination (rule in: one parsed pattern;
 * ip_be in: big-endian-valued IPv4; port in: destination port). Bare
 * addrspec means "every public IPv4" (item:p:public-ipv4) */
static int
rule_match (const tm_pol_rule * rule, uint32_t ip_be, uint16_t port)
{
    if (rule->phi && (port < rule->plo || port > rule->phi))
        return 0;
    if (rule->has_net)
    {
        if ((ip_be & rule->mask_be) != rule->net_be)
            return 0;
    }
    else if (tm_policy_bogon4(ip_be))
    {
        return 0; /* bare addrspec = "every public IPv4" */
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
    /* No ordered rule matched. For a compact accept summary, the listed
     * ports are open to public space; anything else is closed. For a
     * compact reject summary (item:p), the listed ports are closed and
     * everything else is open "to most addresses" - so allow unless the
     * address is private-use space (item:p:public-ipv4). See ADR-011. */
    if (pol->mode == 1)
        return !tm_policy_bogon4(ip_be);
    return 0;
}

int
tm_policy_allows_public_port (const tm_policy * pol, uint16_t port)
{
    return tm_policy_allow4(pol, 0x08080808u, port); /* 8.8.8.8: public proxy */
}
