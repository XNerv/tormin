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
tm_policy_init (tm_policy * p)
{
    p->r = NULL;
    p->n = p->cap = 0;
    p->saw_any    = 0;
}

void
tm_policy_free (tm_policy * p)
{
    free(p->r);
    p->r = NULL;
    p->n = p->cap = 0;
}

static int
rule_push (tm_policy * p, tm_pol_rule * x)
{
    if (p->n == p->cap)
    {
        int           nc = p->cap ? p->cap * 2 : 16;
        tm_pol_rule * nr = tm_realloc(p->r, (size_t) nc * sizeof *nr);
        if (!nr)
            return -1;
        p->r   = nr;
        p->cap = nc;
    }
    p->r[p->n++] = *x;
    return 0;
}

/* dotted-quad -> big-endian-valued uint32 (host bits kept; caller masks) */
static int
parse_ip4 (const char * s, size_t len, uint32_t * out)
{
    unsigned q[4] = {0, 0, 0, 0};
    int      i = 0, dots = 0, digits = 0;
    for (size_t k = 0; k < len; k++)
    {
        char c = s[k];
        if (c == '.')
        {
            if (i >= 3 || digits == 0 || dots != i)
                return -1;
            i++;
            dots++;
            digits = 0;
            continue;
        }
        if (c < '0' || c > '9')
            return -1;
        q[i] = q[i] * 10u + (unsigned) (c - '0');
        if (q[i] > 255u)
            return -1;
        digits++;
    }
    if (i != 3 || digits == 0)
        return -1;
    *out = (q[0] << 24) | (q[1] << 16) | (q[2] << 8) | q[3];
    return 0;
}

static int
all_digits (const char * s, size_t n)
{
    if (!n)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9')
            return 0;
    return 1;
}

/* one exitpattern: [addspec:]portspec (server-descriptor-format.md#item:accept
 * grammar). Port 0 is accepted but never generated (that page's note). */
static int
parse_pattern (const char * s, size_t sl, int allow, tm_pol_rule * x)
{
    memset(x, 0, sizeof *x);
    x->allow           = allow;
    const char * colon = NULL;
    /* the LAST top-level colon splits addr from ports (IPv4 dotted-quad has
     * no colon of its own beyond the separator) */
    for (size_t i = sl; i-- > 0;)
        if (s[i] == ':')
        {
            colon = s + i;
            break;
        }
    const char * ps;
    size_t       pl;
    if (colon)
    {
        ps        = colon + 1;
        pl        = sl - (size_t) (colon - s) - 1;
        size_t al = (size_t) (colon - s);
        if (al == 1 && s[0] == '*')
        {
            x->has_net = 0;
        } /* "*:..." == any */
        else
        {
            const char * slash = NULL;
            for (size_t i = 0; i < al; i++)
                if (s[i] == '/')
                {
                    slash = s + i;
                    break;
                }
            uint32_t ip;
            int      bits = 32;
            if (parse_ip4(s, slash ? (size_t) (slash - s) : al, &ip))
                return -1;
            if (slash)
            {
                /* strict digits only: "1.2.3.4/abc" must fail closed, not
                   atoi's silent 0 = /0 = any-address (CERT INT32-C) */
                uint64_t bv;
                if (tm_parse_num(slash + 1, (size_t) (s + al - slash - 1), 0,
                                 32, &bv))
                    return -1;
                bits = (int) bv;
            }
            uint32_t mask =
                bits == 0
                    ? 0u
                    : (0xFFFFFFFFu
                       << (32 - bits)); /* numeric MSB: octet0 in high bits
                                           (tm_ip4_parse convention) */
            x->has_net = 1;
            x->net_be  = ip & mask;
            x->mask_be = mask; /* clear host bits */
        }
    }
    else
    {
        ps = s;
        pl = sl;
    }
    if (pl == 1 && ps[0] == '*')
    {
        x->plo = 0;
        x->phi = 0;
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
    long a, b;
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
        a       = strtol(tmp, NULL, 10);
        b       = strtol(dash + 1, NULL, 10);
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
        a = b = strtol(tmp, NULL, 10);
    }
    if (a < 0 || b > 65535 || a > b)
        return -1;
    x->plo = (uint16_t) a;
    x->phi = (uint16_t) b;
    return 0;
}

int
tm_policy_add (tm_policy * p, int allow, const char * list)
{
    if (!list)
        return -1;
    p->saw_any = 1;
    p->mode = allow ? 0 : 1; /* compact summary style (last list-kind wins) */
    const char * s = list;
    for (;;)
    {
        const char * e   = strchr(s, ',');
        size_t       len = e ? (size_t) (e - s) : strlen(s);
        while (len && (s[0] == ' '))
        {
            s++;
            len--;
        }
        while (len &&
               (s[len - 1] == ' ' || s[len - 1] == '\r' || s[len - 1] == '\n'))
            len--;
        tm_pol_rule x;
        if (len == 0)
        {
            if (!e)
                break;
            s = e + 1;
            continue;
        }
        if (parse_pattern(s, len, allow, &x))
            return -1;
        if (rule_push(p, &x))
            return -1;
        if (!e)
            break;
        s = e + 1;
    }
    return 0;
}

/* computing-microdescriptors.md#item:p:public-ipv4 — the private-use list
 * the compact accept form implicitly excludes. */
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
    {0xC0020000u, 24}, /* RFC5737 TEST-NET-1                   */
    {0xC6120000u, 24}, /* RFC5737 TEST-NET-2                   */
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

static int
rule_match (const tm_pol_rule * x, uint32_t ip_be, uint16_t port)
{
    if (x->phi && (port < x->plo || port > x->phi))
        return 0;
    if (x->has_net)
    {
        if ((ip_be & x->mask_be) != x->net_be)
            return 0;
    }
    else if (tm_policy_bogon4(ip_be))
    {
        return 0; /* bare addrspec = "every public IPv4" */
    }
    return 1;
}

int
tm_policy_allow4 (const tm_policy * p, uint32_t ip_be, uint16_t port)
{
    if (!p->saw_any)
        return 0; /* no policy lines: not an exit */
    for (int i = 0; i < p->n; i++)
        if (rule_match(&p->r[i], ip_be, port))
            return p->r[i].allow;
    /* No ordered rule matched. For a compact accept summary, the listed
     * ports are open to public space; anything else is closed. For a
     * compact reject summary (item:p), the listed ports are closed and
     * everything else is open "to most addresses" - so allow unless the
     * address is private-use space (item:p:public-ipv4). See ADR-011. */
    if (p->mode == 1)
        return !tm_policy_bogon4(ip_be);
    return 0;
}

int
tm_policy_allows_public_port (const tm_policy * p, uint16_t port)
{
    return tm_policy_allow4(p, 0x08080808u, port); /* 8.8.8.8: public proxy */
}
