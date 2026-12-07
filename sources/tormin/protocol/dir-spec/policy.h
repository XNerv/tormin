/* tormin - exit policy evaluation
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p, matching
 * rules from
 * docs/torspec/spec/dir-spec/server-descriptor-format.md#item:accept).
 *
 * Microdescriptors carry a compact port SUMMARY (item:p: "p accept|reject
 * PortList", at most once, for most addresses): an accept summary means
 * "those ports open to public space" (default closed); a reject summary
 * means "those ports closed everywhere else" (default open). Exact
 * descriptor-form exitpatterns (server-descriptor-format.md#item:accept)
 * use ordered first-match rules with default-accept. Entries with an
 * explicit addrspec are honored in document order before either default. */
#ifndef TORMIN_POLICY_H
#define TORMIN_POLICY_H
#include <stdint.h>

typedef struct
{
    int      allow;           /* 1 = accept rule, 0 = reject rule */
    int      has_net;         /* explicit addrspec present */
    uint32_t net_be, mask_be; /* network + mask, big-endian bits */
    uint16_t plo, phi;        /* port range, inclusive; phi==0 means "*" */
} tm_pol_rule;

typedef struct
{
    tm_pol_rule * r;
    int           n, cap;
    int           saw_any; /* at least one p-line parsed */
    int mode; /* 0 = accept-list default-closed, 1 = reject-list default-open */
    int default_rule;
} tm_policy;

void tm_policy_init (tm_policy * p);
void tm_policy_free (tm_policy * p);
/* parses one "p accept|reject <list>" line's argument list (kw selects the
 * verdict). Returns 0 on success, -1 on malformed input (fail closed). */
int tm_policy_add (tm_policy * p, int allow, const char * list);
/* evaluate an IPv4 destination against the policy. Returns 1 allowed.
 * No p-lines at all (saw_any==0): non-exit, deny. */
int tm_policy_allow4 (const tm_policy * p, uint32_t ip_be, uint16_t port);
/* true for IPv4 special-use/private space rejected by the compact form */
int tm_policy_bogon4 (uint32_t ip_be);
/* convenience: does the policy allow "port" for SOME public address
 * (path-selection filter). */
int tm_policy_allows_public_port (const tm_policy * p, uint16_t port);
#endif
