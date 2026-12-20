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
    int      allow;            /* 1 = accept rule, 0 = reject rule */
    int      has_net;          /* explicit addrspec present */
    uint32_t net_be, mask_be;  /* network + mask, big-endian bits */
    uint16_t port_lo, port_hi; /* port range, inclusive; phi==0 means "*" */
} tm_pol_rule;

typedef struct
{
    tm_pol_rule * rules;
    int           n, cap;
    int           saw_any; /* at least one p-line parsed */
    int mode; /* 0 = accept-list default-closed, 1 = reject-list default-open */
} tm_policy;

/* empty policy (rules table starts NULL); pol out: zeroed fields,
 * valid input to add/free/allow4 */
void tm_policy_init (tm_policy * pol);
/* release the ordered rule table; pol out: zeroed (n/cap/saw_any reset) */
void tm_policy_free (tm_policy * pol);
/* parses one "p accept|reject <list>" line's argument list (allow selects
 * the verdict). pol in/out: rules appended in document order, mode set
 * from this line's kind; list in: comma-separated exitpatterns (may
 * contain an addrspec prefix). Returns 0 on success, -1 on malformed
 * input (fail closed — caller must treat the exit as allowing nothing)
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p) */
int tm_policy_add (tm_policy * pol, int allow, const char * list);
/* evaluate an IPv4 destination against the policy; pol in: parsed
 * rules, ip_be in: big-endian-valued address (8.8.8.8 = 0x08080808),
 * port in: destination port. Returns 1 allowed, 0 denied. No p-lines
 * at all (saw_any==0): non-exit, deny (docs/decisions/ADR-011) */
int tm_policy_allow4 (const tm_policy * pol, uint32_t ip_be, uint16_t port);
/* true for IPv4 special-use/private space rejected by the compact form;
 * ip_be in: big-endian-valued address. Returns 1 bogon, 0 public */
int tm_policy_bogon4 (uint32_t ip_be);
/* convenience: does the policy allow "port" for SOME public address
 * (path-selection filter). pol in: parsed rules; port in: candidate.
 * Returns 1/0 — same verdict as tm_policy_allow4 for a public probe */
int tm_policy_allows_public_port (const tm_policy * pol, uint16_t port);
#endif
