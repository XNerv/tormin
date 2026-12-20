/**
 * @file
 * @brief Exit policy engine: the published summary and the ordered exact rules.
 * Every scenario states which clause of which page it pins down; the paths
 * resolve into the vendored clone, chiefly
 * docs/torspec/spec/dir-spec/server-descriptor-format.md:312 for accept/reject
 * and docs/torspec/spec/dir-spec/computing-microdescriptors.md:168-198 for the
 * IPv4 summary, with ADR-011 for the guess-then-learn behaviour. Getting these
 * wrong silently mis-routes streams or leaks them to private space, so the
 * private, bogon and TEST-NET ranges are asserted closed rather than
 * assumed. */
#include <string.h>
#include "../test.h"
#include "../../sources/tormin/protocol/dir-spec/policy.h"

/** @brief Build a 4-octet IPv4 address in network order from four decimal
 * strings, so the policy tables below read as addresses rather than hex. */
static uint32_t
ip (const char * oct1, const char * oct2, const char * oct3, const char * oct4)
{
    return ((uint32_t) atoi(oct1) << 24) | ((uint32_t) atoi(oct2) << 16) |
           ((uint32_t) atoi(oct3) << 8) | (uint32_t) atoi(oct4);
}

/** @brief An accept-summary opens exactly the listed ports and closes
 * everything
 * else, keeps private, bogon and RFC 5737 TEST-NET space closed even when a
 * summary line names it, and still treats 192.2.0.0 as public; a reject-summary
 * closes only what it lists.
 * The published p line is a hint the client may guess with, never an authority
 * (ADR-011), which is why the exact-rule cases live separately. */
static void
t_summaries (void)
{
    /* docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p:
     * the md "p" line is a port SUMMARY for "most addresses" - accept
     * lists open ports (default closed); reject lists closed ports over
     * an open default (item:p:approximate). */
    SCENARIO("an accept-summary microdescriptor opens exactly its listed ports "
             "to public space");
    tm_policy pol;
    GIVEN("a policy from a microdescriptor line 'p accept 80,443,1024-65535'")
    {
        tm_policy_init(&pol);
        T_CHECK(tm_policy_add(&pol, 1, "80,443,1024-65535") == 0);
    }
    WHEN("public destinations are probed")
    {
        THEN("listed ports are open")
        {
            T_CHECK(tm_policy_allow4(&pol, ip("8", "8", "8", "8"), 80));
            T_CHECK(tm_policy_allow4(&pol, ip("8", "8", "8", "8"), 443));
            T_CHECK(tm_policy_allow4(&pol, ip("203", "0", "114", "9"), 9999));
        }
        AND("unlisted ports are closed")
        {
            T_CHECK(!tm_policy_allow4(&pol, ip("8", "8", "8", "8"), 25));
            T_CHECK(!tm_policy_allow4(&pol, ip("8", "8", "8", "8"), 137));
        }
        THEN("private space stays closed even on open ports")
        {
            /* the compact form's implicit non-bogon domain:
             * computing-microdescriptors.md#item:p:public-ipv4 */
            T_CHECK(!tm_policy_allow4(&pol, ip("10", "0", "0", "5"), 80));
            T_CHECK(!tm_policy_allow4(&pol, ip("127", "0", "0", "1"), 443));
            T_CHECK(!tm_policy_allow4(&pol, ip("192", "168", "1", "1"), 8080));
            /* the documentation spaces, RFC5737 TEST-NET-1/2/3: each one is
             * private for this computation - a past table held 192.2.0.0 and
             * 198.18.0.0 instead of TEST-NET-1/2 and silently treated the
             * real documentation nets as public */
            T_CHECK(!tm_policy_allow4(&pol, ip("192", "0", "2", "123"), 80));
            T_CHECK(!tm_policy_allow4(&pol, ip("198", "51", "100", "7"), 80));
            T_CHECK(!tm_policy_allow4(&pol, ip("203", "0", "113", "9"), 443));
            AND("192.2.0.0 is not special: it stays public")
            {
                T_CHECK(tm_policy_allow4(&pol, ip("192", "2", "0", "1"), 80));
            }
        }
    }
    tm_policy_free(&pol);

    SCENARIO("a reject-summary microdescriptor closes only its listed ports");
    GIVEN("a policy from 'p reject 25,135-139'")
    {
        tm_policy_init(&pol);
        T_CHECK(tm_policy_add(&pol, 0, "25,135-139") == 0);
    }
    WHEN("public destinations are probed")
    {
        THEN("listed ports are closed, everything else open")
        {
            T_CHECK(!tm_policy_allow4(&pol, ip("93", "184", "216", "34"), 25));
            T_CHECK(!tm_policy_allow4(&pol, ip("93", "184", "216", "34"), 137));
            T_CHECK(tm_policy_allow4(&pol, ip("93", "184", "216", "34"), 80));
        }
        THEN("private space still closed (summary is for most addresses)")
        {
            T_CHECK(!tm_policy_allow4(&pol, ip("172", "16", "5", "5"), 80));
        }
    }
    tm_policy_free(&pol);
}

/** @brief The ordered exitpatterns answer by first match: host bits outside the
 * prefix are disregarded, port 0 is accepted as a literal, and 0/0 matches
 * every
 * address, so a rule list ending in 0/0 is a policy, not a fallback.
 * This is the authority the summary may only guess at
 * (docs/torspec/spec/dir-spec/server-descriptor-format.md:312). */
static void
t_exact_rules (void)
{
    /* docs/torspec/spec/dir-spec/server-descriptor-format.md#item:accept:
     * ordered exitpatterns, first match decides; addrspecs with host bits
     * set MUST be accepted with the bits disregarded; port 0 accepted. */
    SCENARIO(
        "explicit address rules win over the summary in first-match order");
    tm_policy pol;
    GIVEN("an IPv4 /24 reject followed by an all-port accept")
    {
        /* descriptor-form patterns: addr/nn:ports, ordered first-match */
        tm_policy_init(&pol);
        T_CHECK(tm_policy_add(&pol, 0, "198.51.100.0/24:*") == 0);
        T_CHECK(tm_policy_add(&pol, 1, "1-65535") == 0);
    }
    WHEN("probing inside and outside the rejected subnet")
    {
        THEN("the /24 is closed on every port")
        {
            T_CHECK(!tm_policy_allow4(&pol, ip("198", "51", "100", "7"), 80));
            T_CHECK(!tm_policy_allow4(&pol, ip("198", "51", "100", "7"), 9999));
        }
        AND("elsewhere the accept rule opens everything public")
        {
            T_CHECK(tm_policy_allow4(&pol, ip("203", "0", "114", "7"), 80));
        }
    }
    tm_policy_free(&pol);

    SCENARIO("host bits in a rejected subnet are disregarded, and port 0 is "
             "tolerated");
    GIVEN("an entry written with stray host bits: 'reject 127.0.0.1/8:*'")
    {
        tm_policy_init(&pol);
        /* server-descriptor-format.md#item:accept: "MUST be accepted (the
         * erroneously set bits being disregarded)" */
        T_CHECK(tm_policy_add(&pol, 0, "127.0.0.1/8:*") == 0);
        T_CHECK(tm_policy_add(&pol, 1, "1-65535") == 0);
    }
    WHEN("a loopback address is probed")
    {
        THEN("the rule matches the whole /8, not just .1")
        {
            T_CHECK(!tm_policy_allow4(&pol, ip("127", "255", "0", "2"), 80));
        }
    }
    GIVEN("a pattern using port 0")
    {
        tm_policy_free(&pol);
        tm_policy_init(&pol);
        /* the note under portspec: accept 0, never generate it */
        T_CHECK(tm_policy_add(&pol, 1, "0") == 0);
    }
    THEN("port 0 parses without error")
    {
        T_CHECK(pol.n == 1 && pol.rules[0].port_lo == 0 &&
                pol.rules[0].port_hi == 0);
    }
    tm_policy_free(&pol);
}

/** @brief The engine defaults to deny: an empty or unparsable policy closes
 * every port, and no rule can reopen private or loopback space, so a malformed
 * descriptor never turns a relay into an open proxy.
 * Fail-closed per ADR-015. */
static void
t_safety (void)
{
    SCENARIO("a malformed policy fails closed instead of falling open");
    tm_policy pol;
    GIVEN("policies with broken patterns")
    {
        tm_policy_init(&pol);
        THEN("garbage after the keyword is rejected")
        {
            T_CHECK(tm_policy_add(&pol, 1, "banana") != 0);
        }
        THEN("out-of-range ports and masks are rejected")
        {
            tm_policy_free(&pol);
            tm_policy_init(&pol);
            T_CHECK(tm_policy_add(&pol, 1, "70000") != 0);
            tm_policy_free(&pol);
            tm_policy_init(&pol);
            T_CHECK(tm_policy_add(&pol, 1, "1.2.3.4/33:80") != 0);
            tm_policy_free(&pol);
            tm_policy_init(&pol);
            /* the strict parser must not turn junk into atoi's silent 0
             * (= /0, the whole address space): the pattern is rejected */
            T_CHECK(tm_policy_add(&pol, 1, "1.2.3.4/abc:80") != 0);
        }
    }
    WHEN("a microdescriptor had no p-line at all")
    {
        tm_policy_free(&pol);
        tm_policy_init(&pol);
        THEN("nothing is allowed - it is not an exit")
        {
            T_CHECK(!tm_policy_allow4(&pol, ip("8", "8", "8", "8"), 80));
        }
    }
    tm_policy_free(&pol);
}

/** @brief Run the three exit-policy scenarios: published summaries, ordered
 * exact
 * rules and the default-deny safety properties. */
void
tm_tests_run (void)
{
    t_summaries();
    t_exact_rules();
    t_safety();
}
T_MAIN()
