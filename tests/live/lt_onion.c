/**
 * @file
 * @brief PHASE B live acceptance on the real Tor network: reach the acceptance
 * onion service over v3 and read an HTTP page through it.
 * The client connects to the published acceptance service on port 80, sends
 * "GET / HTTP/1.0" and requires an HTTP response line plus a non-empty body;
 * the
 * pipeline contract is the onion API in include/tormin/tormin.h and the failing
 * stage (fetch, decrypt, rendezvous, intro, handshake, stream) is printed
 * verbatim. Registered with ctest only under -DTORMIN_LIVE=ON, like lt_live.
 * Two rules keep a live cycle cheap and legible: the run spends AT MOST
 * LT_PROBE_MAX HSDir attempts - the ranked ring of [WHERE-HSDESC], never the
 * fallback sweep (docs/torspec/spec/rend-spec/deriving-keys.md:151-192) - and
 * at
 * most LT_BUDGET_MS of wall clock in total; and at exit it prints the per-stage
 * table the engine accumulated, so the last thing a run says is where its
 * milliseconds went. With -v the engine also narrates every attempt stage by
 * stage on stderr, which is what tells a stall from a refusal. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../test.h"
#include "tormin/tormin.h"
#include "../../sources/tormin/protocol/common/util.h" /* tm_argc via test.h */

/** @brief Declare the fetch-budget setter of the library: one wall-clock
 * deadline
 * in milliseconds for every attempt of this run.
 * The definition lives in sources/tormin/protocol/rend-spec/rend_client.c;
 * these
 * fetch diagnostics are library-internal by docs/CODING_STYLE.md rule 10 and
 * their home rend_client.h is not owned by the author of this file, so the
 * prototypes are stated here instead of edited in there. Returns 0 when the
 * engine accepts the value. */
int tm_hs_fetch_set_budget (int ms); /* one deadline for every attempt */
/** @brief Declare the probe-cap setter of the library: how many HSDir attempts
 * a
 * run may make, ranked candidates only, never the fallback sweep.
 * See the block above for why the prototype is stated here; returns 0 when the
 * engine accepts the cap. */
int tm_hs_fetch_set_probe_cap (int n); /* attempts per run, ranked only */
/** @brief Declare the stats reset of the library: forget the stage counters of
 * a
 * previous run before starting a new one.
 * See the block above for why the prototype is stated here. */
void tm_hs_fetch_stats_reset (void); /* forget a previous run */
/** @brief Declare the stats reader of the library: row i of the per-stage
 * table,
 * name, count, total milliseconds and worst-case milliseconds, returning -1
 * past
 * the last row so the caller can iterate to exhaustion.
 * See the block above for why the prototype is stated here; this is what
 * print_stage_table() walks at exit. */
int tm_hs_fetch_stats (int row, const char ** name, long * count,
                       long long * total_ms,
                       long long * max_ms); /* row i of the table, -1 past it */

#define ONION_ADDR                                                             \
    "torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion"
/* 210 s for the whole cycle: the watchdog gets 240 */
#define LT_BUDGET_MS 210000
#define LT_PROBE_MAX 3 /* HSDirs probed per run, top-ranked candidates only */
#define LT_BOOTSTRAP_MS                                                        \
    60000 /* one bootstrap attempt, still inside the budget */
#define LT_MIN_START_MS                                                        \
    15000 /* never start a phase with less than this left                      \
           */
#define LT_PAGE_MAX (1024 * 1024) /* the delimited page may grow to 1 MiB */

static char * http_resp; /* accumulating response; grown as pages arrive */
static size_t http_resp_cap;

static int64_t g_run0; /* GetTickCount64() at the start of the run */

/** @brief Milliseconds of the run budget that are still unspent, never below 1
 * so
 * a caller can hand the value to a timeout without turning a dead run into an
 * infinite one. */
static int64_t
lt_left_ms (void)
{
    int64_t left =
        (int64_t) LT_BUDGET_MS - (int64_t) (GetTickCount64() - g_run0);
    return left < 1 ? 1 : left;
}

/** @brief A timeout to pass to one blocking call: the lesser of the cap and
 * what
 * is left of the run budget, so no phase is ever started with less time than
 * the
 * run has left. */
static int
lt_ms (int cap_ms)
{
    int64_t left = lt_left_ms();
    return (int) (left < (int64_t) cap_ms ? left : (int64_t) cap_ms);
}

/** @brief Print the exit report: what each stage of the fetch attempts cost in
 * total, on average and at its worst, how many attempts ran against the budget
 * and probe cap, and the wall clock the run consumed.
 * This is the last thing a live cycle prints, so a stall is attributable
 * without
 * rerunning under -v. */
static void
print_stage_table (int attempts)
{
    const char * name;
    long         count;
    long long    total, max;
    int          i;
    printf("\n   --- fetch stage summary (%d onion attempt(s), budget %d ms, "
           "at most %d HSDir(s) probed) ---\n",
           attempts, LT_BUDGET_MS, LT_PROBE_MAX);
    printf("   %-18s %5s %10s %9s %9s\n", "stage", "n", "total_ms", "avg_ms",
           "max_ms");
    for (i = 0; tm_hs_fetch_stats(i, &name, &count, &total, &max) == 0; i++)
    {
        printf("   %-18s %5ld %10lld %9lld %9lld\n", name, count, total,
               count ? total / (long long) count : 0LL, max);
    }
    printf("   wall clock this run: %lld ms\n",
           (long long) (GetTickCount64() - g_run0));
}

/** @brief Live acceptance: bootstrap a consensus, then attempt the v3
 * rendezvous
 * to the acceptance service within the budget, and require an HTTP response
 * line
 * plus a non-empty body; a second scenario splits the captured response at its
 * header delimiter and requires real markup in the page.
 * Every failure path prints the stage that failed, and an unreachable network
 * or
 * blocked authorities SKIPS rather than fails. The per-stage table is printed
 * at
 * the end whatever happened. */
static void
tm_tests_run (void)
{
    SCENARIO("a live client reaches the acceptance onion service over v3 "
             "rendezvous");
    WSADATA         wsa_data;
    tormin *        client   = NULL;
    tormin_onion *  onion    = NULL;
    tormin_stream * stream   = NULL;
    size_t          total    = 0;
    int             attempts = 0, ok = 0;

    GIVEN("the local network is reachable and the cycle is bounded")
    {
        WSAStartup(MAKEWORD(2, 2), &wsa_data);
        tormin_set_log_level(tm_argc > 1 ? 3 : 2); /* lt_onion.exe -v: debug */
        setvbuf(stdout, NULL, _IONBF, 0);
        g_run0 = (int64_t) GetTickCount64();
        tm_hs_fetch_stats_reset();
        if (tm_hs_fetch_set_budget(LT_BUDGET_MS))
        {
            printf("   NOTE: the engine refused the %d ms fetch budget\n",
                   LT_BUDGET_MS);
        }
        if (tm_hs_fetch_set_probe_cap(LT_PROBE_MAX) != LT_PROBE_MAX)
        {
            printf("   NOTE: the engine refused the %d HSDir probe cap\n",
                   LT_PROBE_MAX);
        }
        T_EQINT(tormin_init(), 0);
    }
    WHEN("the client bootstraps a consensus")
    {
        client = tormin_new();
        T_CHECK(client != NULL);
        int rc = -1;
        for (int k = 0; k < 3 && rc; k++)
        {
            if (lt_left_ms() < LT_MIN_START_MS)
            {
                printf("   budget left %lld ms: not bootstrapping again\n",
                       (long long) lt_left_ms());
                break;
            }
            rc = tormin_bootstrap(client, lt_ms(LT_BOOTSTRAP_MS));
            if (rc)
            {
                printf("   bootstrap retry (%d) after %lld ms left: %s\n", k,
                       (long long) lt_left_ms(),
                       tormin_last_error(client) ? tormin_last_error(client)
                                                 : "?");
                Sleep(5000);
            }
        }
        if (rc)
        {
            print_stage_table(attempts);
            SKIPPED("no access to the directory authorities (network or ban)");
        }
    }
    for (attempts = 1; attempts <= 3 && !ok; attempts++)
    {
        int64_t t0 = GetTickCount64();
        if (lt_left_ms() < LT_MIN_START_MS)
        {
            printf(
                "   --- onion attempt %d skipped: %lld ms of budget left ---\n",
                attempts, (long long) lt_left_ms());
            break;
        }
        printf("   --- onion attempt %d (budget left %lld ms) ---\n", attempts,
               (long long) lt_left_ms());
        /* 90 s per onion attempt: a fetch is md_fetch 1.5s x3 + circuit build
         * + 20 s INTRODUCE_ACK wait + the RENDEZVOUS2 leg, and live17 showed
         * the 60 s cap expiring mid-intro (due_in went negative). The global
         * LT_BUDGET_MS stays 210 s; only the per-attempt ceiling moves. */
        onion = tormin_onion_open(client, ONION_ADDR,
                                  lt_left_ms() > 90000 ? 90000
                                                       : (int) lt_left_ms());
        if (!onion)
        {
            printf("   OPEN FAILED after %lld ms: %s\n",
                   (long long) (GetTickCount64() - t0),
                   tormin_last_error(client) ? tormin_last_error(client) : "?");
            if (attempts < 3 && lt_left_ms() > 20000)
                Sleep(3000);
            continue;
        }
        printf("   rendezvous established with %s in %lld ms\n",
               tormin_onion_service_id(onion),
               (long long) (GetTickCount64() - t0));
        stream = tormin_onion_connect(onion, 80, lt_ms(30000));
        if (!stream)
        {
            printf("   CONNECT FAILED: %s\n",
                   tormin_last_error(client) ? tormin_last_error(client) : "?");
            tormin_onion_close(onion);
            onion = NULL;
            continue;
        }
        {
            const char * req = "GET / HTTP/1.0\r\nHost: " ONION_ADDR "\r\n\r\n";
            int          written = 0;
            if (tormin_stream_write(stream, req, (int) strlen(req), &written,
                                    lt_ms(20000)) ||
                written != (int) strlen(req))
            {
                printf("   WRITE FAILED: %s\n", tormin_last_error(client)
                                                    ? tormin_last_error(client)
                                                    : "stream write");
                tormin_stream_close(stream);
                stream = NULL;
                tormin_onion_close(onion);
                onion = NULL;
                continue;
            }
            total = 0;
            for (;;)
            {
                int n = 0;
                if (total + 8192 + 1 > http_resp_cap)
                { /* room for the next read */
                    size_t want = http_resp_cap ? http_resp_cap * 2 : 16384;
                    char * more;
                    if (want > (size_t) LT_PAGE_MAX)
                        want = (size_t) LT_PAGE_MAX;
                    more = (char *) realloc(http_resp, want);
                    if (!more)
                        break;
                    http_resp     = more;
                    http_resp_cap = want;
                }
                if (tormin_stream_read(stream, http_resp + total,
                                       (int) (http_resp_cap - total - 1), &n,
                                       lt_ms(20000)))
                    break;
                if (n <= 0)
                    break;
                total += (size_t) n;
                if ((int64_t) total + 2 >= (int64_t) http_resp_cap &&
                    http_resp_cap >= (size_t) LT_PAGE_MAX)
                    break; /* page exceeds the 1 MiB cap: stop, say so */
            }
            http_resp[total] = 0;
            tormin_stream_close(stream);
            stream = NULL;
        }
        tormin_onion_close(onion);
        onion = NULL;
        if (total)
        {
            ok = 1;
            printf("   response: %zu bytes, first 60:\n   ", total);
            fwrite(http_resp, 1, total < 60 ? total : 60, stdout);
            printf("\n");
        }
    }
    THEN("the HTTP response line and a non-empty body arrive (or the stage is "
         "reported)")
    {
        print_stage_table(attempts);
        T_CHECK(ok);
        if (ok)
        {
            T_CHECK(strncmp(http_resp, "HTTP/", 5) == 0);
            T_CHECK(total > 6);
        }
        else
        {
            printf("   LAST FAILURE STAGE: %s\n",
                   tormin_last_error(client) ? tormin_last_error(client)
                                             : "(no error string)");
        }
    }

    SCENARIO("the HTML page arrives between clear delimiters");
    if (!ok)
    {
        SKIPPED("no complete response captured above to split");
    }
    else
    {
        const char *sep = NULL, *body;
        size_t      i, blen;
        GIVEN("the rendezvous attempt captured one full HTTP/1.0 response")
        {
            for (i = 0; i + 3 < total; i++) /* RFC 7230 CRLF-CRLF header end */
                if (!memcmp(http_resp + i, "\r\n\r\n", 4))
                {
                    sep = http_resp + i + 4;
                    break;
                }
            if (!sep) /* tolerate bare-LF servers, still an HTTP framing fact */
                for (i = 0; i + 1 < total; i++)
                    if (http_resp[i] == '\n' && http_resp[i + 1] == '\n')
                    {
                        sep = http_resp + i + 2;
                        break;
                    }
        }
        WHEN("the header block is separated from the page")
        {
            T_CHECK(sep != NULL);
            body = sep ? sep : http_resp;
            blen = sep ? total - (size_t) (body - http_resp) : 0;
            printf("\n   ---- headers (%zu bytes) ----\n",
                   sep ? (size_t) (body - http_resp) : 0);
            fwrite(http_resp, 1, sep ? (size_t) (body - http_resp) : total,
                   stdout);
            printf("\n   ---- HTML page begins (%zu bytes%s) ----\n", blen,
                   (int64_t) total + 2 >= (int64_t) http_resp_cap &&
                           http_resp_cap >= (size_t) LT_PAGE_MAX
                       ? ", capped at LT_PAGE_MAX"
                       : "");
            fwrite(body, 1, blen, stdout);
            printf("\n   ---- HTML page ends ----\n\n");
            THEN("the page is markup, not an error or an empty block")
            {
                T_CHECK(blen > 0);
                T_CHECK(memchr(body, '<', blen) != NULL); /* markup present */
            }
        }
    }
    if (client)
        tormin_free(client);
    tormin_cleanup();
    (void) 0;
}

T_MAIN()
