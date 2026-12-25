/**
 * @file
 * @brief PHASE B live acceptance on the real Tor network: reach the acceptance
 * onion service over v3 and read an HTTP page through it.
 * The client connects to the published acceptance service on port 80, sends
 * "GET / HTTP/1.0" and checks for an HTTP response, a header delimiter and a
 * non-empty body containing '<'. The pipeline contract is the onion API in
 * include/tormin/tormin.h. Diagnostics include the engine stage and reason when
 * available. Registered with ctest only under -DTORMIN_LIVE=ON, like lt_live.
 *
 * A positive LT_PROBE_MAX cap limits descriptor-fetch attempts and enables
 * ranked-only candidate selection in the engine. This is an engineering
 * control; [WHERE-HSDESC] in docs/torspec/spec/rend-spec/deriving-keys.md
 * describes HSDir placement. The test requests a nominal LT_BUDGET_MS engine
 * budget and uses the same value for its remaining-time calculations. It is
 * not a hard watchdog; blocking calls and sleeps can overrun it. The test
 * prints the engine's per-stage counters. With any command-line argument it
 * enables debug logging, which emits attempt-stage diagnostics to stderr.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* The test harness defines tm_argc and tm_argv. */
#include "../test.h"
#include "tormin/tormin.h"
/* Shared utility declarations. */
#include "../../sources/tormin/protocol/common/util.h"

/**
 * @brief Arm one monotonic deadline for descriptor-fetch attempts.
 *
 * The definition lives in sources/tormin/protocol/rend-spec/rend_client.c.
 * These fetch diagnostics are library-internal by docs/CODING_STYLE.md rule 11;
 * the prototype is stated here because include/tormin/tormin.h is the public
 * surface.
 * @param ms Deadline in milliseconds from the call; must be greater than zero.
 * @return 0 when the deadline is armed and the probe counter is reset; -1 when
 *         ms is not positive.
 */
int tm_hs_fetch_set_budget (int ms);

/**
 * @brief Set the internal descriptor-fetch probe cap.
 *
 * A positive value limits attempts per budget window and enables ranked-only
 * candidate selection; zero or a negative value restores the uncapped sweep.
 * See the budget declaration above for why the prototype is stated here.
 * @param n Maximum attempts per budget window (in).
 * @return The cap now in force; 0 means uncapped.
 */
int tm_hs_fetch_set_probe_cap (int n);

/**
 * @brief Reset the internal fetch statistics and probe counters.
 *
 * Clears every stage count, total and maximum, and resets the probe ordinal
 * and attempt counter. The budget and probe cap are left unchanged.
 * See the budget declaration above for why the prototype is stated here.
 */
void tm_hs_fetch_stats_reset (void);

/**
 * @brief Read one row of the internal per-stage fetch statistics.
 *
 * See the budget declaration above for why the prototype is stated here;
 * print_stage_table() walks rows until this function returns -1. Output
 * parameters are written only for a valid row.
 * @param row Zero-based row index (in).
 * @param name Row label (out; may be NULL).
 * @param count Event count (out; may be NULL).
 * @param total_ms Summed milliseconds (out; may be NULL).
 * @param max_ms Worst single-event milliseconds (out; may be NULL).
 * @return 0 when row is filled; -1 when row is negative or past the last row.
 */
int tm_hs_fetch_stats (int row, const char ** name, long * count,
                       long long * total_ms, long long * max_ms);

/* Acceptance v3 onion service address used by the live scenario. */
#define ONION_ADDR                                                             \
    "torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion"
/* Nominal test and engine budget in milliseconds; not a hard watchdog. */
#define LT_BUDGET_MS 210000
/* Descriptor-fetch probe cap; positive values select ranked candidates. */
#define LT_PROBE_MAX 3
/* Timeout cap for each bootstrap attempt. */
#define LT_BOOTSTRAP_MS                                                        \
    60000
/* Minimum remaining budget required before another bootstrap or onion
 * attempt. */
#define LT_MIN_START_MS                                                        \
    15000
/* Maximum response buffer capacity, including headers. */
#define LT_PAGE_MAX (1024 * 1024)

/* Accumulated response bytes; grown as reads arrive. */
static char * http_resp;
/* Allocated capacity of http_resp in bytes. */
static size_t http_resp_cap;

/* GetTickCount64() at the start of the run. */
static int64_t g_run0;

/**
 * @brief Return the test-side budget remaining in milliseconds.
 *
 * Computes LT_BUDGET_MS minus the elapsed GetTickCount64() time and clamps the
 * result to at least 1 ms. This is a timeout hint, not a hard run watchdog.
 * @return Remaining budget, or 1 ms when the nominal budget is exhausted.
 */
static int64_t
lt_left_ms (void)
{
    int64_t left =
        (int64_t) LT_BUDGET_MS - (int64_t) (GetTickCount64() - g_run0);
    return left < 1 ? 1 : left;
}

/**
 * @brief Bound one blocking-call timeout by the remaining test budget.
 * @param cap_ms Requested timeout cap in milliseconds (in).
 * @return The smaller of cap_ms and lt_left_ms(), converted to int.
 *
 * For positive cap_ms values, the result is at least 1 ms; this does not make
 * the overall run a hard watchdog.
 */
static int
lt_ms (int cap_ms)
{
    int64_t left = lt_left_ms();
    return (int) (left < (int64_t) cap_ms ? left : (int64_t) cap_ms);
}

/**
 * @brief Print the engine's per-stage fetch statistics and run timing.
 *
 * Prints the nominal budget and probe cap in the header, each row's count,
 * total, average and maximum milliseconds, and elapsed wall-clock time at the
 * end.
 * @param attempts Outer attempt-loop value to print (in); it is not a verified
 *                 count of completed attempts.
 */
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

/**
 * @brief Run the live onion-service acceptance scenarios.
 *
 * Bootstraps a consensus, then tries the v3 rendezvous and an HTTP request
 * within the nominal budget. A captured response must start with "HTTP/" and
 * contain more than six bytes; the second scenario requires a header
 * delimiter, a non-empty body and a '<' byte in that body.
 *
 * Bootstrap failure calls SKIPPED(). If no attempt captures a response, the
 * final T_CHECK(ok) fails and the available error is printed. The stage table
 * is printed before that assertion and on the bootstrap-skip path.
 */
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
        /* Any command-line argument selects debug logging. */
        tormin_set_log_level(tm_argc > 1 ? 3 : 2);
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
        /* Pass at most 90 s, or the remaining test budget, as the onion-open
         * timeout; the nominal LT_BUDGET_MS is unchanged. */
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
                {
                    /* Make room for the next read. */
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
                /* Stop at the page cap; the report notes truncation. */
                if ((int64_t) total + 2 >= (int64_t) http_resp_cap &&
                    http_resp_cap >= (size_t) LT_PAGE_MAX)
                    break;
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
            /* RFC 7230 CRLF-CRLF header end. */
            for (i = 0; i + 3 < total; i++)
                if (!memcmp(http_resp + i, "\r\n\r\n", 4))
                {
                    sep = http_resp + i + 4;
                    break;
                }
            /* Also accept a bare-LF delimiter when no CRLF delimiter was
             * found. */
            if (!sep)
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
                /* Check only for a '<' byte; this is not an HTML parser. */
                T_CHECK(memchr(body, '<', blen) != NULL);
            }
        }
    }
    if (client)
        tormin_free(client);
    tormin_cleanup();
    (void) 0;
}

T_MAIN()
