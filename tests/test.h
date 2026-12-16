/* tormin — tiny BDD-style test harness (no dependencies).
 *
 * Scenarios read as sentences:
 *      SCENARIO("circuit seal crosses hops 1..2 without touching digests")
 *      GIVEN("a 3-hop circuit with fixed keys") { ...setup... }
 *      WHEN ("a DATA cell is sealed for hop 3")  { ...action... }
 *      THEN ("hops 1 and 2 must not recognize it") { T_CHECK(...); }
 * Step macros print their text and keep executing regardless (assertions are
 * the checks); setup state lives in the enclosing block scope.
 *
 * House conventions for every test file (BDD quality contract):
 *   - each SCENARIO carries a 2-5 line comment block above it: the behavior
 *     exercised, the spec clause that makes it normative (cite
 *     https://spec.torproject.org/<book>/<page>.html or the mirrored
 *     <book>/<page>.md path) and why a regression would hurt;
 *   - scenario names are descriptive ASCII sentences stating the validated
 *     contract; step texts are English and precise (GIVEN = preconditions,
 *     WHEN = the single action under test, THEN = observable outcomes, AND =
 *     further outcome checks); no localized strings anywhere. */
#ifndef TM_TEST_H
#define TM_TEST_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "tormin/tormin.h"

static int          tm_t_fails = 0, tm_t_checks = 0;
static const char * tm_t_case    = "";
static int          tm_t_skipped = 0;

#define SCENARIO(name)                                                         \
    do                                                                         \
    {                                                                          \
        tm_t_case = name;                                                      \
        printf("-- %s\n", name);                                               \
    } while (0)
#define T_CASE(name) SCENARIO(name) /* legacy alias */
static void
tm_step (const char * kind, const char * text)
{
    tm_t_checks++;
    printf("   %s: %s\n", kind, text);
}
#define TM_CAT2(a, b) a##b
#define TM_CAT(a, b) TM_CAT2(a, b)
/* for-once trick: each step may own a block —  GIVEN("x") { setup; }  */
#define STEP(kind, text)                                                       \
    for (int TM_CAT(tm_step_, __LINE__) = (tm_step(kind, text), 1);            \
         TM_CAT(tm_step_, __LINE__); TM_CAT(tm_step_, __LINE__) = 0)
#define GIVEN(text) STEP("Given", text)
#define WHEN(text) STEP("When", text)
#define THEN(text) STEP("Then", text)
#define AND(text) STEP("  And", text)

#define T_CHECK(cond)                                                          \
    do                                                                         \
    {                                                                          \
        tm_t_checks++;                                                         \
        if (!(cond))                                                           \
        {                                                                      \
            printf("   FAILED %s:%d in [%s]: %s\n", __FILE__, __LINE__,        \
                   tm_t_case, #cond);                                          \
            tm_t_fails++;                                                      \
        }                                                                      \
    } while (0)
#define T_EQBIN(a, b, n)                                                       \
    do                                                                         \
    {                                                                          \
        tm_t_checks++;                                                         \
        if (memcmp((a), (b), (n)))                                             \
        {                                                                      \
            printf("   FAILED %s:%d in [%s]: bytes differ\n", __FILE__,        \
                   __LINE__, tm_t_case);                                       \
            const unsigned char *_a = (a), *_b = (b);                          \
            for (size_t _i = 0; _i < (size_t) (n); _i++)                       \
                printf("   %02zx: %02x != %02x\n", _i, _a[_i], _b[_i]);        \
            tm_t_fails++;                                                      \
        }                                                                      \
    } while (0)
#define T_EQINT(a, b)                                                          \
    do                                                                         \
    {                                                                          \
        tm_t_checks++;                                                         \
        long long _x = (a), _y = (b);                                          \
        if (_x != _y)                                                          \
        {                                                                      \
            printf("   FAILED %s:%d in [%s]: %lld != %lld (%s vs %s)\n",       \
                   __FILE__, __LINE__, tm_t_case, _x, _y, #a, #b);             \
            tm_t_fails++;                                                      \
        }                                                                      \
    } while (0)
#define T_EQSTR(a, b)                                                          \
    do                                                                         \
    {                                                                          \
        tm_t_checks++;                                                         \
        if (strcmp((a), (b)))                                                  \
        {                                                                      \
            printf("   FAILED %s:%d in [%s]: \"%s\" != \"%s\"\n", __FILE__,    \
                   __LINE__, tm_t_case, (a), (b));                             \
            tm_t_fails++;                                                      \
        }                                                                      \
    } while (0)

/* environment-dependent scenarios (live network): report, don't fail */
#define SKIPPED(reason)                                                        \
    do                                                                         \
    {                                                                          \
        printf("   SKIPPED: %s\n", reason);                                    \
        tm_t_skipped = 1;                                                      \
        return;                                                                \
    } while (0)

#define T_REPORT()                                                             \
    do                                                                         \
    {                                                                          \
        printf("%s: %d checks, %d failures%s\n",                               \
               tm_t_fails ? "FAILED"                                           \
                          : (tm_t_skipped ? "PASSED(skipped)" : "PASSED"),     \
               tm_t_checks, tm_t_fails,                                        \
               tm_t_skipped ? " - scenario skipped" : "");                     \
        return tm_t_fails ? 1 : 0;                                             \
    } while (0)

#if defined(_MSC_VER)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <crtdbg.h>
/* never raise modal debug dialogs in automated runs */
static void
tm_nocrashui (void)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
                 SEM_NOOPENFILEERRORBOX);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG);
}
#define TM_NOCRASHUI() tm_nocrashui()
#else
#define TM_NOCRASHUI() (void) 0
#endif

static int     tm_argc;
static char ** tm_argv;
static const char *
tm_fixture_dir (void)
{
    static char dir[1024];
    if (dir[0])
        return dir;
    if (tm_argc > 1)
    {
        strncpy(dir, tm_argv[1], sizeof dir - 1);
        dir[sizeof dir - 1] = 0;
    }
    else
        snprintf(dir, sizeof dir, "%s", "tests/fixtures");
    return dir;
}
#define T_MAIN()                                                               \
    int main(int argc, char ** argv)                                           \
    {                                                                          \
        tormin_set_interfaces(&tormin_interfaces_reference);                   \
        TM_NOCRASHUI();                                                        \
        tm_argc = argc;                                                        \
        tm_argv = argv;                                                        \
        tm_tests_run();                                                        \
        T_REPORT();                                                            \
    }
static char *
tm_load_file (const char * dir, const char * name, size_t * len)
{
    char path[1200];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE * fp = fopen(path, "rb");
    if (!fp)
    {
        *len = 0;
        return NULL;
    }
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char * content = malloc((size_t) size + 1);
    if (!content)
    {
        fclose(fp);
        *len = 0;
        return NULL;
    }
    size_t nread = fread(content, 1, (size_t) size, fp);
    fclose(fp);
    content[nread] = 0;
    *len           = nread;
    return content;
}
#endif
