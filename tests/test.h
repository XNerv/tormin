/**
 * @file
 * @brief BDD-style scenario harness shared by every tormin test binary.
 *
 * Scenarios are written as SCENARIO("name") followed by GIVEN/WHEN/THEN/AND
 * steps. STEP provides a for-once loop so each step body can own local
 * variables. Assertions use T_CHECK, T_EQBIN, T_EQSTR and the T_EQINT family.
 * A failed assertion prints the file, line and scenario, with assertion-specific
 * details, and increments the failure count without aborting the run. T_MAIN()
 * selects the reference interfaces, calls tm_tests_run() and prints the
 * verdict through T_REPORT().
 * SKIPPED() marks the current scenario as skipped and returns from its test
 * function; T_REPORT() then reports PASSED(skipped) if there were no failures.
 * Scenario names are plain ASCII. Comments identify the normative clause or
 * behavior exercised where applicable.
 */
#ifndef TM_TEST_H
#define TM_TEST_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "tormin/tormin.h"

/* Per-binary state shared by the scenario and assertion macros. */
static int          tm_t_fails = 0, tm_t_checks = 0;
static const char * tm_t_case    = "";
static int          tm_t_skipped = 0;

/**
 * @brief Begin a named scenario and print its heading.
 */
#define SCENARIO(name)                                                         \
    do                                                                         \
    {                                                                          \
        tm_t_case = name;                                                      \
        printf("-- %s\n", name);                                               \
    } while (0)

/**
 * @brief Legacy alias for SCENARIO().
 */
#define T_CASE(name) SCENARIO(name)

/**
 * @brief Announce one scenario step.
 *
 * Increment the check count and print the step kind and text. The step itself
 * does not assert; the T_* macro in its body performs the assertion. STEP wraps
 * the call in a for-once loop so the body can declare local variables.
 */
static void
tm_step (const char * kind, const char * text)
{
    tm_t_checks++;
    printf("   %s: %s\n", kind, text);
}
/* Token-pasting helpers used to give each STEP loop a distinct variable name. */
#define TM_CAT2(a, b) a##b
#define TM_CAT(a, b) TM_CAT2(a, b)
/**
 * @brief Run one BDD step body once and emit its narrative label.
 *
 * The loop variable is unique to the source line, giving each step its own
 * scope for local declarations.
 */
#define STEP(kind, text)                                                       \
    for (int TM_CAT(tm_step_, __LINE__) = (tm_step(kind, text), 1);            \
         TM_CAT(tm_step_, __LINE__); TM_CAT(tm_step_, __LINE__) = 0)
/* BDD step labels; each expands to STEP with its printed kind. */
#define GIVEN(text) STEP("Given", text)
#define WHEN(text) STEP("When", text)
#define THEN(text) STEP("Then", text)
#define AND(text) STEP("  And", text)

/**
 * @brief Check a condition and record a failure when it is false.
 *
 * Increment the check count and print the source location, scenario and
 * expression on failure.
 */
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
/**
 * @brief Compare n bytes and report differing offsets and byte values.
 *
 * Increment the check count and record a failure when the byte strings differ.
 */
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
/**
 * @brief Compare two integer expressions as long long values.
 *
 * Increment the check count and print both values and expressions on mismatch.
 */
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
/**
 * @brief Compare two NUL-terminated strings.
 *
 * Increment the check count and print both strings on mismatch.
 */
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

/**
 * @brief Mark the current scenario as skipped and return from its test function.
 *
 * T_REPORT() selects PASSED(skipped) when the skip flag is set and no failure
 * was recorded.
 */
#define SKIPPED(reason)                                                        \
    do                                                                         \
    {                                                                          \
        printf("   SKIPPED: %s\n", reason);                                    \
        tm_t_skipped = 1;                                                      \
        return;                                                                \
    } while (0)

/**
 * @brief Print test totals and return the process exit status.
 *
 * Return 1 when failures were recorded and 0 otherwise, including the skip
 * status in the printed verdict when applicable.
 */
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

/**
 * @brief Suppress modal Windows diagnostics in automated test runs.
 *
 * SetErrorMode suppresses the Windows error and open-file error boxes. The MSVC
 * CRT assertion and error reports go to stderr, and the abort message is
 * suppressed. TM_NOCRASHUI() is a no-op on non-MSVC builds.
 */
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

/**
 * @brief Return the directory containing the test fixture files.
 *
 * Use argv[1] when T_MAIN() received an argument; otherwise use
 * "tests/fixtures". The path is cached in a static buffer and truncated to fit
 * that buffer; the caller does not own it.
 */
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
/**
 * @brief Define main() for a test binary.
 *
 * Select the reference interfaces, apply platform crash-UI suppression, save
 * argc/argv for fixture lookup, invoke tm_tests_run() and report through
 * T_REPORT().
 */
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

/**
 * @brief Load a fixture file from dir/name into a newly allocated buffer.
 *
 * When the file is opened and the allocation succeeds, the returned buffer is
 * NUL-terminated, *len receives the number of bytes read, and the caller frees
 * the buffer. A missing file or failed allocation returns NULL with *len set to
 * 0. Seek and read errors are not checked, so a short read can be returned as a
 * partial buffer.
 */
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
