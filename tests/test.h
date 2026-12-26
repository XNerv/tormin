/**
 * @file
 * @brief Behavior-driven development (BDD) scenario harness shared by every
 *        tormin test binary.
 *
 * Scenarios are written as SCENARIO("name") followed by GIVEN/WHEN/THEN/AND
 * steps. STEP provides a for-once loop so each step body can own local
 * variables. Assertions use T_CHECK, T_EQBIN, T_EQSTR and the T_EQINT family.
 * A failed assertion prints the file, line and scenario, with
 * assertion-specific details, and increments the failure count without aborting
 * the run. T_MAIN() registers the selected test interfaces, calls
 * tm_tests_run() and prints the verdict through T_REPORT().
 * SKIPPED() marks the test binary as skipped and returns from the enclosing
 * function. The skip flag is not reset by SCENARIO(), so T_REPORT() reports
 * PASSED(skipped) for the whole run if no failures were recorded.
 * Scenario names are plain ASCII. Comments identify the normative clause or
 * behavior exercised where applicable.
 */
#ifndef TM_TEST_H
#define TM_TEST_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "tormin/tormin.h"
#include "support/platform_compat.h"

/* Per-binary state shared by the scenario and assertion macros. The skip flag
 * is binary-wide and is not reset by SCENARIO(). */
static int          tm_t_fails = 0, tm_t_checks = 0;
static const char * tm_t_case    = "";
static int          tm_t_skipped = 0;

/**
 * @brief Begin a named scenario and print its heading.
 *
 * The scenario name is stored by pointer for later assertion diagnostics; it is
 * not copied and must remain valid while those diagnostics are used.
 * @param[in] name Scenario name string; evaluated twice.
 */
#define SCENARIO(name)                                                         \
    do                                                                         \
    {                                                                          \
        tm_t_case = name;                                                      \
        printf("-- %s\n", name);                                               \
    } while (0)

/**
 * @brief Alias for SCENARIO().
 * @param[in] name Scenario name passed to SCENARIO().
 */
#define T_CASE(name) SCENARIO(name)

/**
 * @brief Announce one scenario step.
 *
 * Increment the check count and print the step kind and text. The step itself
 * does not assert; the T_* macro in its body performs the assertion. STEP wraps
 * the call in a for-once loop so the body can declare local variables.
 * @param[in] kind Printed step kind; must be NUL-terminated.
 * @param[in] text Narrative step description; must be NUL-terminated.
 */
static void
tm_step (const char * kind, const char * text)
{
    tm_t_checks++;
    printf("   %s: %s\n", kind, text);
}

/**
 * @brief Paste two preprocessing tokens without expanding them first.
 *
 * STEP uses these helpers to give each loop a source-line-specific name.
 * @param[in] a Left token.
 * @param[in] b Right token.
 */
#define TM_CAT2(a, b) a##b

/**
 * @brief Paste two preprocessing tokens after expanding them.
 * @param[in] a Left token.
 * @param[in] b Right token.
 */
#define TM_CAT(a, b) TM_CAT2(a, b)

/**
 * @brief Run one BDD step body once and emit its narrative label.
 *
 * The loop variable is derived from __LINE__, so steps on different source
 * lines have distinct identifiers; the body provides a scope for local
 * declarations.
 * @param[in] kind Step kind passed to tm_step().
 * @param[in] text Narrative step text passed to tm_step().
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
 * @param[in] cond Condition expression; evaluated once and stringified on
 *                 failure.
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
 * @brief Compare n bytes and print every offset and byte value on mismatch.
 *
 * Increment the check count and record a failure when the byte buffers differ.
 * On mismatch, print each offset from 0 through n - 1 with both byte values,
 * including offsets whose bytes are equal.
 * @param[in] a First byte buffer; must address at least n readable bytes.
 * @param[in] b Second byte buffer; must address at least n readable bytes.
 * @param[in] n Number of bytes to compare.
 * @note On mismatch, a, b and n are evaluated again for diagnostics. Do not
 *       pass expressions with side effects.
 */
#define T_EQBIN(a, b, n)                                                       \
    do                                                                         \
    {                                                                          \
        tm_t_checks++;                                                         \
        if (memcmp((a), (b), (n)))                                             \
        {                                                                      \
            printf("   FAILED %s:%d in [%s]: bytes differ\n", __FILE__,        \
                   __LINE__, tm_t_case);                                       \
            const unsigned char *_a = (const unsigned char *) (a),             \
                                *_b = (const unsigned char *) (b);             \
            for (size_t _i = 0; _i < (size_t) (n); _i++)                       \
                printf("   %02zx: %02x != %02x\n", _i, _a[_i], _b[_i]);        \
            tm_t_fails++;                                                      \
        }                                                                      \
    } while (0)

/**
 * @brief Compare two integer expressions as long long values.
 *
 * Increment the check count and print both values and expressions on mismatch.
 * Each argument is evaluated once and converted to long long before comparison.
 * @param[in] a First integer expression.
 * @param[in] b Second integer expression.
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
 * Both arguments must be valid NUL-terminated strings.
 * @param[in] a First string.
 * @param[in] b Second string.
 * @note On mismatch, a and b are evaluated again for diagnostics. Do not pass
 *       expressions with side effects.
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
 * @brief Skip the enclosing function and mark the test binary as skipped.
 *
 * The enclosing function must have void return type. T_REPORT() selects
 * PASSED(skipped) when the skip flag is set and no failure was recorded;
 * failures still produce FAILED.
 * @param[in] reason NUL-terminated skip explanation to print.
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
 * The check total includes step announcements and assertions. A skip alone
 * does not change the zero exit status.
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

/**
 * @brief Exclude rarely used Windows headers and APIs from windows.h.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <crtdbg.h>

/**
 * @brief Suppress modal Windows diagnostics in automated test runs.
 *
 * SetErrorMode() suppresses Windows critical-error, general-protection-fault
 * and file-open error boxes. Microsoft Visual C++ (MSVC) C runtime (CRT)
 * assertion and error reports are routed to stderr, and the abort message is
 * disabled. TM_NOCRASHUI() is a no-op on non-MSVC builds.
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

/* Process arguments saved by T_MAIN() for tm_fixture_dir(). */
static int     tm_argc;
static char ** tm_argv;

/**
 * @brief Return the directory containing the test fixture files.
 *
 * Use argv[1] when T_MAIN() received an argument; otherwise use
 * "tests/fixtures". The path is cached in a static 1024-byte buffer and
 * truncated to 1023 bytes plus the terminating NUL; the caller does not own it.
 * @return Pointer to the cached NUL-terminated directory string with static
 *         storage duration; do not free it.
 */
static const char *
tm_fixture_dir (void)
{
    static char dir[1024];
    if (dir[0])
        return dir;
    if (tm_argc > 1)
    {
        snprintf(dir, sizeof dir, "%s", tm_argv[1]);
    }
    else
        snprintf(dir, sizeof dir, "%s", "tests/fixtures");
    return dir;
}

#ifndef TORMIN_TEST_NO_INTERFACES
#ifndef TORMIN_TEST_INTERFACES
#define TORMIN_TEST_INTERFACES tormin_interfaces_reference
#endif
extern const tormin_interfaces TORMIN_TEST_INTERFACES;
#define TORMIN_TEST_REGISTER()                                                 \
    do                                                                         \
    {                                                                          \
        if (tormin_set_interfaces(&TORMIN_TEST_INTERFACES) != 0)               \
            return 2;                                                          \
    } while (0)
#else
#define TORMIN_TEST_REGISTER() ((void) 0)
#endif

/**
 * @brief Define main() for a test binary.
 *
 * Register the selected test interfaces unless pure mode was requested, apply
 * platform crash-UI suppression, save argc/argv for fixture lookup, invoke
 * tm_tests_run() and report through T_REPORT(). The including translation unit
 * must declare tm_tests_run(void) before this macro is used.
 */
#define T_MAIN()                                                               \
    int main(int argc, char ** argv)                                           \
    {                                                                          \
        TORMIN_TEST_REGISTER();                                                \
        TM_NOCRASHUI();                                                        \
        tm_argc = argc;                                                        \
        tm_argv = argv;                                                        \
        tm_tests_run();                                                        \
        T_REPORT();                                                            \
    }

/**
 * @brief Load a fixture file from dir/name into a newly allocated buffer.
 *
 * The path is formatted into a 1200-byte buffer and silently truncated to 1199
 * bytes plus the terminating NUL if it does not fit. When the file is opened
 * and the allocation succeeds, the returned buffer is NUL-terminated, *len
 * receives the number of bytes read excluding the terminating NUL, and the
 * caller frees the buffer with free(). If fopen() or malloc() fails, the
 * function returns NULL with *len set to 0.
 *
 * The fseek() and ftell() results are not validated. A short fread() is
 * accepted as a partial buffer, and *len records the bytes actually read.
 * @param[in] dir Directory prefix; must not be NULL.
 * @param[in] name File name to append; must not be NULL.
 * @param[out] len Receives the byte count, or 0 on open/allocation failure;
 *                 must not be NULL.
 * @return Newly allocated buffer owned by the caller, or NULL on open or
 *         allocation failure.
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
