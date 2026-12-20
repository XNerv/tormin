/**
 * @file
 * @brief Reference clock backend: QPC for monotonic time, FILETIME for the wall
 * clock.
 * Implements the tormin_clock table (include/tormin/tormin.h:461-477): now_ms
 * counts
 * from an origin that carries no meaning, so only the difference between
 * two calls is contract, and wall_ms follows the system clock.
 * @par Invariants
 * static LARGE_INTEGER freq (line 13) caches the counter frequency: the
 * first clk_now_ms() caller fills it, at line 16, after the read at line
 * 15 finds it still zero, and nothing resets it. No lock guards it, so
 * two threads entering clk_now_ms() for the first time can both run
 * QueryPerformanceFrequency - they write the same value, and line 18 only
 * divides by it. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include "tormin/tormin.h"

/** @brief Monotonic milliseconds since an origin that carries no meaning.
 * Scales QueryPerformanceCounter by the cached frequency (line 16-18);
 * the division is integer, so the value truncates toward zero.
 * @return Milliseconds from an unspecified origin; only differences
 * between calls mean anything, and there is no failure value. */
static int64_t
clk_now_ms (void)
{
    static LARGE_INTEGER freq;
    LARGE_INTEGER        counter;
    if (!freq.QuadPart)
        QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (int64_t) (counter.QuadPart * 1000 / freq.QuadPart);
}

/** @brief Wall clock in milliseconds since the Unix epoch.
 * GetSystemTimeAsFileTime yields 100 ns ticks since 1601; line 29-30
 * subtract the bias and divide to milliseconds.
 * @return Milliseconds since 1970-01-01T00:00:00Z; it moves with the
 * system clock, so a clock jump looks like elapsed time to the caller. */
static int64_t
clk_wall_ms (void)
{
    FILETIME       ft;
    ULARGE_INTEGER stamp;
    GetSystemTimeAsFileTime(&ft);
    stamp.LowPart  = ft.dwLowDateTime;
    stamp.HighPart = ft.dwHighDateTime;
    /* 100ns ticks since 1601 -> ms since 1970 */
    return (int64_t) ((stamp.QuadPart - 116444736000000000ULL) / 10000ULL);
}

/** @brief Block the calling thread.
 * @param millis How long to sleep (in; zero or negative returns at once
 * without calling Sleep, line 36-37). */
static void
clk_sleep_ms (int millis)
{
    if (millis > 0)
        Sleep((DWORD) millis);
}

/** @brief The Windows tormin_clock: clk_now_ms, clk_wall_ms, clk_sleep_ms. */
const tormin_clock tormin_clock_windows = {clk_now_ms, clk_wall_ms,
                                           clk_sleep_ms};
