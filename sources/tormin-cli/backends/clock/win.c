/**
 * @file
 * @brief Reference clock backend: QPC for monotonic time and FILETIME for
 * wall time.
 * Implements @ref tormin_clock. now_ms counts from an origin with no meaning,
 * so only differences between calls are contract; wall_ms follows the system
 * clock.
 * @par Invariants
 * static LARGE_INTEGER freq caches the counter frequency. The first caller
 * initializes it after checking that it is zero; no lock protects it, so
 * concurrent first callers can both call QueryPerformanceFrequency().
 * @warning The Windows query return values are ignored; query failures are
 * not converted into an error result.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include "tormin/tormin.h"

/**
 * @brief Scale QueryPerformanceCounter() by the lazily cached frequency;
 * integer division truncates toward zero.
 */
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

/**
 * @brief Convert GetSystemTimeAsFileTime()'s 100 ns ticks since 1601 to
 * milliseconds since 1970 by subtracting the epoch bias and dividing.
 */
static int64_t
clk_wall_ms (void)
{
    FILETIME       ft;
    ULARGE_INTEGER stamp;
    GetSystemTimeAsFileTime(&ft);
    stamp.LowPart  = ft.dwLowDateTime;
    stamp.HighPart = ft.dwHighDateTime;
    /* 100 ns ticks since 1601 -> milliseconds since 1970 */
    return (int64_t) ((stamp.QuadPart - 116444736000000000ULL) / 10000ULL);
}

/**
 * @brief Call Sleep() only for a positive millisecond count; zero or negative
 * returns without calling it.
 */
static void
clk_sleep_ms (int millis)
{
    if (millis > 0)
        Sleep((DWORD) millis);
}

/**
 * @brief The Windows tormin_clock: clk_now_ms, clk_wall_ms, clk_sleep_ms.
 */
const tormin_clock tormin_clock_windows = {clk_now_ms, clk_wall_ms,
                                           clk_sleep_ms};
