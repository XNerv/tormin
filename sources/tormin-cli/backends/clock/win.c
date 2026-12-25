/**
 * @file
 * @brief Reference clock backend: QPC for monotonic time and FILETIME for
 * wall time.
 * Implements the tormin_clock table (include/tormin/tormin.h). now_ms counts
 * from an origin with no meaning, so only differences between calls are
 * contract; wall_ms follows the system clock.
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
 * @brief Monotonic milliseconds from an origin with no meaning.
 * Scales QueryPerformanceCounter() by the cached frequency (see clk_now_ms());
 * integer division truncates toward zero.
 * @return Milliseconds from an unspecified origin; only differences between
 * calls are meaningful. There is no error return; Windows query failures are
 * ignored.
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
 * @brief Wall clock in milliseconds since the Unix epoch.
 * GetSystemTimeAsFileTime() yields 100 ns ticks since 1601; the conversion
 * subtracts the epoch bias and divides to milliseconds.
 * @return Milliseconds since 1970-01-01T00:00:00Z. The value moves with the
 * system clock and is not monotonic.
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
 * @brief Sleep the calling thread for a positive millisecond count.
 * @param millis Sleep duration in milliseconds (in; zero or negative returns
 * immediately without calling Sleep()).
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
