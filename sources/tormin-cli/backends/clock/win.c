/* tormin reference clock backend: QueryPerformanceCounter + Sleep (Windows).
 * Implements tormin_clock (include/tormin/tormin.h section 2). */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include "tormin/tormin.h"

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

static void
clk_sleep_ms (int millis)
{
    if (millis > 0)
        Sleep((DWORD) millis);
}

const tormin_clock tormin_clock_windows = {clk_now_ms, clk_wall_ms,
                                           clk_sleep_ms};
