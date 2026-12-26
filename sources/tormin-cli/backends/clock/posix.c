#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <time.h>
#include "tormin/tormin.h"

static int64_t
px_now_ms (void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t) ts.tv_sec * 1000 + (int64_t) ts.tv_nsec / 1000000;
}

static int64_t
px_wall_ms (void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return 0;
    return (int64_t) ts.tv_sec * 1000 + (int64_t) ts.tv_nsec / 1000000;
}

static void
px_sleep_ms (int millis)
{
    struct timespec req;
    if (millis <= 0)
        return;
    req.tv_sec  = millis / 1000;
    req.tv_nsec = (long) (millis % 1000) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR)
        ;
}

const tormin_clock tormin_clock_posix = {px_now_ms, px_wall_ms, px_sleep_ms};
