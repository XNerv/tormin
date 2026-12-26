#ifndef TORMIN_TEST_PLATFORM_COMPAT_H
#define TORMIN_TEST_PLATFORM_COMPAT_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define TEST_INTERLOCKED_INCREMENT(p) InterlockedIncrement(p)
#define TEST_INTERLOCKED_EXCHANGE(p, value)                                    \
    InterlockedExchange((volatile LONG *) (p), (value))
#else

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#ifdef __linux__
/* Some test translation units include system headers before this file. */
extern int pthread_timedjoin_np (pthread_t thread, void ** retval,
                                 const struct timespec * abstime);
#endif
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

typedef int      SOCKET;
typedef uint32_t DWORD;
typedef int32_t  LONG;
typedef void *   LPVOID;
typedef struct
{
    int unused;
} WSADATA;

#define WINAPI
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR (-1)
#define WAIT_OBJECT_0 0
#define WAIT_TIMEOUT 1
#define WSAEWOULDBLOCK EWOULDBLOCK
#define WSAEINPROGRESS EINPROGRESS
#define WSAGetLastError() errno
#define WSAStartup(...) (0)
#define WSACleanup() (0)
#ifndef MAKEWORD
#define MAKEWORD(a, b)                                                         \
    ((uint16_t) ((uint8_t) (a) | ((uint16_t) (uint8_t) (b) << 8)))
#endif
#define closesocket(fd) close(fd)

static pthread_mutex_t test_compat_mutex = PTHREAD_MUTEX_INITIALIZER;

static void
test_compat_increment_long (volatile long * value)
{
    pthread_mutex_lock(&test_compat_mutex);
    *value += 1;
    pthread_mutex_unlock(&test_compat_mutex);
}

static void
test_compat_exchange_int (volatile int * value, int new_value)
{
    pthread_mutex_lock(&test_compat_mutex);
    *value = new_value;
    pthread_mutex_unlock(&test_compat_mutex);
}
#define TEST_INTERLOCKED_INCREMENT(p) test_compat_increment_long(p)
#define TEST_INTERLOCKED_EXCHANGE(p, value)                                    \
    test_compat_exchange_int((volatile int *) (p), (value))

static uint64_t
test_compat_get_tick_count64 (void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}
#define GetTickCount64() test_compat_get_tick_count64()

static void
test_compat_sleep (DWORD millis)
{
    struct timespec req;
    if (millis == 0)
    {
        sched_yield();
        return;
    }
    req.tv_sec  = millis / 1000;
    req.tv_nsec = (long) (millis % 1000) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR)
        ;
}
#define Sleep(millis) test_compat_sleep(millis)

static int
test_compat_ioctlsocket (SOCKET fd, long cmd, void * arg)
{
    int flags;
    if (cmd != FIONBIO || !arg)
        return -1;
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (*(unsigned long *) arg)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags);
}
#define ioctlsocket(fd, cmd, arg) test_compat_ioctlsocket((fd), (cmd), (arg))

typedef struct test_thread
{
    pthread_t thread;
    int       joined;
    DWORD (WINAPI * start)(LPVOID);
    LPVOID arg;
} test_thread_t;

typedef test_thread_t * HANDLE;

static void *
test_compat_thread_main (void * arg)
{
    test_thread_t * thread = arg;
    thread->start(thread->arg);
    return NULL;
}

static HANDLE
test_compat_create_thread (void * attr, size_t                   stack,
                           DWORD(WINAPI * start)(LPVOID), LPVOID arg,
                           DWORD flags, DWORD * id)
{
    test_thread_t * thread = calloc(1, sizeof *thread);
    (void) attr;
    (void) stack;
    (void) flags;
    if (!thread)
        return NULL;
    thread->start = start;
    thread->arg   = arg;
    if (pthread_create(&thread->thread, NULL, test_compat_thread_main,
                       thread) != 0)
    {
        free(thread);
        return NULL;
    }
    if (id)
        *id = (DWORD) (uintptr_t) thread;
    return thread;
}
#define CreateThread(attr, stack, start, arg, flags, id)                       \
    test_compat_create_thread((attr), (stack), (start), (arg), (flags), (id))

static DWORD
test_compat_wait (HANDLE thread, DWORD millis)
{
    int rc;
    if (!thread || thread->joined)
        return WAIT_OBJECT_0;
#ifdef __linux__
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += millis / 1000;
    deadline.tv_nsec += (long) (millis % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L)
    {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    rc = pthread_timedjoin_np(thread->thread, NULL, &deadline);
#else
    (void) millis;
    rc = pthread_join(thread->thread, NULL);
#endif
    if (rc != 0)
        return WAIT_TIMEOUT;
    thread->joined = 1;
    return WAIT_OBJECT_0;
}
#define WaitForSingleObject(thread, millis) test_compat_wait((thread), (millis))

static int
test_compat_close_handle (HANDLE thread)
{
    if (!thread)
        return -1;
    if (!thread->joined)
        pthread_join(thread->thread, NULL);
    free(thread);
    return 0;
}
#define CloseHandle(thread) test_compat_close_handle(thread)

static int
test_compat_select (int nfds, fd_set * readfds, fd_set * writefds,
                    fd_set * exceptfds, struct timeval * timeout)
{
    (void) nfds;
    return select(FD_SETSIZE, readfds, writefds, exceptfds, timeout);
}
#define select(nfds, readfds, writefds, exceptfds, timeout)                    \
    test_compat_select((nfds), (readfds), (writefds), (exceptfds), (timeout))

#endif
#endif
