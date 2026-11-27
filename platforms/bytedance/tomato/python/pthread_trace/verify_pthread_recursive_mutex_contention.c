/* Build with a C11 compiler and pthread support: cc -std=c11 -pthread <file>. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { BLOCK_CHECK_MS = 40, DEADLINE_MS = 3000, NS_PER_SECOND = 1000000000 };

struct fixture {
    pthread_mutex_t recursive;
    pthread_mutex_t monitor;
    pthread_cond_t changed;
    bool waiter_ready;
    bool waiter_acquired;
    atomic_bool final_release_started;
};

static void expect(const char *operation, int result, int expected)
{
    if (result != expected) {
        fprintf(stderr, "%s returned %d (expected %d)\n", operation, result, expected);
        exit(EXIT_FAILURE);
    }
}

static struct timespec deadline_after_ms(long milliseconds)
{
    struct timespec deadline;
    expect("timespec_get", timespec_get(&deadline, TIME_UTC), TIME_UTC);
    deadline.tv_sec += milliseconds / 1000;
    deadline.tv_nsec += milliseconds % 1000 * 1000000L;
    if (deadline.tv_nsec >= NS_PER_SECOND) {
        ++deadline.tv_sec;
        deadline.tv_nsec -= NS_PER_SECOND;
    }
    return deadline;
}

static void *waiter(void *argument)
{
    struct fixture *fixture = argument;
    expect("non-owner unlock", pthread_mutex_unlock(&fixture->recursive), EPERM);
    expect("trylock while owned", pthread_mutex_trylock(&fixture->recursive), EBUSY);
    struct timespec deadline = deadline_after_ms(BLOCK_CHECK_MS);
    expect("timedlock while owned", pthread_mutex_timedlock(&fixture->recursive, &deadline), ETIMEDOUT);

    expect("waiter monitor lock", pthread_mutex_lock(&fixture->monitor), 0);
    fixture->waiter_ready = true;
    expect("signal ready", pthread_cond_signal(&fixture->changed), 0);
    expect("waiter monitor unlock", pthread_mutex_unlock(&fixture->monitor), 0);

    expect("blocking lock after final release", pthread_mutex_lock(&fixture->recursive), 0);
    expect("final release started before waiter acquired",
           atomic_load_explicit(&fixture->final_release_started, memory_order_acquire), true);
    expect("new owner unlock", pthread_mutex_unlock(&fixture->recursive), 0);

    expect("completion monitor lock", pthread_mutex_lock(&fixture->monitor), 0);
    fixture->waiter_acquired = true;
    expect("signal acquisition", pthread_cond_signal(&fixture->changed), 0);
    expect("completion monitor unlock", pthread_mutex_unlock(&fixture->monitor), 0);
    return NULL;
}

static int64_t monotonic_ns(void)
{
    struct timespec now;
    expect("read monotonic clock", clock_gettime(CLOCK_MONOTONIC, &now), 0);
    return (int64_t)now.tv_sec * NS_PER_SECOND + now.tv_nsec;
}

static void expect_waiter_blocked(struct fixture *fixture, int level, bool trace)
{
    struct timespec deadline = deadline_after_ms(BLOCK_CHECK_MS);
    int64_t start = trace ? monotonic_ns() : 0;
    while (!fixture->waiter_acquired) {
        int result = pthread_cond_timedwait(&fixture->changed, &fixture->monitor, &deadline);
        if (result == ETIMEDOUT) {
            break;
        }
        expect("observe blocked waiter", result, 0);
    }
    if (trace) {
        int64_t end = monotonic_ns();
        expect("monotonic wait window", end >= start, true);
        fprintf(stderr, "wait_window level=%d start_ns=%" PRId64 " end_ns=%" PRId64 "\n",
                level, start, end);
    }
    expect("waiter acquired before final release", fixture->waiter_acquired, false);
}

static void exercise(int depth)
{
    struct fixture fixture = {0};
    const bool trace = getenv("MUTEX_TRACE_PHASES") != NULL;
    atomic_init(&fixture.final_release_started, false);
    pthread_mutexattr_t attr;
    expect("mutexattr init", pthread_mutexattr_init(&attr), 0);
    expect("set recursive type", pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE), 0);
    expect("recursive mutex init", pthread_mutex_init(&fixture.recursive, &attr), 0);
    expect("mutexattr destroy", pthread_mutexattr_destroy(&attr), 0);
    expect("monitor init", pthread_mutex_init(&fixture.monitor, NULL), 0);
    expect("condition init", pthread_cond_init(&fixture.changed, NULL), 0);
    if (trace) {
        fprintf(stderr, "mutex_begin %p depth=%d\n", (void *)&fixture.recursive, depth);
    }

    for (int level = 0; level < depth; ++level) {
        expect("owner lock", pthread_mutex_lock(&fixture.recursive), 0);
    }
    pthread_t thread;
    expect("create waiter", pthread_create(&thread, NULL, waiter, &fixture), 0);

    expect("owner monitor lock", pthread_mutex_lock(&fixture.monitor), 0);
    struct timespec deadline = deadline_after_ms(DEADLINE_MS);
    while (!fixture.waiter_ready) {
        expect("wait for timedlock probe", pthread_cond_timedwait(&fixture.changed, &fixture.monitor, &deadline), 0);
    }
    expect_waiter_blocked(&fixture, depth, trace);
    for (int level = depth; level > 1; --level) {
        if (trace) {
            fprintf(stderr, "mutex_release level=%d\n", level);
        }
        expect("partial owner unlock", pthread_mutex_unlock(&fixture.recursive), 0);
        expect_waiter_blocked(&fixture, level - 1, trace);
    }
    if (trace) {
        fprintf(stderr, "mutex_release level=1\n");
    }
    atomic_store_explicit(&fixture.final_release_started, true, memory_order_release);
    expect("final owner unlock", pthread_mutex_unlock(&fixture.recursive), 0);

    deadline = deadline_after_ms(DEADLINE_MS);
    while (!fixture.waiter_acquired) {
        expect("wait for new owner", pthread_cond_timedwait(&fixture.changed, &fixture.monitor, &deadline), 0);
    }
    expect("owner monitor unlock", pthread_mutex_unlock(&fixture.monitor), 0);
    expect("join waiter", pthread_join(thread, NULL), 0);
    expect("trylock after waiter released", pthread_mutex_trylock(&fixture.recursive), 0);
    expect("owner unlock after reacquisition", pthread_mutex_unlock(&fixture.recursive), 0);
    expect("condition destroy", pthread_cond_destroy(&fixture.changed), 0);
    expect("monitor destroy", pthread_mutex_destroy(&fixture.monitor), 0);
    expect("recursive mutex destroy", pthread_mutex_destroy(&fixture.recursive), 0);
}

int main(void)
{
    const int depths[] = {1, 3, 8};
    const int repeats = 5;
    for (size_t index = 0; index < sizeof(depths) / sizeof(depths[0]); ++index) {
        for (int trial = 0; trial < repeats; ++trial) {
            exercise(depths[index]);
        }
        printf("PASS recursion_depth=%d trials=%d\n", depths[index], repeats);
    }
    return EXIT_SUCCESS;
}
