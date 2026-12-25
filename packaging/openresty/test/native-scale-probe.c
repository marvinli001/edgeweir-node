#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <inttypes.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

/* Test-only interposition. This file is never linked into a release artifact. */
static pid_t owner;
static uint64_t merges, merge_ns, cleanups;
static uint64_t trim_calls, trim_ns, trim_released;
static int64_t merge_used;

static void
reset_after_fork(void)
{
    if (owner != getpid()) {
        owner = getpid();
        merges = merge_ns = cleanups = 0;
        merge_used = 0;
        trim_calls = trim_ns = trim_released = 0;
    }
}

static uint64_t
now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void
report(const char *event)
{
    const char *path = getenv("P1_PROBE_LOG");
    if (path == NULL) {
        return;
    }
    struct mallinfo2 info = mallinfo2();
    char line[640];
    int size = snprintf(line, sizeof(line),
        "{\"event\":\"%s\",\"pid\":%d,\"merges\":%" PRIu64
        ",\"merge_ns\":%" PRIu64 ",\"merge_used_delta\":%" PRId64
        ",\"cleanups\":%" PRIu64 ",\"uordblks\":%zu,\"fordblks\":%zu"
        ",\"hblkhd\":%zu,\"keepcost\":%zu,\"trim_calls\":%" PRIu64
        ",\"trim_ns\":%" PRIu64 ",\"trim_released\":%" PRIu64 "}\n",
        event, (int) getpid(), merges, merge_ns, merge_used, cleanups,
        info.uordblks, info.fordblks, info.hblkhd, info.keepcost,
        trim_calls, trim_ns, trim_released);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        if (size > 0 && (size_t) size < sizeof(line)) {
            (void) write(fd, line, (size_t) size);
        }
        close(fd);
    }
}

__attribute__((destructor)) static void
report_exit(void)
{
    reset_after_fork();
    report("process_exit");
}

int
msc_rules_merge(void *rules, void *from, const char **error)
{
    int (*next)(void *, void *, const char **) = dlsym(RTLD_NEXT, "msc_rules_merge");
    if (next == NULL) {
        _exit(126);
    }
    reset_after_fork();
    struct mallinfo2 before = mallinfo2();
    uint64_t start = now_ns();
    int rc = next(rules, from, error);
    merge_ns += now_ns() - start;
    merge_used += (int64_t) mallinfo2().uordblks - (int64_t) before.uordblks;
    merges++;
    return rc;
}

void
msc_cleanup(void *instance)
{
    void (*next)(void *) = dlsym(RTLD_NEXT, "msc_cleanup");
    if (next == NULL) {
        _exit(126);
    }
    reset_after_fork();
    next(instance);
    cleanups++;
    report("instance_cleanup");
}

int
malloc_trim(size_t pad)
{
    int (*next)(size_t) = dlsym(RTLD_NEXT, "malloc_trim");
    if (next == NULL) {
        _exit(126);
    }
    reset_after_fork();
    uint64_t start = now_ns();
    int released = next(pad);
    trim_ns += now_ns() - start;
    trim_calls++;
    trim_released += released != 0;
    report("malloc_trim");
    return released;
}
