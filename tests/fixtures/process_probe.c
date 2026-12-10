/*
 * Lensline process-lifecycle fixture.
 *
 * Emits one interleaved (sequential-phase) trace on stdout using direct
 * write() syscalls so frame ordering is the write order.  Protocol lines:
 *
 *   MAP     <ns> <pid> <instance> <base-hex> <variant-index>
 *   UNMAP   <ns> <pid> <instance>
 *   FORK    <ns> <child-pid> <parent-pid> <generation>
 *   REPLACE <ns> <pid> <new-generation>          (just before execve)
 *   EXITP   <ns> <pid> <generation> <exit-code> <signal>
 *   ENTER   <ns> <pid> <lane> <call-id> <pc-hex>
 *   LEAVE   <ns> <pid> <lane> <call-id>
 *
 * Modes:
 *   process-probe <plugin-a.so> <plugin-b.so>   batch parent orchestration
 *   process-probe worker <plugin-b.so>           exec replacement image
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef void (*TraceFn)(char operation, unsigned id, uintptr_t pc);
typedef int (*CollectFn)(const int *, size_t, TraceFn, unsigned);

static uint64_t now_ns(void) {
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock) != 0) _Exit(22);
    return (uint64_t)clock.tv_sec * UINT64_C(1000000000) + (uint64_t)clock.tv_nsec;
}

static void emit(const char *format, ...) {
    char buffer[512];
    va_list args;
    va_start(args, format);
    int length = vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    if (length < 0) _Exit(23);
    if ((size_t)length >= sizeof(buffer)) length = (int)sizeof(buffer) - 1;
    size_t written = 0;
    while (written < (size_t)length) {
        ssize_t count = write(STDOUT_FILENO, buffer + written, (size_t)length - written);
        if (count <= 0) _Exit(24);
        written += (size_t)count;
    }
}

static void process_trace(char operation, unsigned id, uintptr_t pc) {
    if (operation == 'E') {
        emit("ENTER %" PRIu64 " %d 1 %u %" PRIxPTR "\n", now_ns(), (int)getpid(), id, pc);
    } else {
        emit("LEAVE %" PRIu64 " %d 1 %u\n", now_ns(), (int)getpid(), id);
    }
}

static const int READINGS[] = {104, 108, 112};

static CollectFn load_collect(const char *path, void **handle, uintptr_t *base, int *variant) {
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "%s\n", dlerror());
        _Exit(3);
    }
    CollectFn collect = (CollectFn)dlsym(library, "collect_mean");
    Dl_info info;
    if (!collect || !dladdr((void *)collect, &info)) {
        dlclose(library);
        _Exit(4);
    }
    *handle = library;
    *base = (uintptr_t)info.dli_fbase;
    *variant = 0;
    return collect;
}

/* Exec'd replacement image: fresh mappings, same pid, generation 2. */
static int worker_main(const char *plugin) {
    void *handle;
    uintptr_t base;
    int variant;
    CollectFn collect = load_collect(plugin, &handle, &base, &variant);
    (void)variant;
    pid_t pid = getpid();
    emit("MAP %" PRIu64 " %d 1 %" PRIxPTR " 1\n", now_ns(), (int)pid, base);
    int first = collect(READINGS, 3, process_trace, 1);
    emit("UNMAP %" PRIu64 " %d 1\n", now_ns(), (int)pid);
    dlclose(handle);
    emit("EXITP %" PRIu64 " %d 2 0 0\n", now_ns(), (int)pid);
    return first == 116 ? 0 : 9;
}

/* Child that keeps and calls the parent's inherited mapping. */
static int inherited_child(CollectFn collectA) {
    pid_t pid = getpid();
    emit("FORK %" PRIu64 " %d %d 1\n", now_ns(), (int)pid, (int)getppid());
    int result = collectA(READINGS, 3, process_trace, 10);
    emit("EXITP %" PRIu64 " %d 1 %d 0\n", now_ns(), (int)pid, result == 108 ? 0 : 1);
    return 0;
}

/* Child that performs its own independent load after fork. */
static int direct_child(const char *pluginB) {
    pid_t pid = getpid();
    emit("FORK %" PRIu64 " %d %d 1\n", now_ns(), (int)pid, (int)getppid());
    void *handle;
    uintptr_t base;
    int variant;
    CollectFn collectB = load_collect(pluginB, &handle, &base, &variant);
    emit("MAP %" PRIu64 " %d 2 %" PRIxPTR " 1\n", now_ns(), (int)pid, base);
    int result = collectB(READINGS, 3, process_trace, 20);
    emit("UNMAP %" PRIu64 " %d 2\n", now_ns(), (int)pid);
    dlclose(handle);
    emit("EXITP %" PRIu64 " %d 1 %d 0\n", now_ns(), (int)pid, result == 116 ? 0 : 1);
    return 0;
}

/* Child that enters an inherited call and then replaces its image by exec. */
static int replace_child(CollectFn collectA, const char *pluginB) {
    pid_t pid = getpid();
    emit("FORK %" PRIu64 " %d %d 1\n", now_ns(), (int)pid, (int)getppid());
    /* Enter call id 1 into the inherited image but never leave it: the exec
     * replacement below must close this call as belonging to generation 1. */
    emit("ENTER %" PRIu64 " %d 1 1 %" PRIxPTR "\n", now_ns(), (int)pid, (uintptr_t)collectA);
    emit("REPLACE %" PRIu64 " %d 2\n", now_ns(), (int)pid);
    execl("/proc/self/exe", "process-probe", "worker", pluginB, (char *)NULL);
    emit("EXITP %" PRIu64 " %d 1 127 0\n", now_ns(), (int)pid);
    _Exit(127);
}

static void run_child(int (*child)(void *), void *argument) {
    pid_t pid = fork();
    if (pid == 0) {
        int code = child(argument);
        _Exit(code);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) _Exit(25);
    if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        fprintf(stderr, "fixture child %d exited with %d\n", (int)pid, WEXITSTATUS(status));
        _Exit(26);
    }
}

static int inherited_adapter(void *argument) {
    return inherited_child((CollectFn)argument);
}

static int direct_adapter(void *argument) {
    return direct_child((const char *)argument);
}

static int replace_adapter(void *argument) {
    void **packed = (void **)argument;
    return replace_child((CollectFn)packed[0], (const char *)packed[1]);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "worker") == 0) {
        if (argc != 3) return 2;
        return worker_main(argv[2]);
    }
    if (argc != 3) {
        fprintf(stderr, "usage: %s <plugin-a.so> <plugin-b.so>\n", argv[0]);
        return 2;
    }
    const char *pluginA = argv[1];
    const char *pluginB = argv[2];
    pid_t parent = getpid();

    void *handleA;
    uintptr_t baseA;
    int variantA;
    CollectFn collectA = load_collect(pluginA, &handleA, &baseA, &variantA);
    emit("MAP %" PRIu64 " %d 1 %" PRIxPTR " 0\n", now_ns(), (int)parent, baseA);

    run_child(inherited_adapter, (void *)collectA);
    run_child(direct_adapter, (void *)pluginB);
    void *packed[2] = {(void *)collectA, (void *)pluginB};
    run_child(replace_adapter, packed);

    emit("EXITP %" PRIu64 " %d 1 0 0\n", now_ns(), (int)parent);
    /* Keep the parent's mapping open until the process exits, as the batch
     * loader does; the kernel reclaims it at termination. */
    (void)handleA;
    return 0;
}
