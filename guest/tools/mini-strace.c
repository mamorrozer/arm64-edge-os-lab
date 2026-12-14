#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __aarch64__
/* Allow host syntax check if compiled natively, though primary target is aarch64 */
#include <asm/ptrace.h>
#endif

typedef struct {
    long nr;
    const char *name;
} syscall_name_t;

static const syscall_name_t ARM64_SYSCALLS[] = {
    {29, "ioctl"},
    {34, "mkdirat"},
    {35, "unlinkat"},
    {38, "renameat"},
    {48, "faccessat"},
    {49, "chdir"},
    {56, "openat"},
    {57, "close"},
    {61, "getdents64"},
    {62, "lseek"},
    {63, "read"},
    {64, "write"},
    {66, "writev"},
    {78, "readlinkat"},
    {79, "newfstatat"},
    {80, "fstat"},
    {82, "fsync"},
    {93, "exit"},
    {94, "exit_group"},
    {96, "set_tid_address"},
    {98, "futex"},
    {99, "set_robust_list"},
    {101, "nanosleep"},
    {113, "clock_gettime"},
    {134, "rt_sigaction"},
    {135, "rt_sigprocmask"},
    {160, "uname"},
    {172, "getpid"},
    {174, "getuid"},
    {175, "geteuid"},
    {176, "getgid"},
    {177, "getegid"},
    {198, "socket"},
    {200, "bind"},
    {201, "listen"},
    {202, "accept"},
    {203, "connect"},
    {206, "sendto"},
    {207, "recvfrom"},
    {214, "brk"},
    {215, "munmap"},
    {221, "execve"},
    {222, "mmap"},
    {226, "mprotect"},
    {233, "madvise"},
    {261, "prlimit64"},
    {276, "renameat2"},
    {278, "getrandom"},
    {291, "statx"},
    {439, "faccessat2"},
    {32, "flock"},
    {25, "fcntl"},
    {73, "ppoll"},
    {-1, NULL}
};

static const char *lookup_syscall(long nr) {
    for (size_t i = 0u; ARM64_SYSCALLS[i].name != NULL; ++i) {
        if (ARM64_SYSCALLS[i].nr == nr) {
            return ARM64_SYSCALLS[i].name;
        }
    }
    return NULL;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    long nr;
    uint64_t count;
    uint64_t total_ns;
    int64_t last_ret;
} sc_stat_t;

#define MAX_SC_STATS 256

static int cmp_sc_stat(const void *a, const void *b) {
    const sc_stat_t *sa = (const sc_stat_t *)a;
    const sc_stat_t *sb = (const sc_stat_t *)b;
    if (sb->count != sa->count) {
        return (sb->count > sa->count) ? 1 : -1;
    }
    if (sb->total_ns != sa->total_ns) {
        return (sb->total_ns > sa->total_ns) ? 1 : -1;
    }
    return (sa->nr > sb->nr) ? 1 : -1;
}

int main(int argc, char **argv) {
    const char *json_out = NULL;
    const char *trace_log = NULL;
    int cmd_idx = -1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_out = argv[++i];
        } else if (strcmp(argv[i], "--trace-log") == 0 && i + 1 < argc) {
            trace_log = argv[++i];
        } else {
            cmd_idx = i;
            break;
        }
    }

    if (cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: mini-strace [--json <out.json>] [--trace-log <out.txt>] -- <cmd> [args...]\n");
        return 2;
    }

    FILE *lfp = NULL;
    if (trace_log) {
        lfp = fopen(trace_log, "w");
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        if (lfp) fclose(lfp);
        return 1;
    }
    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
            perror("PTRACE_TRACEME");
            _exit(127);
        }
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        perror("execvp");
        _exit(127);
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        perror("waitpid");
        if (lfp) fclose(lfp);
        return 1;
    }
    if (ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD) != 0) {
        perror("PTRACE_SETOPTIONS");
        if (lfp) fclose(lfp);
        return 1;
    }

    sc_stat_t stats[MAX_SC_STATS];
    size_t nstats = 0u;
    uint64_t total_syscalls = 0u;
    int in_syscall = 0;
    long cur_nr = -1;
    uint64_t enter_ns = 0u;
    int child_exit_code = -1;

    while (1) {
        if (ptrace(PTRACE_SYSCALL, child, 0, 0) != 0) {
            break;
        }
        if (waitpid(child, &status, 0) < 0) {
            break;
        }
        if (WIFEXITED(status)) {
            child_exit_code = WEXITSTATUS(status);
            break;
        }
        if (WIFSIGNALED(status)) {
            child_exit_code = 128 + WTERMSIG(status);
            break;
        }
        if (WIFSTOPPED(status) && (WSTOPSIG(status) == (SIGTRAP | 0x80))) {
            uint64_t regs[36];
            memset(regs, 0, sizeof(regs));
            struct iovec iov;
            iov.iov_base = regs;
            iov.iov_len = sizeof(regs);
            if (ptrace(PTRACE_GETREGSET, child, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0) {
#if defined(__aarch64__)
                /* aarch64 user_pt_regs: x0..x30 are regs[0..30], sp=31, pc=32, pstate=33 */
                long sc_nr = (long)regs[8];
                int64_t sc_ret = (int64_t)regs[0];
#else
                long sc_nr = 0;
                int64_t sc_ret = 0;
#endif
                if (!in_syscall) {
                    in_syscall = 1;
                    cur_nr = sc_nr;
                    enter_ns = mono_ns();
                } else {
                    uint64_t dur = mono_ns() - enter_ns;
                    in_syscall = 0;
                    total_syscalls += 1u;

                    size_t idx = nstats;
                    for (size_t i = 0u; i < nstats; ++i) {
                        if (stats[i].nr == cur_nr) {
                            idx = i;
                            break;
                        }
                    }
                    if (idx == nstats && nstats < MAX_SC_STATS) {
                        stats[idx].nr = cur_nr;
                        stats[idx].count = 0u;
                        stats[idx].total_ns = 0u;
                        stats[idx].last_ret = 0;
                        nstats += 1u;
                    }
                    if (idx < nstats) {
                        stats[idx].count += 1u;
                        stats[idx].total_ns += dur;
                        stats[idx].last_ret = sc_ret;
                    }
                    if (lfp) {
                        const char *nm = lookup_syscall(cur_nr);
                        fprintf(lfp, "%s(%ld) = %lld (%llu us)\n",
                                nm ? nm : "sys", cur_nr,
                                (long long)sc_ret,
                                (unsigned long long)(dur / 1000ULL));
                    }
                }
            }
        }
    }

    if (lfp) {
        fclose(lfp);
    }

    qsort(stats, nstats, sizeof(stats[0]), cmp_sc_stat);

    FILE *jfp = json_out ? fopen(json_out, "w") : stdout;
    if (jfp) {
        fprintf(jfp, "{\n  \"command\": \"%s\",\n  \"child_exit_code\": %d,\n"
                     "  \"total_syscalls\": %llu,\n  \"unique_syscalls\": %zu,\n"
                     "  \"syscalls\": [\n",
                argv[cmd_idx], child_exit_code,
                (unsigned long long)total_syscalls, nstats);
        for (size_t i = 0u; i < nstats; ++i) {
            const char *nm = lookup_syscall(stats[i].nr);
            char fallback[32];
            if (!nm) {
                snprintf(fallback, sizeof(fallback), "sys_%ld", stats[i].nr);
                nm = fallback;
            }
            fprintf(jfp,
                    "    {\"nr\":%ld,\"name\":\"%s\",\"count\":%llu,\"total_us\":%llu,\"last_ret\":%lld}%s\n",
                    stats[i].nr, nm,
                    (unsigned long long)stats[i].count,
                    (unsigned long long)(stats[i].total_ns / 1000ULL),
                    (long long)stats[i].last_ret,
                    (i + 1u < nstats) ? "," : "");
        }
        fprintf(jfp, "  ]\n}\n");
        if (json_out) {
            fclose(jfp);
        }
    }

    return (child_exit_code >= 0) ? child_exit_code : 1;
}
