#include "ega/modbus_rtu.h"
#include "ega/rtu_bus.h"
#include "ega/runtime.h"
#include "ega/scheduler.h"
#include "ega/transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_requested = 0;

static void handle_stop_signal(int sig) {
    (void)sig;
    g_stop_requested = 1;
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
}

static void print_usage(void) {
    fprintf(stderr,
            "Usage:\n"
            "  ega-gateway poll --transport tcp|pty --target <host:port|path> [options]\n"
            "  ega-gateway schedule --transport tcp|pty --target <host:port|path> --units <u1,u2,...> [options]\n"
            "  ega-gateway health-check --state-file <path> [--rootfs-dir <path>] [--fail-marker <path>]\n"
            "  ega-gateway serve --listen <ip:port> --state-file <path> [options]\n"
            "  ega-gateway fault-crash --mode null-deref\n");
}

static int parse_u32(const char *s, uint32_t *out) {
    if (!s || *s < '0' || *s > '9' || !out) {
        return -1;
    }
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if ((end && *end != '\0') || v > 0xFFFFFFFFUL) {
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int parse_host_port(const char *target, char *host, size_t host_cap,
                           uint16_t *port) {
    if (!target || !host || host_cap == 0u || !port) {
        return -1;
    }
    const char *colon = strrchr(target, ':');
    if (!colon || colon == target || *(colon + 1) == '\0') {
        return -1;
    }
    size_t hlen = (size_t)(colon - target);
    if (hlen >= host_cap) {
        return -1;
    }
    memcpy(host, target, hlen);
    host[hlen] = '\0';
    uint32_t p = 0u;
    if (parse_u32(colon + 1, &p) != 0 || p == 0u || p > 65535u) {
        return -1;
    }
    *port = (uint16_t)p;
    return 0;
}

static void write_hex(FILE *fp, const uint8_t *buf, size_t len) {
    fputc('"', fp);
    for (size_t i = 0; i < len; ++i) {
        fprintf(fp, "%02x", buf[i]);
    }
    fputc('"', fp);
}

static void persist_runtime_state(const char *state_file, const ega_metrics_t *m,
                                  int stopped_by_signal) {
    if (!state_file) {
        return;
    }
    ega_runtime_state_t st;
    memset(&st, 0, sizeof(st));
    (void)ega_state_load(state_file, &st);
    st.magic = EGA_STATE_MAGIC;
    st.version = EGA_STATE_VERSION;
    st.boot_count += 1u;
    st.polls_total += m->polls_total;
    st.polls_ok += m->polls_ok;
    st.last_update_ms = (uint64_t)ega_clock_mono_ms();
    snprintf(st.last_stop, sizeof(st.last_stop), "%s",
             stopped_by_signal ? "signal" : "normal");
    (void)ega_state_save_atomic(state_file, &st);
}

static void write_prom_file_atomic(const char *path, const ega_metrics_t *m,
                                   const ega_scheduler_t *sched) {
    if (!path) {
        return;
    }
    char *buf = NULL;
    size_t len = 0u;
    FILE *mfp = open_memstream(&buf, &len);
    if (!mfp) {
        return;
    }
    if (sched) {
        ega_sched_write_prometheus(sched, mfp);
    } else {
        ega_metrics_write_prometheus(m, mfp);
    }
    fclose(mfp);
    if (buf) {
        (void)ega_write_file_atomic(path, buf, len);
        free(buf);
    }
}

static int cmd_poll(int argc, char *const *argv) {
    const char *transport_kind = NULL;
    const char *target = NULL;
    uint32_t unit = 1u;
    uint32_t func = 3u;
    uint32_t addr = 0u;
    uint32_t count = 2u;
    uint32_t polls = 1u;
    uint32_t interval_ms = 0u;
    uint32_t connect_timeout_ms = 3000u;
    const char *state_file = NULL;
    const char *lock_file = NULL;
    const char *log_file = NULL;
    const char *json_out = NULL;
    const char *prom_out = NULL;

    ega_bus_config_t cfg;
    ega_bus_config_default(&cfg);

    for (int i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (i + 1 >= argc) {
            fprintf(stderr, "Missing value for %s\n", arg);
            return 2;
        }
        const char *val = argv[++i];
        if (strcmp(arg, "--transport") == 0) {
            transport_kind = val;
        } else if (strcmp(arg, "--target") == 0) {
            target = val;
        } else if (strcmp(arg, "--unit") == 0) {
            if (parse_u32(val, &unit) != 0) return 2;
        } else if (strcmp(arg, "--func") == 0) {
            if (parse_u32(val, &func) != 0) return 2;
        } else if (strcmp(arg, "--addr") == 0) {
            if (parse_u32(val, &addr) != 0) return 2;
        } else if (strcmp(arg, "--count") == 0) {
            if (parse_u32(val, &count) != 0) return 2;
        } else if (strcmp(arg, "--polls") == 0) {
            if (parse_u32(val, &polls) != 0) return 2;
        } else if (strcmp(arg, "--interval-ms") == 0) {
            if (parse_u32(val, &interval_ms) != 0) return 2;
        } else if (strcmp(arg, "--connect-timeout-ms") == 0) {
            if (parse_u32(val, &connect_timeout_ms) != 0) return 2;
        } else if (strcmp(arg, "--response-timeout-ms") == 0) {
            if (parse_u32(val, &cfg.response_timeout_ms) != 0) return 2;
        } else if (strcmp(arg, "--byte-timeout-ms") == 0) {
            if (parse_u32(val, &cfg.byte_timeout_ms) != 0) return 2;
        } else if (strcmp(arg, "--quiet-ms") == 0) {
            if (parse_u32(val, &cfg.quiet_guard_ms) != 0) return 2;
        } else if (strcmp(arg, "--quarantine-ms") == 0) {
            if (parse_u32(val, &cfg.quarantine_ms) != 0) return 2;
        } else if (strcmp(arg, "--startup-ms") == 0) {
            if (parse_u32(val, &cfg.startup_residual_ms) != 0) return 2;
        } else if (strcmp(arg, "--state-file") == 0) {
            state_file = val;
        } else if (strcmp(arg, "--lock-file") == 0) {
            lock_file = val;
        } else if (strcmp(arg, "--log-file") == 0) {
            log_file = val;
        } else if (strcmp(arg, "--json-out") == 0) {
            json_out = val;
        } else if (strcmp(arg, "--prom-out") == 0) {
            prom_out = val;
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return 2;
        }
    }

    if (!transport_kind) {
        print_usage();
        return 2;
    }
    if (!target) {
        print_usage();
        return 2;
    }
    if (polls == 0u) {
        print_usage();
        return 2;
    }

    install_signal_handlers();
    if (state_file) {
        (void)ega_state_cleanup_orphans(state_file);
    }

    int lock_fd = -1;
    if (lock_file) {
        lock_fd = ega_lock_acquire(lock_file);
        if (lock_fd < 0) {
            fprintf(stderr, "Failed to acquire instance lock: %s\n", lock_file);
            return 3;
        }
    }

    ega_transport_t xfer;
    memset(&xfer, 0, sizeof(xfer));
    if (strcmp(transport_kind, "tcp") == 0) {
        char host[256];
        uint16_t port = 0u;
        if (parse_host_port(target, host, sizeof(host), &port) != 0 ||
            ega_transport_open_tcp(host, port, connect_timeout_ms, &xfer) != 0) {
            ega_lock_release(lock_fd);
            fprintf(stderr, "Failed to connect TCP target: %s\n", target);
            return 4;
        }
    } else if (strcmp(transport_kind, "pty") == 0) {
        if (ega_transport_open_pty(target, &xfer) != 0) {
            ega_lock_release(lock_fd);
            fprintf(stderr, "Failed to open PTY target: %s\n", target);
            return 4;
        }
    } else {
        ega_lock_release(lock_fd);
        fprintf(stderr, "Unsupported transport: %s\n", transport_kind);
        return 2;
    }

    (void)ega_sd_notify(NULL, "READY=1\nSTATUS=polling");

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &cfg);
    if (ega_bus_startup(&bus) != 0) {
        ega_transport_close(&xfer);
        ega_lock_release(lock_fd);
        fprintf(stderr, "Bus startup failed\n");
        return 5;
    }

    ega_bus_tx_result_t *results =
        (ega_bus_tx_result_t *)calloc((size_t)polls, sizeof(*results));
    if (!results) {
        ega_transport_close(&xfer);
        ega_lock_release(lock_fd);
        return 6;
    }

    uint32_t done_polls = 0u;
    for (uint32_t p = 0; p < polls && !g_stop_requested; ++p) {
        (void)ega_bus_transact(&bus, (uint8_t)unit, (uint8_t)func,
                               (uint16_t)addr, (uint16_t)count, NULL,
                               &results[p]);
        done_polls += 1u;
        (void)ega_sd_notify(NULL, "WATCHDOG=1");
        if (log_file) {
            char line[256];
            snprintf(line, sizeof(line),
                     "poll=%u status=%s exc=%u rtt_ms=%llu bus=%s",
                     p + 1u, ega_mb_status_str(results[p].status),
                     (unsigned)results[p].exception_code,
                     (unsigned long long)results[p].rtt_ms,
                     ega_bus_state_str(results[p].state_after));
            (void)ega_log_write(log_file, 262144u, line);
        }
        if (interval_ms > 0u && p + 1u < polls && !g_stop_requested) {
            ega_sleep_ms(interval_ms);
        }
    }

    persist_runtime_state(state_file, &bus.metrics, (int)g_stop_requested);

    char *jbuf = NULL;
    size_t jlen = 0u;
    FILE *out = json_out ? open_memstream(&jbuf, &jlen) : stdout;
    if (!out) {
        out = stdout;
    }

    fprintf(out, "{\n  \"transport\": \"%s\",\n  \"target\": \"%s\",\n  \"per_poll\": [\n",
            transport_kind, target);
    for (uint32_t p = 0; p < done_polls; ++p) {
        const ega_bus_tx_result_t *r = &results[p];
        fprintf(out,
                "    {\"seq\":%u,\"status\":\"%s\",\"exception_code\":%u,"
                "\"rtt_ms\":%llu,\"rx_hex\":",
                p + 1u, ega_mb_status_str(r->status),
                (unsigned)r->exception_code, (unsigned long long)r->rtt_ms);
        write_hex(out, r->rx_raw, r->rx_len);
        fprintf(out, ",\"registers\":[");
        for (uint16_t j = 0; j < r->reg_count; ++j) {
            fprintf(out, "%s%u", (j > 0u) ? "," : "", (unsigned)r->regs[j]);
        }
        fprintf(out, "],\"bus_state_after\":\"%s\"}%s\n",
                ega_bus_state_str(r->state_after),
                (p + 1u < done_polls) ? "," : "");
    }
    fprintf(out, "  ],\n  \"metrics\": ");
    ega_metrics_write_json(&bus.metrics, out);
    fprintf(out, "\n}\n");

    if (out != stdout) {
        fclose(out);
        if (jbuf) {
            (void)ega_write_file_atomic(json_out, jbuf, jlen);
            free(jbuf);
        }
    }

    write_prom_file_atomic(prom_out, &bus.metrics, NULL);

    (void)ega_sd_notify(NULL, "STOPPING=1");
    free(results);
    ega_bus_stop(&bus);
    ega_transport_close(&xfer);
    ega_lock_release(lock_fd);
    return 0;
}

static int cmd_health_check(int argc, char *const *argv) {
    const char *state_file = NULL;
    const char *rootfs_dir = NULL;
    const char *fail_marker = NULL;

    for (int i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (i + 1 >= argc) {
            return 2;
        }
        const char *val = argv[++i];
        if (strcmp(arg, "--state-file") == 0) {
            state_file = val;
        } else if (strcmp(arg, "--rootfs-dir") == 0) {
            rootfs_dir = val;
        } else if (strcmp(arg, "--fail-marker") == 0) {
            fail_marker = val;
        } else {
            return 2;
        }
    }

    if (!state_file) {
        fprintf(stderr, "health-check requires --state-file\n");
        return 2;
    }

    if (fail_marker && access(fail_marker, F_OK) == 0) {
        fprintf(stderr, "health-check FAIL: fail marker present (%s)\n", fail_marker);
        return 10;
    }

    if (rootfs_dir && access(rootfs_dir, R_OK | X_OK) != 0) {
        fprintf(stderr, "health-check FAIL: rootfs dir inaccessible (%s)\n", rootfs_dir);
        return 11;
    }

    ega_runtime_state_t st;
    memset(&st, 0, sizeof(st));
    (void)ega_state_load(state_file, &st);
    st.magic = EGA_STATE_MAGIC;
    st.version = EGA_STATE_VERSION;
    st.boot_count += 1u;
    st.last_update_ms = (uint64_t)ega_clock_mono_ms();
    snprintf(st.last_stop, sizeof(st.last_stop), "%s", "health-ok");
    if (ega_state_save_atomic(state_file, &st) != 0) {
        fprintf(stderr, "health-check FAIL: atomic state save failed\n");
        return 12;
    }

    ega_runtime_state_t verify_st;
    if (ega_state_load(state_file, &verify_st) != 0 ||
        verify_st.boot_count != st.boot_count) {
        fprintf(stderr, "health-check FAIL: atomic state verify failed\n");
        return 13;
    }

    printf("{\"status\":\"healthy\",\"boot_count\":%u}\n", verify_st.boot_count);
    return 0;
}

static int open_transport(const char *transport_kind, const char *target,
                          uint32_t connect_timeout_ms, ega_transport_t *xfer) {
    memset(xfer, 0, sizeof(*xfer));
    if (strcmp(transport_kind, "tcp") == 0) {
        char host[256];
        uint16_t port = 0u;
        if (parse_host_port(target, host, sizeof(host), &port) != 0 ||
            ega_transport_open_tcp(host, port, connect_timeout_ms, xfer) != 0) {
            fprintf(stderr, "Failed to connect TCP target: %s\n", target);
            return 4;
        }
        return 0;
    }
    if (strcmp(transport_kind, "pty") == 0) {
        if (ega_transport_open_pty(target, xfer) != 0) {
            fprintf(stderr, "Failed to open PTY target: %s\n", target);
            return 4;
        }
        return 0;
    }
    fprintf(stderr, "Unsupported transport: %s\n", transport_kind);
    return 2;
}

static int parse_units_csv(const char *csv, ega_scheduler_t *sched,
                           uint8_t func, uint16_t addr, uint16_t count) {
    if (!csv || *csv == '\0') {
        return -1;
    }
    char buf[256];
    size_t len = strlen(csv);
    if (len >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, csv, len + 1u);
    char *p = buf;
    while (p && *p != '\0') {
        char *comma = strchr(p, ',');
        if (comma) {
            *comma = '\0';
        }
        uint32_t u = 0u;
        if (parse_u32(p, &u) != 0 || u == 0u || u > 247u) {
            return -1;
        }
        ega_slave_spec_t spec = {(uint8_t)u, func, addr, count};
        if (ega_sched_add_slave(sched, &spec) != 0) {
            return -1;
        }
        p = comma ? (comma + 1) : NULL;
    }
    return (sched->slave_count > 0u) ? 0 : -1;
}

static int cmd_schedule(int argc, char *const *argv) {
    const char *transport_kind = NULL;
    const char *target = NULL;
    const char *units_csv = NULL;
    uint32_t func = 3u;
    uint32_t addr = 0u;
    uint32_t count = 2u;
    uint32_t rounds = 4u;
    uint32_t interval_ms = 0u;
    uint32_t connect_timeout_ms = 3000u;
    const char *state_file = NULL;
    const char *lock_file = NULL;
    const char *json_out = NULL;
    const char *prom_out = NULL;

    ega_bus_config_t bcfg;
    ega_bus_config_default(&bcfg);
    ega_sched_config_t scfg;
    ega_sched_config_default(&scfg);

    for (int i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (i + 1 >= argc) {
            fprintf(stderr, "Missing value for %s\n", arg);
            return 2;
        }
        const char *val = argv[++i];
        if (strcmp(arg, "--transport") == 0) {
            transport_kind = val;
        } else if (strcmp(arg, "--target") == 0) {
            target = val;
        } else if (strcmp(arg, "--units") == 0) {
            units_csv = val;
        } else if (strcmp(arg, "--func") == 0) {
            if (parse_u32(val, &func) != 0) return 2;
        } else if (strcmp(arg, "--addr") == 0) {
            if (parse_u32(val, &addr) != 0) return 2;
        } else if (strcmp(arg, "--count") == 0) {
            if (parse_u32(val, &count) != 0) return 2;
        } else if (strcmp(arg, "--rounds") == 0) {
            if (parse_u32(val, &rounds) != 0) return 2;
        } else if (strcmp(arg, "--interval-ms") == 0) {
            if (parse_u32(val, &interval_ms) != 0) return 2;
        } else if (strcmp(arg, "--connect-timeout-ms") == 0) {
            if (parse_u32(val, &connect_timeout_ms) != 0) return 2;
        } else if (strcmp(arg, "--state-file") == 0) {
            state_file = val;
        } else if (strcmp(arg, "--lock-file") == 0) {
            lock_file = val;
        } else if (strcmp(arg, "--fail-threshold") == 0) {
            if (parse_u32(val, &scfg.fail_threshold) != 0) return 2;
        } else if (strcmp(arg, "--cooldown-rounds") == 0) {
            if (parse_u32(val, &scfg.cooldown_rounds) != 0) return 2;
        } else if (strcmp(arg, "--max-cooldown-rounds") == 0) {
            if (parse_u32(val, &scfg.max_cooldown_rounds) != 0) return 2;
        } else if (strcmp(arg, "--response-timeout-ms") == 0) {
            if (parse_u32(val, &bcfg.response_timeout_ms) != 0) return 2;
        } else if (strcmp(arg, "--byte-timeout-ms") == 0) {
            if (parse_u32(val, &bcfg.byte_timeout_ms) != 0) return 2;
        } else if (strcmp(arg, "--quiet-ms") == 0) {
            if (parse_u32(val, &bcfg.quiet_guard_ms) != 0) return 2;
        } else if (strcmp(arg, "--quarantine-ms") == 0) {
            if (parse_u32(val, &bcfg.quarantine_ms) != 0) return 2;
        } else if (strcmp(arg, "--startup-ms") == 0) {
            if (parse_u32(val, &bcfg.startup_residual_ms) != 0) return 2;
        } else if (strcmp(arg, "--json-out") == 0) {
            json_out = val;
        } else if (strcmp(arg, "--prom-out") == 0) {
            prom_out = val;
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return 2;
        }
    }

    if (!transport_kind || !target || !units_csv || rounds == 0u) {
        print_usage();
        return 2;
    }

    install_signal_handlers();
    if (state_file) {
        (void)ega_state_cleanup_orphans(state_file);
    }

    int lock_fd = -1;
    if (lock_file) {
        lock_fd = ega_lock_acquire(lock_file);
        if (lock_fd < 0) {
            fprintf(stderr, "Failed to acquire instance lock: %s\n", lock_file);
            return 3;
        }
    }

    ega_transport_t xfer;
    int trc = open_transport(transport_kind, target, connect_timeout_ms, &xfer);
    if (trc != 0) {
        ega_lock_release(lock_fd);
        return trc;
    }

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &bcfg);
    if (ega_bus_startup(&bus) != 0) {
        ega_transport_close(&xfer);
        ega_lock_release(lock_fd);
        fprintf(stderr, "Bus startup failed\n");
        return 5;
    }

    ega_scheduler_t sched;
    (void)ega_sched_init(&sched, &bus, &scfg);
    if (parse_units_csv(units_csv, &sched, (uint8_t)func, (uint16_t)addr,
                        (uint16_t)count) != 0) {
        ega_bus_stop(&bus);
        ega_transport_close(&xfer);
        ega_lock_release(lock_fd);
        fprintf(stderr, "Invalid --units list: %s\n", units_csv);
        return 2;
    }

    (void)ega_sd_notify(NULL, "READY=1\nSTATUS=scheduling");

    for (uint32_t r = 0u; r < rounds && !g_stop_requested; ++r) {
        if (ega_sched_run_round(&sched) != 0) {
            break;
        }
        (void)ega_sd_notify(NULL, "WATCHDOG=1");
        if (interval_ms > 0u && r + 1u < rounds && !g_stop_requested) {
            ega_sleep_ms(interval_ms);
        }
    }

    persist_runtime_state(state_file, &bus.metrics, (int)g_stop_requested);

    char *jbuf = NULL;
    size_t jlen = 0u;
    FILE *out = json_out ? open_memstream(&jbuf, &jlen) : stdout;
    if (!out) {
        out = stdout;
    }
    fprintf(out, "{\n  \"transport\": \"%s\",\n  \"target\": \"%s\",\n"
                 "  \"rounds\": %llu,\n  \"stopped_by_signal\": %s,\n  \"slaves\": ",
            transport_kind, target, (unsigned long long)sched.rounds_completed,
            g_stop_requested ? "true" : "false");
    ega_sched_write_json(&sched, out);
    fprintf(out, ",\n  \"metrics\": ");
    ega_metrics_write_json(&bus.metrics, out);
    fprintf(out, "\n}\n");
    if (out != stdout) {
        fclose(out);
        if (jbuf) {
            (void)ega_write_file_atomic(json_out, jbuf, jlen);
            free(jbuf);
        }
    }

    write_prom_file_atomic(prom_out, &bus.metrics, &sched);

    (void)ega_sd_notify(NULL, "STOPPING=1");
    ega_bus_stop(&bus);
    ega_transport_close(&xfer);
    ega_lock_release(lock_fd);
    return 0;
}

static void read_slot_release(const char *slot_file, char *slot_out, size_t slot_cap,
                              char *ver_out, size_t ver_cap) {
    snprintf(slot_out, slot_cap, "%s", "unknown");
    snprintf(ver_out, ver_cap, "%s", "unknown");
    if (!slot_file) {
        return;
    }
    FILE *fp = fopen(slot_file, "r");
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        if (strncmp(line, "SLOT_NAME=", 10) == 0 && slot_cap > 0u) {
            snprintf(slot_out, slot_cap, "%.*s", (int)(slot_cap - 1u), line + 10);
        } else if (strncmp(line, "SLOT_VERSION=", 13) == 0 && ver_cap > 0u) {
            snprintf(ver_out, ver_cap, "%.*s", (int)(ver_cap - 1u), line + 13);
        }
    }
    fclose(fp);
}

static int send_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int cmd_serve(int argc, char *const *argv) {
    const char *listen_addr = "0.0.0.0:18080";
    const char *state_file = NULL;
    const char *lock_file = NULL;
    const char *log_file = NULL;
    const char *slot_file = "/etc/os-slot-release";
    const char *fail_marker = "/etc/ega_fail_boot";
    uint32_t log_max_bytes = 1048576u;

    for (int i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (i + 1 >= argc) {
            fprintf(stderr, "Missing value for %s\n", arg);
            return 2;
        }
        const char *val = argv[++i];
        if (strcmp(arg, "--listen") == 0) {
            listen_addr = val;
        } else if (strcmp(arg, "--state-file") == 0) {
            state_file = val;
        } else if (strcmp(arg, "--lock-file") == 0) {
            lock_file = val;
        } else if (strcmp(arg, "--log-file") == 0) {
            log_file = val;
        } else if (strcmp(arg, "--slot-file") == 0) {
            slot_file = val;
        } else if (strcmp(arg, "--fail-marker") == 0) {
            fail_marker = val;
        } else if (strcmp(arg, "--log-max-bytes") == 0) {
            if (parse_u32(val, &log_max_bytes) != 0) return 2;
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return 2;
        }
    }

    if (!state_file) {
        fprintf(stderr, "serve requires --state-file\n");
        return 2;
    }

    char host[128];
    uint16_t port = 0u;
    if (parse_host_port(listen_addr, host, sizeof(host), &port) != 0) {
        fprintf(stderr, "Invalid --listen address: %s\n", listen_addr);
        return 2;
    }

    install_signal_handlers();
    (void)ega_state_cleanup_orphans(state_file);

    int lock_fd = -1;
    if (lock_file) {
        lock_fd = ega_lock_acquire(lock_file);
        if (lock_fd < 0) {
            fprintf(stderr, "Failed to acquire instance lock: %s\n", lock_file);
            return 3;
        }
    }

    if (fail_marker && access(fail_marker, F_OK) == 0) {
        if (log_file) {
            (void)ega_log_write(log_file, (size_t)log_max_bytes,
                                "serve abort: fail marker present");
        }
        fprintf(stderr, "serve FAIL: fail marker present (%s)\n", fail_marker);
        ega_lock_release(lock_fd);
        return 10;
    }

    char slot_name[16];
    char slot_ver[64];
    read_slot_release(slot_file, slot_name, sizeof(slot_name), slot_ver, sizeof(slot_ver));

    ega_runtime_state_t st;
    memset(&st, 0, sizeof(st));
    (void)ega_state_load(state_file, &st);
    st.magic = EGA_STATE_MAGIC;
    st.version = EGA_STATE_VERSION;
    st.boot_count += 1u;
    st.last_update_ms = (uint64_t)ega_clock_mono_ms();
    snprintf(st.active_slot, sizeof(st.active_slot), "%s", slot_name);
    snprintf(st.last_stop, sizeof(st.last_stop), "%s", "running");
    if (ega_state_save_atomic(state_file, &st) != 0) {
        fprintf(stderr, "serve FAIL: cannot persist initial state\n");
        ega_lock_release(lock_fd);
        return 12;
    }

    int srv_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv_fd < 0) {
        perror("socket");
        ega_lock_release(lock_fd);
        return 4;
    }
    int opt = 1;
    (void)setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(port);
    if (strcmp(host, "0.0.0.0") == 0) {
        saddr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &saddr.sin_addr) != 1) {
        fprintf(stderr, "Unsupported IPv4 listen host: %s\n", host);
        close(srv_fd);
        ega_lock_release(lock_fd);
        return 2;
    }

    if (bind(srv_fd, (const struct sockaddr *)&saddr, sizeof(saddr)) != 0 ||
        listen(srv_fd, 16) != 0) {
        perror("bind/listen");
        close(srv_fd);
        ega_lock_release(lock_fd);
        return 4;
    }

    int64_t start_ms = ega_clock_mono_ms();
    uint64_t reqs = 0u;
    if (log_file) {
        char line[256];
        snprintf(line, sizeof(line),
                 "serve started listen=%s slot=%s version=%s boot_count=%u",
                 listen_addr, slot_name, slot_ver, st.boot_count);
        (void)ega_log_write(log_file, (size_t)log_max_bytes, line);
    }
    (void)ega_sd_notify(NULL, "READY=1\nSTATUS=serving");

    while (!g_stop_requested) {
        struct pollfd pfd;
        pfd.fd = srv_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 500);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            (void)ega_sd_notify(NULL, "WATCHDOG=1");
            continue;
        }
        if ((pfd.revents & POLLIN) != 0) {
            int cfd = accept(srv_fd, NULL, NULL);
            if (cfd < 0) {
                continue;
            }
            struct timeval tv;
            tv.tv_sec = 2;
            tv.tv_usec = 0;
            (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            char req[1024];
            ssize_t rn = recv(cfd, req, sizeof(req) - 1u, 0);
            if (rn > 0) {
                req[rn] = '\0';
                reqs += 1u;
                int64_t now_ms = ega_clock_mono_ms();
                uint64_t up_ms = (now_ms >= start_ms) ? (uint64_t)(now_ms - start_ms) : 0u;

                char body[512];
                char resp[768];
                if (strncmp(req, "GET /metrics", 12) == 0) {
                    int blen = snprintf(
                        body, sizeof(body),
                        "# TYPE ega_gateway_boot_count counter\n"
                        "ega_gateway_boot_count{slot=\"%s\",version=\"%s\"} %u\n"
                        "# TYPE ega_gateway_http_requests_total counter\n"
                        "ega_gateway_http_requests_total %llu\n"
                        "# TYPE ega_gateway_uptime_ms gauge\n"
                        "ega_gateway_uptime_ms %llu\n",
                        slot_name, slot_ver, st.boot_count,
                        (unsigned long long)reqs, (unsigned long long)up_ms);
                    int rlen = snprintf(
                        resp, sizeof(resp),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/plain; version=0.0.4\r\n"
                        "Content-Length: %d\r\n"
                        "Connection: close\r\n\r\n%s",
                        blen, body);
                    if (rlen > 0 && (size_t)rlen < sizeof(resp)) {
                        (void)send_all_fd(cfd, resp, (size_t)rlen);
                    }
                } else {
                    int blen = snprintf(
                        body, sizeof(body),
                        "{\"healthy\":true,\"slot\":\"%s\",\"version\":\"%s\","
                        "\"pid\":%ld,\"boot_count\":%u,\"uptime_ms\":%llu,"
                        "\"requests_served\":%llu}\n",
                        slot_name, slot_ver, (long)getpid(), st.boot_count,
                        (unsigned long long)up_ms, (unsigned long long)reqs);
                    int rlen = snprintf(
                        resp, sizeof(resp),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %d\r\n"
                        "Connection: close\r\n\r\n%s",
                        blen, body);
                    if (rlen > 0 && (size_t)rlen < sizeof(resp)) {
                        (void)send_all_fd(cfd, resp, (size_t)rlen);
                    }
                }
            }
            close(cfd);
        }
    }

    (void)ega_state_load(state_file, &st);
    st.magic = EGA_STATE_MAGIC;
    st.version = EGA_STATE_VERSION;
    st.last_update_ms = (uint64_t)ega_clock_mono_ms();
    st.polls_total += reqs;
    st.polls_ok += reqs;
    snprintf(st.active_slot, sizeof(st.active_slot), "%s", slot_name);
    snprintf(st.last_stop, sizeof(st.last_stop), "%s",
             g_stop_requested ? "signal" : "normal");
    (void)ega_state_save_atomic(state_file, &st);
    if (log_file) {
        (void)ega_log_write(log_file, (size_t)log_max_bytes, "serve stopped cleanly");
    }
    (void)ega_sd_notify(NULL, "STOPPING=1");
    close(srv_fd);
    ega_lock_release(lock_fd);
    return 0;
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int ega_trigger_null_deref(int magic) {
    volatile int *bad_ptr = NULL;
    *bad_ptr = magic;
    return *bad_ptr;
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int ega_fault_dispatch(const char *mode) {
    if (strcmp(mode, "null-deref") == 0) {
        return ega_trigger_null_deref(42);
    }
    fprintf(stderr, "Unsupported fault-crash mode: %s\n", mode);
    return 2;
}

static int cmd_fault_crash(int argc, char *const *argv) {
    const char *mode = "null-deref";
    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else {
            return 2;
        }
    }
    return ega_fault_dispatch(mode);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    if (strcmp(argv[1], "poll") == 0) {
        return cmd_poll(argc, argv);
    }
    if (strcmp(argv[1], "schedule") == 0) {
        return cmd_schedule(argc, argv);
    }
    if (strcmp(argv[1], "health-check") == 0) {
        return cmd_health_check(argc, argv);
    }
    if (strcmp(argv[1], "serve") == 0) {
        return cmd_serve(argc, argv);
    }
    if (strcmp(argv[1], "fault-crash") == 0) {
        return cmd_fault_crash(argc, argv);
    }
    print_usage();
    return 2;
}
