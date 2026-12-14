#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define BOOTSTATE_DIR "/bootstate"
#define BOOTENV_PATH  "/bootstate/boot_env.kv"
#define CURBOOT_PATH  "/bootstate/current_boot.kv"
#define NEWROOT_DIR   "/mnt/newroot"

typedef struct {
    char active_slot[16];
    char pending_slot[16];
    char fallback_slot[16];
    uint32_t attempts_left;
    char committed_version[64];
    char pending_version[64];
    uint32_t boot_count;
    uint32_t rollback_count;
    char last_event[64];
} boot_env_t;

static void boot_env_default(boot_env_t *e) {
    memset(e, 0, sizeof(*e));
    snprintf(e->active_slot, sizeof(e->active_slot), "%s", "A");
    snprintf(e->pending_slot, sizeof(e->pending_slot), "%s", "none");
    snprintf(e->fallback_slot, sizeof(e->fallback_slot), "%s", "A");
    e->attempts_left = 0u;
    snprintf(e->committed_version, sizeof(e->committed_version), "%s", "v1.0.0");
    snprintf(e->pending_version, sizeof(e->pending_version), "%s", "none");
    e->boot_count = 0u;
    e->rollback_count = 0u;
    snprintf(e->last_event, sizeof(e->last_event), "%s", "init");
}

static void trim_crlf(char *s) {
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == '\n' || s[len - 1u] == '\r')) {
        s[--len] = '\0';
    }
}

static int parse_u32_strict(const char *s, uint32_t *out) {
    if (!s || *s < '0' || *s > '9' || !out) {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v > 0xFFFFFFFFUL) {
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static void boot_env_load(const char *path, boot_env_t *e) {
    boot_env_default(e);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_crlf(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        if (strcmp(k, "active_slot") == 0) {
            snprintf(e->active_slot, sizeof(e->active_slot), "%s", v);
        } else if (strcmp(k, "pending_slot") == 0) {
            snprintf(e->pending_slot, sizeof(e->pending_slot), "%s", v);
        } else if (strcmp(k, "fallback_slot") == 0) {
            snprintf(e->fallback_slot, sizeof(e->fallback_slot), "%s", v);
        } else if (strcmp(k, "attempts_left") == 0) {
            if (parse_u32_strict(v, &e->attempts_left) != 0) {
                fprintf(stderr, "[BOOTSELECT] invalid attempts_left=%s, forcing 0\n", v);
                e->attempts_left = 0u;
            }
        } else if (strcmp(k, "committed_version") == 0) {
            snprintf(e->committed_version, sizeof(e->committed_version), "%s", v);
        } else if (strcmp(k, "pending_version") == 0) {
            snprintf(e->pending_version, sizeof(e->pending_version), "%s", v);
        } else if (strcmp(k, "boot_count") == 0) {
            (void)parse_u32_strict(v, &e->boot_count);
        } else if (strcmp(k, "rollback_count") == 0) {
            (void)parse_u32_strict(v, &e->rollback_count);
        } else if (strcmp(k, "last_event") == 0) {
            snprintf(e->last_event, sizeof(e->last_event), "%s", v);
        }
    }
    fclose(fp);
}

static int write_file_atomic(const char *path, const char *buf, size_t len) {
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            (void)unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp);
        return -1;
    }
    close(fd);
    if (rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    int dfd = open(BOOTSTATE_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return 0;
}

static int boot_env_save(const boot_env_t *e) {
    char buf[1024];
    int n = snprintf(
        buf, sizeof(buf),
        "active_slot=%s\n"
        "pending_slot=%s\n"
        "fallback_slot=%s\n"
        "attempts_left=%u\n"
        "committed_version=%s\n"
        "pending_version=%s\n"
        "boot_count=%u\n"
        "rollback_count=%u\n"
        "last_event=%s\n",
        e->active_slot, e->pending_slot, e->fallback_slot,
        e->attempts_left, e->committed_version, e->pending_version,
        e->boot_count, e->rollback_count, e->last_event);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    return write_file_atomic(BOOTENV_PATH, buf, (size_t)n);
}

static int cleanup_orphans(void) {
    DIR *dp = opendir(BOOTSTATE_DIR);
    if (!dp) return 0;
    int removed = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dp)) != NULL) {
        if (strstr(ent->d_name, ".tmp.") != NULL) {
            char full[512];
            snprintf(full, sizeof(full), "%s/%s", BOOTSTATE_DIR, ent->d_name);
            if (unlink(full) == 0) {
                ++removed;
            }
        }
    }
    closedir(dp);
    return removed;
}

static const char *slot_device(const char *slot) {
    return (strcmp(slot, "B") == 0) ? "/dev/vda3" : "/dev/vda2";
}

static void wait_for_devices(void) {
    struct stat st;
    for (int i = 0; i < 50; ++i) {
        if (stat("/dev/vda2", &st) == 0 && stat("/dev/vda3", &st) == 0) {
            return;
        }
        usleep(100000);
    }
}

int main(void) {
    (void)mkdir("/proc", 0555);
    (void)mkdir("/sys", 0555);
    (void)mkdir(NEWROOT_DIR, 0755);
    (void)mkdir(BOOTSTATE_DIR, 0755);

    if (mount("proc", "/proc", "proc", 0, NULL) != 0 && errno != EBUSY) {
        perror("[BOOTSELECT] mount /proc");
    }
    if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0 && errno != EBUSY) {
        perror("[BOOTSELECT] mount /sys");
    }

    wait_for_devices();

    int orphans = cleanup_orphans();
    printf("[BOOTSELECT] cleaned_orphans=%d\n", orphans);

    boot_env_t env;
    boot_env_load(BOOTENV_PATH, &env);
    env.boot_count += 1u;

    char boot_target[16];
    if (strcmp(env.pending_slot, "A") == 0 || strcmp(env.pending_slot, "B") == 0) {
        if (env.attempts_left > 0u) {
            uint32_t old_att = env.attempts_left;
            env.attempts_left -= 1u;
            snprintf(boot_target, sizeof(boot_target), "%s", env.pending_slot);
            snprintf(env.last_event, sizeof(env.last_event), "%s", "try_pending_slot");
            printf("[BOOTSELECT] trying pending slot %s (attempts_left %u -> %u)\n",
                   boot_target, old_att, env.attempts_left);
        } else {
            snprintf(env.active_slot, sizeof(env.active_slot), "%s", env.fallback_slot);
            snprintf(env.pending_slot, sizeof(env.pending_slot), "%s", "none");
            snprintf(env.pending_version, sizeof(env.pending_version), "%s", "none");
            env.rollback_count += 1u;
            snprintf(env.last_event, sizeof(env.last_event), "%s", "auto_rollback_attempts_exhausted");
            snprintf(boot_target, sizeof(boot_target), "%s", env.fallback_slot);
            printf("[BOOTSELECT] AUTO_ROLLBACK to fallback slot %s (rollback_count=%u)\n",
                   boot_target, env.rollback_count);
        }
    } else {
        snprintf(boot_target, sizeof(boot_target), "%s", env.active_slot);
        snprintf(env.last_event, sizeof(env.last_event), "%s", "boot_active_slot");
        printf("[BOOTSELECT] active slot %s (boot_count=%u)\n",
               boot_target, env.boot_count);
    }

    if (boot_env_save(&env) != 0) {
        perror("[BOOTSELECT] boot_env_save");
    }

    const char *dev = slot_device(boot_target);
    if (mount(dev, NEWROOT_DIR, "ext4", 0, NULL) != 0) {
        fprintf(stderr, "[BOOTSELECT] mount %s failed: %s\n", dev, strerror(errno));
        if (strcmp(boot_target, env.fallback_slot) != 0) {
            snprintf(boot_target, sizeof(boot_target), "%s", env.fallback_slot);
            snprintf(env.active_slot, sizeof(env.active_slot), "%s", env.fallback_slot);
            snprintf(env.pending_slot, sizeof(env.pending_slot), "%s", "none");
            snprintf(env.pending_version, sizeof(env.pending_version), "%s", "none");
            env.attempts_left = 0u;
            env.rollback_count += 1u;
            snprintf(env.last_event, sizeof(env.last_event), "%s", "auto_rollback_mount_failed");
            (void)boot_env_save(&env);
            dev = slot_device(boot_target);
            if (mount(dev, NEWROOT_DIR, "ext4", 0, NULL) != 0) {
                perror("[BOOTSELECT] fallback mount failed");
                return 1;
            }
        } else {
            return 1;
        }
    }

    char cur_buf[256];
    int clen = snprintf(cur_buf, sizeof(cur_buf),
                        "booted_slot=%s\ntarget_dev=%s\nboot_count=%u\n",
                        boot_target, dev, env.boot_count);
    if (clen > 0) {
        (void)write_file_atomic(CURBOOT_PATH, cur_buf, (size_t)clen);
    }
    sync();

    (void)umount("/proc");
    (void)umount("/sys");

    if (mount("/dev", NEWROOT_DIR "/dev", NULL, MS_MOVE, NULL) != 0) {
        perror("[BOOTSELECT] MS_MOVE /dev");
    }

    if (chdir(NEWROOT_DIR) != 0) {
        perror("[BOOTSELECT] chdir newroot");
        return 1;
    }
    (void)mkdir("mnt", 0755);
    (void)mkdir("mnt/bootctrl", 0755);
    if (syscall(SYS_pivot_root, ".", "mnt/bootctrl") != 0) {
        perror("[BOOTSELECT] pivot_root");
        return 1;
    }
    if (chroot(".") != 0 || chdir("/") != 0) {
        perror("[BOOTSELECT] chroot/chdir");
        return 1;
    }

    printf("[BOOTSELECT] pivot_root OK -> exec /sbin/init (slot=%s)\n", boot_target);
    fflush(stdout);

    char *const init_argv[] = {"/sbin/init", NULL};
    execv("/sbin/init", init_argv);
    perror("[BOOTSELECT] execv /sbin/init");
    return 1;
}
