#include "crypto_sha256.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

static int parse_u64(const char *s, uint64_t *out) {
    if (!s || *s < '0' || *s > '9' || !out) {
        return -1;
    }
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (end && *end != '\0') {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

static int boot_env_load(const char *path, boot_env_t *e) {
    boot_env_default(e);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_crlf(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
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
            if (parse_u32(v, &e->attempts_left) != 0) {
                fclose(fp);
                return -1;
            }
        } else if (strcmp(k, "committed_version") == 0) {
            snprintf(e->committed_version, sizeof(e->committed_version), "%s", v);
        } else if (strcmp(k, "pending_version") == 0) {
            snprintf(e->pending_version, sizeof(e->pending_version), "%s", v);
        } else if (strcmp(k, "boot_count") == 0) {
            if (parse_u32(v, &e->boot_count) != 0) {
                fclose(fp);
                return -1;
            }
        } else if (strcmp(k, "rollback_count") == 0) {
            if (parse_u32(v, &e->rollback_count) != 0) {
                fclose(fp);
                return -1;
            }
        } else if (strcmp(k, "last_event") == 0) {
            snprintf(e->last_event, sizeof(e->last_event), "%s", v);
        }
    }
    fclose(fp);
    return 0;
}

static void fsync_dir_of(const char *path) {
    char copy[512];
    size_t len = strlen(path);
    if (len >= sizeof(copy)) {
        return;
    }
    memcpy(copy, path, len + 1u);
    char *dir = dirname(copy);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

static int boot_env_save_atomic(const char *path, const boot_env_t *e) {
    char tmp[576];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    char buf[1024];
    int blen = snprintf(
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
    if (blen <= 0 || (size_t)blen >= sizeof(buf)) {
        close(fd);
        (void)unlink(tmp);
        return -1;
    }
    size_t off = 0u;
    while (off < (size_t)blen) {
        ssize_t w = write(fd, buf + off, (size_t)blen - off);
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
    fsync_dir_of(path);
    return 0;
}

static void read_slot_release(const char *path, char *slot_out, size_t slot_cap,
                              char *ver_out, size_t ver_cap) {
    snprintf(slot_out, slot_cap, "%s", "unknown");
    snprintf(ver_out, ver_cap, "%s", "unknown");
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_crlf(line);
        if (strncmp(line, "SLOT_NAME=", 10) == 0 && slot_cap > 0u) {
            snprintf(slot_out, slot_cap, "%.*s", (int)(slot_cap - 1u), line + 10);
        } else if (strncmp(line, "SLOT_VERSION=", 13) == 0 && ver_cap > 0u) {
            snprintf(ver_out, ver_cap, "%.*s", (int)(ver_cap - 1u), line + 13);
        }
    }
    fclose(fp);
}

static int cmd_status(const char *bootstate_dir) {
    char env_path[512];
    snprintf(env_path, sizeof(env_path), "%s/boot_env.kv", bootstate_dir);
    boot_env_t e;
    if (boot_env_load(env_path, &e) != 0) {
        fprintf(stderr, "ota-ctl: cannot read %s\n", env_path);
        return 1;
    }
    char cur_slot[32], cur_ver[64];
    read_slot_release("/etc/os-slot-release", cur_slot, sizeof(cur_slot),
                      cur_ver, sizeof(cur_ver));
    printf("{\"active_slot\":\"%s\",\"pending_slot\":\"%s\","
           "\"fallback_slot\":\"%s\",\"attempts_left\":%u,"
           "\"committed_version\":\"%s\",\"pending_version\":\"%s\","
           "\"boot_count\":%u,\"rollback_count\":%u,\"last_event\":\"%s\","
           "\"current_slot\":\"%s\",\"current_version\":\"%s\"}\n",
           e.active_slot, e.pending_slot, e.fallback_slot, e.attempts_left,
           e.committed_version, e.pending_version, e.boot_count,
           e.rollback_count, e.last_event, cur_slot, cur_ver);
    return 0;
}

typedef struct {
    char version[64];
    uint64_t size;
    char sha256[EGA_SHA256_HEX_SIZE];
    char hmac_sha256[EGA_SHA256_HEX_SIZE];
    int has_size;
} ota_manifest_t;

static int load_manifest(const char *path, ota_manifest_t *m) {
    memset(m, 0, sizeof(*m));
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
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
        if (strcmp(k, "version") == 0) {
            snprintf(m->version, sizeof(m->version), "%s", v);
        } else if (strcmp(k, "size") == 0) {
            if (parse_u64(v, &m->size) == 0) {
                m->has_size = 1;
            }
        } else if (strcmp(k, "sha256") == 0) {
            snprintf(m->sha256, sizeof(m->sha256), "%s", v);
        } else if (strcmp(k, "hmac_sha256") == 0) {
            snprintf(m->hmac_sha256, sizeof(m->hmac_sha256), "%s", v);
        }
    }
    fclose(fp);
    if (m->version[0] == '\0' || !m->has_size ||
        m->sha256[0] == '\0' || m->hmac_sha256[0] == '\0') {
        return -1;
    }
    return 0;
}

static int load_key_bytes(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    size_t n = fread(buf, 1u, cap, fp);
    fclose(fp);
    while (n > 0u && (buf[n - 1u] == '\n' || buf[n - 1u] == '\r')) {
        --n;
    }
    if (n == 0u) {
        return -1;
    }
    *out_len = n;
    return 0;
}

static int sha256_and_check_ext4_fd(int sfd, uint8_t hash[EGA_SHA256_DIGEST_SIZE],
                                    uint64_t *size_out, int *ext4_ok) {
    struct stat st;
    if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -1;
    }
    if (lseek(sfd, 0, SEEK_SET) != 0) {
        return -1;
    }
    ega_sha256_ctx_t ctx;
    ega_sha256_init(&ctx);
    uint8_t buf[65536];
    uint64_t total = 0u;
    uint8_t magic[2] = {0u, 0u};
    int got_magic0 = 0;
    int got_magic1 = 0;

    for (;;) {
        ssize_t rn = read(sfd, buf, sizeof(buf));
        if (rn < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rn == 0) {
            break;
        }
        if (total <= 1080u && total + (uint64_t)rn > 1080u) {
            magic[0] = buf[1080u - total];
            got_magic0 = 1;
        }
        if (total <= 1081u && total + (uint64_t)rn > 1081u) {
            magic[1] = buf[1081u - total];
            got_magic1 = 1;
        }
        ega_sha256_update(&ctx, buf, (size_t)rn);
        total += (uint64_t)rn;
    }
    ega_sha256_final(&ctx, hash);
    *size_out = total;
    if (got_magic0 && got_magic1) {
        uint16_t val = (uint16_t)((uint32_t)magic[0] | ((uint32_t)magic[1] << 8u));
        *ext4_ok = (val == 0xEF53u) ? 1 : 0;
    } else {
        *ext4_ok = 0;
    }
    return 0;
}

static int stream_fd_to_target(int sfd, const char *dst_path) {
    if (lseek(sfd, 0, SEEK_SET) != 0) {
        return -1;
    }
    int dfd = open(dst_path, O_WRONLY | O_CLOEXEC);
    if (dfd < 0) {
        return -1;
    }
    uint8_t buf[65536];
    for (;;) {
        ssize_t rn = read(sfd, buf, sizeof(buf));
        if (rn < 0) {
            if (errno == EINTR) continue;
            close(dfd);
            return -1;
        }
        if (rn == 0) {
            break;
        }
        size_t off = 0u;
        while (off < (size_t)rn) {
            ssize_t wn = write(dfd, buf + off, (size_t)rn - off);
            if (wn < 0) {
                if (errno == EINTR) continue;
                close(dfd);
                return -1;
            }
            off += (size_t)wn;
        }
    }
    if (fsync(dfd) != 0) {
        close(dfd);
        return -1;
    }
    close(dfd);
    return 0;
}

static int cmd_stage(const char *bootstate_dir, const char *image_path,
                     const char *manifest_path, const char *key_path,
                     const char *dev_a, const char *dev_b) {
    if (strcmp(dev_a, dev_b) == 0) {
        printf("{\"accepted\":false,\"reason\":\"invalid_target_devices\"}\n");
        return 10;
    }

    ota_manifest_t man;
    if (load_manifest(manifest_path, &man) != 0) {
        printf("{\"accepted\":false,\"reason\":\"invalid_manifest\"}\n");
        return 10;
    }

    char env_path[512];
    snprintf(env_path, sizeof(env_path), "%s/boot_env.kv", bootstate_dir);
    boot_env_t e;
    if (boot_env_load(env_path, &e) != 0) {
        printf("{\"accepted\":false,\"reason\":\"boot_env_read_error\"}\n");
        return 17;
    }
    if (strcmp(e.pending_slot, "none") != 0) {
        printf("{\"accepted\":false,\"reason\":\"pending_slot_uncommitted\",\"pending_slot\":\"%s\"}\n",
               e.pending_slot);
        return 17;
    }

    int sfd = open(image_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        printf("{\"accepted\":false,\"reason\":\"image_read_error\"}\n");
        return 11;
    }

    uint8_t digest[EGA_SHA256_DIGEST_SIZE];
    uint64_t actual_size = 0u;
    int ext4_ok = 0;
    if (sha256_and_check_ext4_fd(sfd, digest, &actual_size, &ext4_ok) != 0) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"image_read_error\"}\n");
        return 11;
    }
    char actual_sha[EGA_SHA256_HEX_SIZE];
    ega_hex_encode(digest, sizeof(digest), actual_sha, sizeof(actual_sha));

    if (actual_size != man.size) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"size_mismatch\","
               "\"expected\":%llu,\"actual\":%llu}\n",
               (unsigned long long)man.size, (unsigned long long)actual_size);
        return 12;
    }
    if (!ega_consttime_eq_hex(actual_sha, man.sha256)) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"sha256_mismatch\"}\n");
        return 13;
    }

    uint8_t key[256];
    size_t key_len = 0u;
    if (load_key_bytes(key_path, key, sizeof(key), &key_len) != 0) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"key_read_error\"}\n");
        return 14;
    }
    char canonical[256];
    int clen = snprintf(canonical, sizeof(canonical),
                        "version=%s\nsize=%llu\nsha256=%s\n",
                        man.version, (unsigned long long)man.size, actual_sha);
    if (clen <= 0 || (size_t)clen >= sizeof(canonical)) {
        close(sfd);
        return 14;
    }
    uint8_t mac[EGA_SHA256_DIGEST_SIZE];
    char actual_hmac[EGA_SHA256_HEX_SIZE];
    ega_hmac_sha256(key, key_len, (const uint8_t *)canonical, (size_t)clen, mac);
    ega_hex_encode(mac, sizeof(mac), actual_hmac, sizeof(actual_hmac));
    if (!ega_consttime_eq_hex(actual_hmac, man.hmac_sha256)) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"signature_invalid\"}\n");
        return 15;
    }

    if (!ext4_ok) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"invalid_ext4_magic\"}\n");
        return 16;
    }

    const char *target_slot = (strcmp(e.active_slot, "A") == 0) ? "B" : "A";
    const char *target_dev = (strcmp(target_slot, "A") == 0) ? dev_a : dev_b;

    if (stream_fd_to_target(sfd, target_dev) != 0) {
        close(sfd);
        printf("{\"accepted\":false,\"reason\":\"flash_write_error\",\"target\":\"%s\"}\n",
               target_dev);
        return 18;
    }
    close(sfd);

    snprintf(e.fallback_slot, sizeof(e.fallback_slot), "%s", e.active_slot);
    snprintf(e.pending_slot, sizeof(e.pending_slot), "%s", target_slot);
    e.attempts_left = 3u;
    snprintf(e.pending_version, sizeof(e.pending_version), "%s", man.version);
    snprintf(e.last_event, sizeof(e.last_event), "%s", "staged");

    if (boot_env_save_atomic(env_path, &e) != 0) {
        printf("{\"accepted\":false,\"reason\":\"boot_env_save_error\"}\n");
        return 19;
    }

    printf("{\"accepted\":true,\"target_slot\":\"%s\",\"target_dev\":\"%s\","
           "\"version\":\"%s\",\"attempts_left\":%u,\"sha256\":\"%s\"}\n",
           target_slot, target_dev, man.version, e.attempts_left, actual_sha);
    return 0;
}

static int cmd_commit(const char *bootstate_dir) {
    char env_path[512];
    snprintf(env_path, sizeof(env_path), "%s/boot_env.kv", bootstate_dir);
    boot_env_t e;
    if (boot_env_load(env_path, &e) != 0) {
        return 1;
    }
    if (strcmp(e.pending_slot, "A") == 0 || strcmp(e.pending_slot, "B") == 0) {
        snprintf(e.active_slot, sizeof(e.active_slot), "%s", e.pending_slot);
        snprintf(e.committed_version, sizeof(e.committed_version), "%s", e.pending_version);
        snprintf(e.pending_slot, sizeof(e.pending_slot), "%s", "none");
        snprintf(e.pending_version, sizeof(e.pending_version), "%s", "none");
        e.attempts_left = 0u;
        snprintf(e.last_event, sizeof(e.last_event), "%s", "committed");
        if (boot_env_save_atomic(env_path, &e) != 0) {
            return 1;
        }
    }
    printf("{\"committed\":true,\"active_slot\":\"%s\",\"committed_version\":\"%s\"}\n",
           e.active_slot, e.committed_version);
    return 0;
}

static int cmd_rollback(const char *bootstate_dir) {
    char env_path[512];
    snprintf(env_path, sizeof(env_path), "%s/boot_env.kv", bootstate_dir);
    boot_env_t e;
    if (boot_env_load(env_path, &e) != 0) {
        return 1;
    }
    snprintf(e.active_slot, sizeof(e.active_slot), "%s", e.fallback_slot);
    snprintf(e.pending_slot, sizeof(e.pending_slot), "%s", "none");
    snprintf(e.pending_version, sizeof(e.pending_version), "%s", "none");
    e.attempts_left = 0u;
    e.rollback_count += 1u;
    snprintf(e.last_event, sizeof(e.last_event), "%s", "manual_rollback");
    if (boot_env_save_atomic(env_path, &e) != 0) {
        return 1;
    }
    printf("{\"rolled_back\":true,\"active_slot\":\"%s\",\"rollback_count\":%u}\n",
           e.active_slot, e.rollback_count);
    return 0;
}

static void usage(void) {
    fprintf(stderr,
            "Usage:\n"
            "  ota-ctl status [--bootstate /bootstate]\n"
            "  ota-ctl stage --image <path> --manifest <path> --key-file <path> [--bootstate /bootstate] [--dev-a /dev/vda2] [--dev-b /dev/vda3]\n"
            "  ota-ctl commit [--bootstate /bootstate]\n"
            "  ota-ctl rollback [--bootstate /bootstate]\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const char *sub = argv[1];
    const char *bootstate_dir = "/bootstate";
    const char *image_path = NULL;
    const char *manifest_path = NULL;
    const char *key_path = "/etc/ota/ota.key";
    const char *dev_a = "/dev/vda2";
    const char *dev_b = "/dev/vda3";

    for (int i = 2; i < argc; ++i) {
        if (i + 1 >= argc) {
            usage();
            return 2;
        }
        const char *arg = argv[i];
        const char *val = argv[++i];
        if (strcmp(arg, "--bootstate") == 0) {
            bootstate_dir = val;
        } else if (strcmp(arg, "--image") == 0) {
            image_path = val;
        } else if (strcmp(arg, "--manifest") == 0) {
            manifest_path = val;
        } else if (strcmp(arg, "--key-file") == 0) {
            key_path = val;
        } else if (strcmp(arg, "--dev-a") == 0) {
            dev_a = val;
        } else if (strcmp(arg, "--dev-b") == 0) {
            dev_b = val;
        } else {
            usage();
            return 2;
        }
    }

    if (strcmp(sub, "status") == 0) {
        return cmd_status(bootstate_dir);
    }
    if (strcmp(sub, "stage") == 0) {
        if (!image_path || !manifest_path) {
            usage();
            return 2;
        }
        return cmd_stage(bootstate_dir, image_path, manifest_path, key_path, dev_a, dev_b);
    }
    if (strcmp(sub, "commit") == 0) {
        return cmd_commit(bootstate_dir);
    }
    if (strcmp(sub, "rollback") == 0) {
        return cmd_rollback(bootstate_dir);
    }
    usage();
    return 2;
}
