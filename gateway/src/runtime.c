#include "ega/runtime.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

int ega_sd_notify(const char *socket_path, const char *msg) {
    const char *sock = socket_path ? socket_path : getenv("NOTIFY_SOCKET");
    if (!sock || sock[0] == '\0' || !msg) {
        return 0;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;

    size_t slen = strlen(sock);
    if (slen >= sizeof(addr.sun_path)) {
        return -1;
    }

    socklen_t addr_len = 0;
    if (sock[0] == '@') {
        addr.sun_path[0] = '\0';
        memcpy(addr.sun_path + 1, sock + 1, slen - 1u);
        addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen);
    } else if (sock[0] == '/') {
        memcpy(addr.sun_path, sock, slen);
        addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen + 1u);
    } else {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    ssize_t sent = sendto(fd, msg, strlen(msg), MSG_NOSIGNAL,
                          (const struct sockaddr *)&addr, addr_len);
    int saved = errno;
    close(fd);
    errno = saved;
    return (sent >= 0) ? 0 : -1;
}

int ega_lock_acquire(const char *lock_path) {
    if (!lock_path) {
        return -1;
    }
    int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    if (ftruncate(fd, 0) == 0) {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "%ld\n", (long)getpid());
        if (n > 0) {
            ssize_t wn = write(fd, buf, (size_t)n);
            (void)wn;
        }
    }
    return fd;
}

void ega_lock_release(int fd) {
    if (fd >= 0) {
        (void)flock(fd, LOCK_UN);
        close(fd);
    }
}

static int write_exact(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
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

static void fsync_parent_dir(const char *path) {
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

int ega_write_file_atomic(const char *path, const char *data, size_t len) {
    if (!path || (!data && len > 0u)) {
        return -1;
    }
    char tmp[576];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    if ((len > 0u && write_exact(fd, (const uint8_t *)data, len) != 0) ||
        fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp);
        return -1;
    }
    close(fd);

    if (rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    fsync_parent_dir(path);
    return 0;
}

int ega_state_save_atomic(const char *path, const ega_runtime_state_t *st) {
    if (!path || !st) {
        return -1;
    }
    return ega_write_file_atomic(path, (const char *)st, sizeof(*st));
}

int ega_state_load(const char *path, ega_runtime_state_t *out) {
    if (!path || !out) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ega_runtime_state_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    size_t got = 0u;
    uint8_t *dst = (uint8_t *)&tmp;
    while (got < sizeof(tmp)) {
        ssize_t n = read(fd, dst + got, sizeof(tmp) - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fd);

    if (got != sizeof(tmp) || tmp.magic != EGA_STATE_MAGIC ||
        tmp.version != EGA_STATE_VERSION) {
        return -1;
    }
    *out = tmp;
    return 0;
}

size_t ega_state_cleanup_orphans(const char *path) {
    if (!path) {
        return 0u;
    }
    char dir_buf[512];
    char base_buf[512];
    size_t plen = strlen(path);
    if (plen >= sizeof(dir_buf)) {
        return 0u;
    }
    memcpy(dir_buf, path, plen + 1u);
    memcpy(base_buf, path, plen + 1u);

    const char *dir = dirname(dir_buf);
    const char *base = basename(base_buf);
    char prefix[528];
    int pn = snprintf(prefix, sizeof(prefix), "%s.tmp.", base);
    if (pn <= 0 || (size_t)pn >= sizeof(prefix)) {
        return 0u;
    }

    DIR *dp = opendir(dir);
    if (!dp) {
        return 0u;
    }
    size_t removed = 0u;
    struct dirent *ent = NULL;
    while ((ent = readdir(dp)) != NULL) {
        if (strncmp(ent->d_name, prefix, (size_t)pn) == 0) {
            char full[1024];
            if (snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name) < (int)sizeof(full)) {
                if (unlink(full) == 0) {
                    removed += 1u;
                }
            }
        }
    }
    closedir(dp);
    return removed;
}

int ega_log_write(const char *path, size_t max_bytes, const char *line) {
    if (!path || !line) {
        return -1;
    }
    struct stat st;
    if (max_bytes > 0u && stat(path, &st) == 0 && (size_t)st.st_size >= max_bytes) {
        char rotated[540];
        if (snprintf(rotated, sizeof(rotated), "%s.1", path) < (int)sizeof(rotated)) {
            (void)rename(path, rotated);
        } else {
            (void)unlink(path);
        }
    }
    FILE *fp = fopen(path, "a");
    if (!fp) {
        return -1;
    }
    fprintf(fp, "%s\n", line);
    fclose(fp);
    return 0;
}
