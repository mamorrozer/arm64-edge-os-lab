#include "ega/runtime.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_sd_notify_wire(void) {
    char dir_tmpl[] = "/tmp/ega-notify-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    char sock_path[108];
    int sn = snprintf(sock_path, sizeof(sock_path), "%s/notify.sock", dir);
    assert(sn > 0 && (size_t)sn < sizeof(sock_path));

    int srv = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(srv >= 0);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, (size_t)sn + 1u);
    assert(bind(srv, (const struct sockaddr *)&addr, sizeof(addr)) == 0);

    assert(ega_sd_notify(sock_path, "READY=1\nSTATUS=ok") == 0);

    char buf[128];
    ssize_t n = recv(srv, buf, sizeof(buf) - 1u, 0);
    assert(n > 0);
    buf[n] = '\0';
    assert(strcmp(buf, "READY=1\nSTATUS=ok") == 0);

    close(srv);
    unlink(sock_path);
    rmdir(dir);

    /* Abstract Linux UNIX socket + error/NULL cases */
    assert(ega_sd_notify("", "READY=1") == 0);
    assert(ega_sd_notify(NULL, NULL) == 0);
    assert(ega_sd_notify("relative.sock", "READY=1") != 0);

    char too_long[128];
    memset(too_long, 'a', sizeof(too_long) - 1u);
    too_long[0] = '/';
    too_long[sizeof(too_long) - 1u] = '\0';
    assert(ega_sd_notify(too_long, "READY=1") != 0);

    char abs_name[64];
    int alen = snprintf(abs_name, sizeof(abs_name), "@ega-abs-%ld", (long)getpid());
    int asrv = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(asrv >= 0);
    struct sockaddr_un aaddr;
    memset(&aaddr, 0, sizeof(aaddr));
    aaddr.sun_family = AF_UNIX;
    aaddr.sun_path[0] = '\0';
    memcpy(aaddr.sun_path + 1, abs_name + 1, (size_t)(alen - 1));
    socklen_t addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)alen);
    assert(bind(asrv, (const struct sockaddr *)&aaddr, addr_len) == 0);
    assert(ega_sd_notify(abs_name, "STATUS=abstract") == 0);
    ssize_t an = recv(asrv, buf, sizeof(buf) - 1u, 0);
    assert(an > 0);
    buf[an] = '\0';
    assert(strcmp(buf, "STATUS=abstract") == 0);
    close(asrv);
    assert(ega_sd_notify(abs_name, "STATUS=gone") != 0);
}

static void test_atomic_state_and_orphans(void) {
    char dir_tmpl[] = "/tmp/ega-state-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    char st_path[256];
    snprintf(st_path, sizeof(st_path), "%s/runtime.state", dir);

    ega_runtime_state_t st;
    memset(&st, 0, sizeof(st));
    st.magic = EGA_STATE_MAGIC;
    st.version = EGA_STATE_VERSION;
    st.boot_count = 7u;
    st.polls_total = 100u;
    st.polls_ok = 99u;
    snprintf(st.active_slot, sizeof(st.active_slot), "slot_a");
    snprintf(st.last_stop, sizeof(st.last_stop), "normal");

    assert(ega_state_save_atomic(st_path, &st) == 0);

    ega_runtime_state_t loaded;
    assert(ega_state_load(st_path, &loaded) == 0);
    assert(loaded.boot_count == 7u);
    assert(loaded.polls_ok == 99u);
    assert(strcmp(loaded.active_slot, "slot_a") == 0);

    /* Create orphan tmp file and verify cleanup */
    char orphan[300];
    snprintf(orphan, sizeof(orphan), "%s.tmp.99999", st_path);
    FILE *fp = fopen(orphan, "w");
    assert(fp != NULL);
    fputs("stale", fp);
    fclose(fp);
    assert(ega_state_cleanup_orphans(st_path) == 1u);

    /* Corrupt state file should fail validation */
    FILE *cfp = fopen(st_path, "w");
    assert(cfp != NULL);
    fputs("corrupt", cfp);
    fclose(cfp);
    assert(ega_state_load(st_path, &loaded) != 0);

    unlink(st_path);
    rmdir(dir);

    /* NULL and bad magic/version/missing file checks */
    assert(ega_state_save_atomic(NULL, &st) != 0);
    assert(ega_state_save_atomic("/nonexistent_ega_dir/s.state", &st) != 0);
    assert(ega_state_load(NULL, &loaded) != 0);
    assert(ega_state_load("/nonexistent_ega_dir/s.state", &loaded) != 0);
    assert(ega_state_cleanup_orphans(NULL) == 0u);
    assert(ega_state_cleanup_orphans("/nonexistent_ega_dir/s.state") == 0u);
}

static void test_flock_exclusion(void) {
    char dir_tmpl[] = "/tmp/ega-lock-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    char lock_path[256];
    snprintf(lock_path, sizeof(lock_path), "%s/gw.lock", dir);

    int fd = ega_lock_acquire(lock_path);
    assert(fd >= 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int child_fd = ega_lock_acquire(lock_path);
        _exit((child_fd < 0) ? 0 : 1);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    ega_lock_release(fd);
    ega_lock_release(-1);
    assert(ega_lock_acquire(NULL) < 0);
    assert(ega_lock_acquire("/nonexistent_ega_dir/gw.lock") < 0);
    unlink(lock_path);
    rmdir(dir);
}

static void test_bounded_log(void) {
    char dir_tmpl[] = "/tmp/ega-log-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    char log_path[256];
    char rot_path[264];
    snprintf(log_path, sizeof(log_path), "%s/gw.log", dir);
    snprintf(rot_path, sizeof(rot_path), "%s.1", log_path);

    for (int i = 0; i < 30; ++i) {
        assert(ega_log_write(log_path, 256u, "0123456789abcdef0123456789abcdef") == 0);
    }
    struct stat st;
    assert(stat(rot_path, &st) == 0);
    assert(stat(log_path, &st) == 0);
    assert((size_t)st.st_size < 512u);

    unlink(rot_path);
    unlink(log_path);
    rmdir(dir);

    assert(ega_log_write(NULL, 100u, "x") != 0);
    assert(ega_log_write("/nonexistent_ega_dir/gw.log", 100u, "x") != 0);
}

int main(void) {
    test_sd_notify_wire();
    test_atomic_state_and_orphans();
    test_flock_exclusion();
    test_bounded_log();
    printf("test_runtime: all POSIX runtime tests passed\n");
    return 0;
}
