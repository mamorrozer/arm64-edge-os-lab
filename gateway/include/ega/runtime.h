#ifndef EGA_RUNTIME_H
#define EGA_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t boot_count;
    uint64_t polls_total;
    uint64_t polls_ok;
    uint64_t last_update_ms;
    char active_slot[16];
    char last_stop[32];
} ega_runtime_state_t;

#define EGA_STATE_MAGIC 0x4547415354415431ULL /* "EGASTAT1" */
#define EGA_STATE_VERSION 1u

/* Sends wire-level sd_notify datagram (supports filesystem and @abstract paths) */
int ega_sd_notify(const char *socket_path, const char *msg);

/* Non-blocking flock exclusive instance lock; returns fd >= 0 or -1 */
int ega_lock_acquire(const char *lock_path);
void ega_lock_release(int fd);

/* Atomic state persistence via temp file + write + fsync + rename + dir fsync */
int ega_write_file_atomic(const char *path, const char *data, size_t len);
int ega_state_save_atomic(const char *path, const ega_runtime_state_t *st);
int ega_state_load(const char *path, ega_runtime_state_t *out);
size_t ega_state_cleanup_orphans(const char *path);

/* Bounded log writer: truncates/rotates when file exceeds max_bytes */
int ega_log_write(const char *path, size_t max_bytes, const char *line);

#ifdef __cplusplus
}
#endif

#endif /* EGA_RUNTIME_H */
