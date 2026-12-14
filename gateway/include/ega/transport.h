#ifndef EGA_TRANSPORT_H
#define EGA_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    EGA_XFER_OK = 0,
    EGA_XFER_TIMEOUT = 1,
    EGA_XFER_EOF = 2,
    EGA_XFER_IO_ERR = 3
} ega_xfer_status_t;

typedef struct ega_transport ega_transport_t;

typedef struct {
    int (*write_all)(void *ctx, const uint8_t *buf, size_t len);
    ega_xfer_status_t (*read_frame)(void *ctx, uint8_t *buf, size_t max_bytes,
                                    uint32_t response_timeout_ms,
                                    uint32_t byte_timeout_ms,
                                    size_t *out_len);
    size_t (*drain)(void *ctx, uint32_t duration_ms, int *had_error);
    int (*poll_readable)(void *ctx, uint32_t timeout_ms, int *readable);
    void (*close)(void *ctx);
} ega_transport_ops_t;

struct ega_transport {
    const ega_transport_ops_t *ops;
    void *ctx;
};

int64_t ega_clock_mono_ms(void);
void ega_sleep_ms(uint32_t ms);

int ega_transport_open_tcp(const char *host, uint16_t port,
                           uint32_t connect_timeout_ms,
                           ega_transport_t *out);

int ega_transport_open_pty(const char *path, ega_transport_t *out);

void ega_transport_close(ega_transport_t *t);

/* Deterministic in-memory mock transport for unit tests */
#define EGA_MOCK_MAX_STEPS 16u
#define EGA_MOCK_BUF_CAP 512u

typedef struct {
    uint8_t data[EGA_MOCK_BUF_CAP];
    size_t len;
    ega_xfer_status_t status;
} ega_mock_rx_t;

typedef struct {
    ega_mock_rx_t rx_queue[EGA_MOCK_MAX_STEPS];
    size_t rx_head;
    size_t rx_tail;
    uint8_t drain_bytes[EGA_MOCK_BUF_CAP];
    size_t drain_len;
    int guard_unexpected_bytes;
    int fail_write;
    int fail_drain;
    int fail_poll_readable;
    uint8_t last_tx[EGA_MOCK_BUF_CAP];
    size_t last_tx_len;
    size_t tx_count;
} ega_transport_mock_t;

void ega_transport_mock_init(ega_transport_mock_t *mock, ega_transport_t *out);
void ega_transport_mock_push_rx(ega_transport_mock_t *mock,
                                const uint8_t *data, size_t len,
                                ega_xfer_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* EGA_TRANSPORT_H */
