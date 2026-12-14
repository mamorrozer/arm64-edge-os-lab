#include "ega/transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    int is_tty;
} ega_posix_ctx_t;

int64_t ega_clock_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

void ega_sleep_ms(uint32_t ms) {
    if (ms == 0u) {
        return;
    }
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

static int posix_write_all(void *vctx, const uint8_t *buf, size_t len) {
    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)vctx;
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = write(ctx->fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int poll_fd_in(int fd, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1u, timeout_ms);
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        if (rc < 0) {
            return -1;
        }
        if (rc == 0) {
            return 0;
        }
        if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            return 1;
        }
        return 0;
    }
}

static ega_xfer_status_t posix_read_frame(void *vctx, uint8_t *buf,
                                          size_t max_bytes,
                                          uint32_t response_timeout_ms,
                                          uint32_t byte_timeout_ms,
                                          size_t *out_len) {
    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)vctx;
    *out_len = 0u;
    if (max_bytes == 0u) {
        return EGA_XFER_IO_ERR;
    }

    int64_t deadline = ega_clock_mono_ms() + (int64_t)response_timeout_ms;
    size_t total = 0u;

    for (;;) {
        int64_t now = ega_clock_mono_ms();
        int64_t rem = (total == 0u) ? (deadline - now) : (int64_t)byte_timeout_ms;
        if (rem < 0) {
            rem = 0;
        }
        int wait_ms = (rem > 60000) ? 60000 : (int)rem;

        int prc = poll_fd_in(ctx->fd, wait_ms);
        if (prc < 0) {
            *out_len = total;
            return EGA_XFER_IO_ERR;
        }
        if (prc == 0) {
            *out_len = total;
            return (total > 0u) ? EGA_XFER_OK : EGA_XFER_TIMEOUT;
        }

        ssize_t n = read(ctx->fd, buf + total, max_bytes - total);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            *out_len = total;
            return (total > 0u) ? EGA_XFER_OK : EGA_XFER_IO_ERR;
        }
        if (n == 0) {
            *out_len = total;
            return (total > 0u) ? EGA_XFER_OK : EGA_XFER_EOF;
        }
        total += (size_t)n;
        if (total >= max_bytes) {
            *out_len = total;
            return EGA_XFER_OK;
        }
    }
}

static size_t posix_drain(void *vctx, uint32_t duration_ms, int *had_error) {
    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)vctx;
    size_t drained = 0u;
    uint8_t scratch[256];
    if (had_error) {
        *had_error = 0;
    }
    int64_t end = ega_clock_mono_ms() + (int64_t)duration_ms;

    for (;;) {
        int64_t now = ega_clock_mono_ms();
        int64_t rem = end - now;
        if (rem < 0) {
            break;
        }
        int wait_ms = (rem > 50) ? 50 : (int)rem;
        int prc = poll_fd_in(ctx->fd, wait_ms);
        if (prc < 0) {
            if (had_error) {
                *had_error = 1;
            }
            break;
        }
        if (prc == 0) {
            if (now >= end) {
                break;
            }
            continue;
        }
        ssize_t n = read(ctx->fd, scratch, sizeof(scratch));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (had_error) {
                *had_error = 1;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        drained += (size_t)n;
    }
    return drained;
}

static int posix_poll_readable(void *vctx, uint32_t timeout_ms, int *readable) {
    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)vctx;
    *readable = 0;
    int prc = poll_fd_in(ctx->fd, (int)timeout_ms);
    if (prc < 0) {
        return -1;
    }
    if (prc > 0) {
        uint8_t tmp[64];
        ssize_t n = read(ctx->fd, tmp, sizeof(tmp));
        if (n > 0) {
            *readable = 1;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static void posix_close(void *vctx) {
    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)vctx;
    if (ctx) {
        if (ctx->fd >= 0) {
            close(ctx->fd);
            ctx->fd = -1;
        }
        free(ctx);
    }
}

static const ega_transport_ops_t g_posix_ops = {
    .write_all = posix_write_all,
    .read_frame = posix_read_frame,
    .drain = posix_drain,
    .poll_readable = posix_poll_readable,
    .close = posix_close,
};

static int connect_with_timeout(int fd, const struct sockaddr *sa,
                                socklen_t salen, uint32_t timeout_ms) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if ((flags & O_NONBLOCK) == 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        return -1;
    }

    int rc = connect(fd, sa, salen);
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            (void)fcntl(fd, F_SETFL, flags);
            return -1;
        }
        uint32_t eff = (timeout_ms == 0u) ? 3000u : timeout_ms;
        int wait_ms = (eff > 60000u) ? 60000 : (int)eff;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        for (;;) {
            int prc = poll(&pfd, 1u, wait_ms);
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            if (prc <= 0) {
                (void)fcntl(fd, F_SETFL, flags);
                return -1;
            }
            break;
        }
        int so_err = 0;
        socklen_t elen = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
            (void)fcntl(fd, F_SETFL, flags);
            return -1;
        }
    }

    if ((flags & O_NONBLOCK) == 0) {
        (void)fcntl(fd, F_SETFL, flags);
    }
    return 0;
}

int ega_transport_open_tcp(const char *host, uint16_t port,
                           uint32_t connect_timeout_ms,
                           ega_transport_t *out) {
    if (!host || !out) {
        return -1;
    }
    signal(SIGPIPE, SIG_IGN);

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect_with_timeout(fd, it->ai_addr, it->ai_addrlen,
                                 connect_timeout_ms) == 0) {
            int one = 1;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        return -1;
    }

    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        close(fd);
        return -1;
    }
    ctx->fd = fd;
    ctx->is_tty = 0;

    out->ops = &g_posix_ops;
    out->ctx = ctx;
    return 0;
}

int ega_transport_open_pty(const char *path, ega_transport_t *out) {
    if (!path || !out) {
        return -1;
    }
    signal(SIGPIPE, SIG_IGN);

    int fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    if (isatty(fd)) {
        struct termios tio;
        if (tcgetattr(fd, &tio) == 0) {
            cfmakeraw(&tio);
            tio.c_cc[VMIN] = 0;
            tio.c_cc[VTIME] = 0;
            (void)tcsetattr(fd, TCSANOW, &tio);
        }
    }

    ega_posix_ctx_t *ctx = (ega_posix_ctx_t *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        close(fd);
        return -1;
    }
    ctx->fd = fd;
    ctx->is_tty = 1;

    out->ops = &g_posix_ops;
    out->ctx = ctx;
    return 0;
}

void ega_transport_close(ega_transport_t *t) {
    if (t && t->ops && t->ops->close && t->ctx) {
        t->ops->close(t->ctx);
        t->ctx = NULL;
    }
}

/* ---- In-memory deterministic mock transport ---- */

static int mock_write_all(void *vctx, const uint8_t *buf, size_t len) {
    ega_transport_mock_t *m = (ega_transport_mock_t *)vctx;
    if (m->fail_write) {
        return -1;
    }
    size_t copy = (len > EGA_MOCK_BUF_CAP) ? EGA_MOCK_BUF_CAP : len;
    memcpy(m->last_tx, buf, copy);
    m->last_tx_len = copy;
    m->tx_count += 1u;
    return 0;
}

static ega_xfer_status_t mock_read_frame(void *vctx, uint8_t *buf,
                                         size_t max_bytes,
                                         uint32_t response_timeout_ms,
                                         uint32_t byte_timeout_ms,
                                         size_t *out_len) {
    (void)response_timeout_ms;
    (void)byte_timeout_ms;
    ega_transport_mock_t *m = (ega_transport_mock_t *)vctx;
    *out_len = 0u;
    if (m->rx_head >= m->rx_tail) {
        return EGA_XFER_TIMEOUT;
    }
    ega_mock_rx_t *item = &m->rx_queue[m->rx_head % EGA_MOCK_MAX_STEPS];
    m->rx_head += 1u;
    size_t n = (item->len > max_bytes) ? max_bytes : item->len;
    if (n > 0u) {
        memcpy(buf, item->data, n);
    }
    *out_len = n;
    return item->status;
}

static size_t mock_drain(void *vctx, uint32_t duration_ms, int *had_error) {
    (void)duration_ms;
    ega_transport_mock_t *m = (ega_transport_mock_t *)vctx;
    if (had_error) {
        *had_error = m->fail_drain ? 1 : 0;
    }
    size_t n = m->drain_len;
    m->drain_len = 0u;
    return n;
}

static int mock_poll_readable(void *vctx, uint32_t timeout_ms, int *readable) {
    (void)timeout_ms;
    ega_transport_mock_t *m = (ega_transport_mock_t *)vctx;
    if (m->fail_poll_readable) {
        return -1;
    }
    *readable = m->guard_unexpected_bytes ? 1 : 0;
    m->guard_unexpected_bytes = 0;
    return 0;
}

static void mock_close(void *vctx) {
    (void)vctx;
}

static const ega_transport_ops_t g_mock_ops = {
    .write_all = mock_write_all,
    .read_frame = mock_read_frame,
    .drain = mock_drain,
    .poll_readable = mock_poll_readable,
    .close = mock_close,
};

void ega_transport_mock_init(ega_transport_mock_t *mock, ega_transport_t *out) {
    memset(mock, 0, sizeof(*mock));
    out->ops = &g_mock_ops;
    out->ctx = mock;
}

void ega_transport_mock_push_rx(ega_transport_mock_t *mock,
                                const uint8_t *data, size_t len,
                                ega_xfer_status_t status) {
    if (mock->rx_tail - mock->rx_head >= EGA_MOCK_MAX_STEPS) {
        return;
    }
    ega_mock_rx_t *slot = &mock->rx_queue[mock->rx_tail % EGA_MOCK_MAX_STEPS];
    size_t n = (len > EGA_MOCK_BUF_CAP) ? EGA_MOCK_BUF_CAP : len;
    if (data && n > 0u) {
        memcpy(slot->data, data, n);
    }
    slot->len = n;
    slot->status = status;
    mock->rx_tail += 1u;
}
