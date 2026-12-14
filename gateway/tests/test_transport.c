#include "ega/transport.h"

#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <pty.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_clock_and_sleep(void) {
    int64_t t0 = ega_clock_mono_ms();
    assert(t0 >= 0);
    ega_sleep_ms(0u);
    ega_sleep_ms(5u);
    int64_t t1 = ega_clock_mono_ms();
    assert(t1 >= t0);
}

static void test_open_error_paths(void) {
    ega_transport_t t;
    assert(ega_transport_open_tcp(NULL, 502u, 100u, &t) != 0);
    assert(ega_transport_open_tcp("127.0.0.1", 502u, 100u, NULL) != 0);
    assert(ega_transport_open_tcp("", 502u, 100u, &t) != 0);

    /* Bind and immediately close an ephemeral port to guarantee ECONNREFUSED */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    assert(s >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(s, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(s, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t closed_port = ntohs(addr.sin_port);
    close(s);
    assert(ega_transport_open_tcp("127.0.0.1", closed_port, 100u, &t) != 0);

    assert(ega_transport_open_pty(NULL, &t) != 0);
    assert(ega_transport_open_pty("/dev/null", NULL) != 0);
    assert(ega_transport_open_pty("/nonexistent_ega_pty_device", &t) != 0);

    /* Non-tty file still opens and closes cleanly */
    assert(ega_transport_open_pty("/dev/null", &t) == 0);
    ega_transport_close(&t);
    ega_transport_close(&t);
    ega_transport_close(NULL);
}

static void test_pty_frame_drain_and_guard(void) {
    int mfd = -1, sfd = -1;
    char slave_name[128] = {0};
    assert(openpty(&mfd, &sfd, slave_name, NULL, NULL) == 0);
    close(sfd);

    ega_transport_t t;
    assert(ega_transport_open_pty(slave_name, &t) == 0);

    /* Write from transport -> read on master */
    const uint8_t tx[4] = {0x01u, 0x03u, 0x00u, 0x01u};
    assert(t.ops->write_all(t.ctx, tx, sizeof(tx)) == 0);
    uint8_t mbuf[16];
    ssize_t rn = read(mfd, mbuf, sizeof(mbuf));
    assert(rn == 4);
    assert(memcmp(mbuf, tx, 4u) == 0);

    /* max_bytes == 0 -> IO_ERR */
    size_t got = 99u;
    assert(t.ops->read_frame(t.ctx, mbuf, 0u, 10u, 5u, &got) == EGA_XFER_IO_ERR);
    assert(got == 0u);

    /* Timeout when master sends nothing */
    assert(t.ops->read_frame(t.ctx, mbuf, sizeof(mbuf), 10u, 5u, &got) == EGA_XFER_TIMEOUT);
    assert(got == 0u);

    /* Exact buffer cap fill */
    const uint8_t rx_exact[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
    assert(write(mfd, rx_exact, sizeof(rx_exact)) == 4);
    assert(t.ops->read_frame(t.ctx, mbuf, 4u, 50u, 10u, &got) == EGA_XFER_OK);
    assert(got == 4u && memcmp(mbuf, rx_exact, 4u) == 0);

    /* poll_readable sees unexpected bytes, then clean */
    const uint8_t stray[3] = {0x11u, 0x22u, 0x33u};
    assert(write(mfd, stray, sizeof(stray)) == 3);
    int readable = 0;
    assert(t.ops->poll_readable(t.ctx, 20u, &readable) == 0);
    assert(readable == 1);
    assert(t.ops->poll_readable(t.ctx, 5u, &readable) == 0);
    assert(readable == 0);

    /* drain consumes queued bytes */
    assert(write(mfd, stray, sizeof(stray)) == 3);
    int had_err = 1;
    size_t drained = t.ops->drain(t.ctx, 15u, &had_err);
    assert(had_err == 0);
    assert(drained == 3u);

    ega_transport_close(&t);
    close(mfd);
}

static void test_tcp_loopback_and_eof(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv >= 0);
    int yes = 1;
    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(srv, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(srv, 4) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);

    ega_transport_t t;
    assert(ega_transport_open_tcp("127.0.0.1", port, 0u, &t) == 0);
    int cli = accept(srv, NULL, NULL);
    assert(cli >= 0);

    /* Peer sends 2 bytes then closes -> read_frame returns EGA_XFER_OK with 2 bytes */
    const uint8_t two[2] = {0x01u, 0x02u};
    assert(write(cli, two, 2u) == 2);
    close(cli);
    uint8_t buf[16];
    size_t got = 0u;
    assert(t.ops->read_frame(t.ctx, buf, sizeof(buf), 100u, 20u, &got) == EGA_XFER_OK);
    assert(got == 2u);

    /* Subsequent read_frame on closed peer -> EGA_XFER_EOF */
    assert(t.ops->read_frame(t.ctx, buf, sizeof(buf), 50u, 10u, &got) == EGA_XFER_EOF);
    assert(got == 0u);

    /* drain on closed peer returns 0 cleanly */
    int had_err = 1;
    assert(t.ops->drain(t.ctx, 10u, &had_err) == 0u);
    assert(had_err == 0);

    ega_transport_close(&t);
    close(srv);
}

static void test_mock_transport_edges(void) {
    ega_transport_mock_t mock;
    ega_transport_t t;
    ega_transport_mock_init(&mock, &t);

    /* Empty queue -> timeout */
    uint8_t buf[16];
    size_t got = 0u;
    assert(t.ops->read_frame(t.ctx, buf, sizeof(buf), 10u, 5u, &got) == EGA_XFER_TIMEOUT);

    /* Push > EGA_MOCK_MAX_STEPS (queue full drops extra silently) */
    uint8_t big[600];
    memset(big, 0x5Au, sizeof(big));
    for (size_t i = 0u; i < EGA_MOCK_MAX_STEPS + 3u; ++i) {
        ega_transport_mock_push_rx(&mock, big, sizeof(big), EGA_XFER_OK);
    }
    assert(mock.rx_tail - mock.rx_head == EGA_MOCK_MAX_STEPS);

    /* Write > EGA_MOCK_BUF_CAP is safely clamped */
    assert(t.ops->write_all(t.ctx, big, sizeof(big)) == 0);
    assert(mock.last_tx_len == EGA_MOCK_BUF_CAP);

    /* Mock drain with data and NULL had_error */
    mock.drain_len = 7u;
    assert(t.ops->drain(t.ctx, 5u, NULL) == 7u);
    assert(mock.drain_len == 0u);

    /* Mock poll_readable fail */
    mock.fail_poll_readable = 1;
    int r = 0;
    assert(t.ops->poll_readable(t.ctx, 5u, &r) != 0);

    t.ops->close(t.ctx);
}

int main(void) {
    test_clock_and_sleep();
    test_open_error_paths();
    test_pty_frame_drain_and_guard();
    test_tcp_loopback_and_eof();
    test_mock_transport_edges();
    printf("test_transport: all POSIX and mock transport tests passed\n");
    return 0;
}
