#include "ega/rtu_bus.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void build_valid_resp(uint8_t *out, uint16_t r0, uint16_t r1) {
    out[0] = 0x01u;
    out[1] = 0x03u;
    out[2] = 0x04u;
    out[3] = (uint8_t)((r0 >> 8u) & 0xFFu);
    out[4] = (uint8_t)(r0 & 0xFFu);
    out[5] = (uint8_t)((r1 >> 8u) & 0xFFu);
    out[6] = (uint8_t)(r1 & 0xFFu);
    uint16_t crc = ega_crc16_modbus(out, 7u);
    out[7] = (uint8_t)(crc & 0xFFu);
    out[8] = (uint8_t)((crc >> 8u) & 0xFFu);
}

static void test_untrusted_startup_faults(void) {
    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);

    ega_bus_config_t cfg;
    ega_bus_config_default(&cfg);
    cfg.startup_trusted = 0;

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &cfg);
    assert(ega_bus_startup(&bus) != 0);
    assert(bus.state == EGA_BUS_FAULT);
    assert(bus.metrics.fault_latches == 1u);
}

static void test_quarantine_and_recovery(void) {
    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);

    uint8_t bad_crc[9] = {0x01u, 0x03u, 0x04u, 0x00u, 0x01u,
                          0x00u, 0x02u, 0xFFu, 0xFFu};
    uint8_t good[9];
    build_valid_resp(good, 1000u, 1001u);

    ega_transport_mock_push_rx(&mock, bad_crc, sizeof(bad_crc), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_TIMEOUT);
    ega_transport_mock_push_rx(&mock, good, sizeof(good), EGA_XFER_OK);

    ega_bus_config_t cfg;
    ega_bus_config_default(&cfg);
    cfg.quiet_guard_ms = 1u;
    cfg.quarantine_ms = 1u;
    cfg.startup_residual_ms = 1u;

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &cfg);
    assert(ega_bus_startup(&bus) == 0);
    assert(bus.state == EGA_BUS_READY);

    ega_bus_tx_result_t res;
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(res.status == EGA_MB_ERR_BAD_CRC);
    assert(res.state_after == EGA_BUS_READY);

    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(res.status == EGA_MB_ERR_TIMEOUT);
    assert(res.state_after == EGA_BUS_READY);

    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) == 0);
    assert(res.status == EGA_MB_OK);
    assert(res.regs[0] == 1000u && res.regs[1] == 1001u);
    assert(bus.metrics.quarantine_entries == 2u);
    assert(bus.metrics.recoveries == 1u);
    assert(bus.metrics.err_bad_crc == 1u);
    assert(bus.metrics.err_timeout == 1u);
    assert(bus.metrics.polls_ok == 1u);
}

static void test_unexpected_guard_byte_strict_fault(void) {
    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);

    uint8_t good[9];
    build_valid_resp(good, 42u, 43u);
    ega_transport_mock_push_rx(&mock, good, sizeof(good), EGA_XFER_OK);

    ega_bus_config_t cfg;
    ega_bus_config_default(&cfg);
    cfg.fault_tolerant_guard = 0;

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &cfg);
    assert(ega_bus_startup(&bus) == 0);

    mock.guard_unexpected_bytes = 1;
    ega_bus_tx_result_t res;
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.state == EGA_BUS_FAULT);
    assert(bus.metrics.fault_latches == 1u);
}

static void test_startup_and_guard_fault_paths(void) {
    ega_bus_config_default(NULL);
    assert(ega_bus_startup(NULL) != 0);

    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, NULL);
    mock.fail_drain = 1;
    assert(ega_bus_startup(&bus) != 0);
    assert(bus.state == EGA_BUS_FAULT);

    ega_transport_mock_init(&mock, &xfer);
    ega_bus_init(&bus, &xfer, NULL);
    mock.fail_poll_readable = 1;
    assert(ega_bus_startup(&bus) != 0);
    assert(bus.state == EGA_BUS_FAULT);

    ega_transport_mock_init(&mock, &xfer);
    ega_bus_init(&bus, &xfer, NULL);
    mock.guard_unexpected_bytes = 1;
    assert(ega_bus_startup(&bus) != 0);
    assert(bus.state == EGA_BUS_FAULT);

    /* Fault-tolerant unexpected guard byte -> quarantine -> READY */
    ega_transport_mock_init(&mock, &xfer);
    ega_bus_config_t cfg;
    ega_bus_config_default(&cfg);
    cfg.quiet_guard_ms = 1u;
    cfg.quarantine_ms = 1u;
    cfg.startup_residual_ms = 1u;
    ega_bus_init(&bus, &xfer, &cfg);
    assert(ega_bus_startup(&bus) == 0);

    uint8_t good[9];
    build_valid_resp(good, 7u, 8u);
    ega_transport_mock_push_rx(&mock, good, sizeof(good), EGA_XFER_OK);
    mock.guard_unexpected_bytes = 1;
    ega_bus_tx_result_t res;
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) == 0);
    assert(bus.state == EGA_BUS_READY);
    assert(bus.metrics.quarantine_entries == 1u);

    /* Guard poll_readable error -> FAULT */
    ega_transport_mock_push_rx(&mock, good, sizeof(good), EGA_XFER_OK);
    mock.fail_poll_readable = 1;
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.state == EGA_BUS_FAULT);

    /* Fault-tolerant guard drain error -> FAULT */
    ega_transport_mock_init(&mock, &xfer);
    ega_bus_init(&bus, &xfer, &cfg);
    assert(ega_bus_startup(&bus) == 0);
    ega_transport_mock_push_rx(&mock, good, sizeof(good), EGA_XFER_OK);
    mock.guard_unexpected_bytes = 1;
    mock.fail_drain = 1;
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) == 0);
    assert(bus.state == EGA_BUS_FAULT);
}

static void test_fc_variants_errors_and_retries(void) {
    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);

    ega_bus_config_t cfg;
    ega_bus_config_default(&cfg);
    cfg.quiet_guard_ms = 1u;
    cfg.quarantine_ms = 1u;
    cfg.startup_residual_ms = 1u;
    cfg.max_retries = 1u;

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &cfg);
    assert(ega_bus_startup(&bus) == 0);

    ega_bus_tx_result_t res;
    /* Invalid args / unsupported FC */
    assert(ega_bus_transact(NULL, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(ega_bus_transact(&bus, 1u, 0x99u, 0u, 2u, NULL, &res) != 0);
    assert(res.status == EGA_MB_ERR_MALFORMED);

    /* FC 0x04, 0x06, 0x10 */
    uint8_t fc4[9] = {0x01u, 0x04u, 0x04u, 0x00u, 0x01u, 0x00u, 0x02u, 0u, 0u};
    uint16_t c4 = ega_crc16_modbus(fc4, 7u);
    fc4[7] = (uint8_t)(c4 & 0xFFu);
    fc4[8] = (uint8_t)((c4 >> 8u) & 0xFFu);
    ega_transport_mock_push_rx(&mock, fc4, sizeof(fc4), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, EGA_MB_FC_READ_INPUT, 0u, 2u, NULL, &res) == 0);

    uint8_t fc6[8] = {0x01u, 0x06u, 0x00u, 0x01u, 0x00u, 0x2Au, 0u, 0u};
    uint16_t c6 = ega_crc16_modbus(fc6, 6u);
    fc6[6] = (uint8_t)(c6 & 0xFFu);
    fc6[7] = (uint8_t)((c6 >> 8u) & 0xFFu);
    ega_transport_mock_push_rx(&mock, fc6, sizeof(fc6), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, EGA_MB_FC_WRITE_SINGLE, 1u, 0x2Au, NULL, &res) == 0);

    uint8_t fc10[8] = {0x01u, 0x10u, 0x00u, 0x00u, 0x00u, 0x02u, 0u, 0u};
    uint16_t c10 = ega_crc16_modbus(fc10, 6u);
    fc10[6] = (uint8_t)(c10 & 0xFFu);
    fc10[7] = (uint8_t)((c10 >> 8u) & 0xFFu);
    const uint16_t wvals[2] = {11u, 22u};
    ega_transport_mock_push_rx(&mock, fc10, sizeof(fc10), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, EGA_MB_FC_WRITE_MULTIPLE, 0u, 2u, wvals, &res) == 0);

    /* Retry succeeds on second attempt */
    uint8_t good[9];
    build_valid_resp(good, 55u, 66u);
    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_TIMEOUT);
    ega_transport_mock_push_rx(&mock, good, sizeof(good), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) == 0);
    assert(res.regs[0] == 55u);

    /* Error metrics: truncated, overlong, io_error, unit_mismatch, exception >= 16 */
    cfg.max_retries = 0u;
    bus.cfg = cfg;
    uint8_t half[3] = {0x01u, 0x03u, 0x04u};
    ega_transport_mock_push_rx(&mock, half, sizeof(half), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.metrics.err_truncated == 1u);

    uint8_t over[300];
    memset(over, 0xAA, sizeof(over));
    ega_transport_mock_push_rx(&mock, over, sizeof(over), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.metrics.err_overlong == 1u);

    uint8_t um[9];
    build_valid_resp(um, 1u, 2u);
    um[0] = 0x09u;
    ega_transport_mock_push_rx(&mock, um, sizeof(um), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.metrics.err_protocol == 1u);

    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_IO_ERR);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.metrics.err_io == 1u);

    mock.fail_write = 1;
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.metrics.err_io == 2u);
    mock.fail_write = 0;

    uint8_t exc20[5] = {0x01u, 0x83u, 0x14u, 0u, 0u};
    uint16_t ce = ega_crc16_modbus(exc20, 3u);
    exc20[3] = (uint8_t)(ce & 0xFFu);
    exc20[4] = (uint8_t)((ce >> 8u) & 0xFFu);
    ega_transport_mock_push_rx(&mock, exc20, sizeof(exc20), EGA_XFER_OK);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) == 0);
    assert(bus.metrics.exceptions_total == 1u);

    /* Quarantine drain failure -> FAULT */
    mock.fail_drain = 1;
    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_EOF);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);
    assert(bus.state == EGA_BUS_FAULT);
    assert(bus.state_transitions > 0u);

    /* Stop & state string coverage */
    ega_bus_stop(NULL);
    ega_bus_stop(&bus);
    assert(bus.state == EGA_BUS_STOPPED);
    assert(ega_bus_transact(&bus, 1u, 3u, 0u, 2u, NULL, &res) != 0);

    for (int s = EGA_BUS_STARTUP_UNTRUSTED; s <= EGA_BUS_STOPPED; ++s) {
        assert(strcmp(ega_bus_state_str((ega_bus_state_t)s), "UNKNOWN") != 0);
    }
    assert(strcmp(ega_bus_state_str((ega_bus_state_t)99), "UNKNOWN") == 0);
}

int main(void) {
    test_untrusted_startup_faults();
    test_quarantine_and_recovery();
    test_unexpected_guard_byte_strict_fault();
    test_startup_and_guard_fault_paths();
    test_fc_variants_errors_and_retries();
    printf("test_rtu_bus: all state machine tests passed\n");
    return 0;
}
