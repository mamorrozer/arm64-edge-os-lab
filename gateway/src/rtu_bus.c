#include "ega/rtu_bus.h"

#include <string.h>

static void bus_set_state(ega_rtu_bus_t *bus, ega_bus_state_t next) {
    bus->prev_state = bus->state;
    bus->state = next;
    bus->state_transitions += 1u;
}

void ega_bus_config_default(ega_bus_config_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->startup_trusted = 1;
    cfg->startup_residual_ms = 10u;
    cfg->quiet_guard_ms = 4u;
    cfg->quarantine_ms = 40u;
    cfg->response_timeout_ms = 400u;
    cfg->byte_timeout_ms = 40u;
    cfg->retry_deadline_ms = 1000u;
    cfg->max_retries = 0u;
    cfg->fault_tolerant_guard = 1;
}

void ega_bus_init(ega_rtu_bus_t *bus, ega_transport_t *xfer,
                  const ega_bus_config_t *cfg) {
    memset(bus, 0, sizeof(*bus));
    bus->state = EGA_BUS_STARTUP_UNTRUSTED;
    bus->prev_state = EGA_BUS_STARTUP_UNTRUSTED;
    bus->xfer = xfer;
    if (cfg) {
        bus->cfg = *cfg;
    } else {
        ega_bus_config_default(&bus->cfg);
    }
    ega_metrics_init(&bus->metrics);
}

int ega_bus_startup(ega_rtu_bus_t *bus) {
    if (!bus || !bus->xfer || !bus->xfer->ops) {
        return -1;
    }
    if (!bus->cfg.startup_trusted) {
        bus_set_state(bus, EGA_BUS_FAULT);
        bus->metrics.fault_latches += 1u;
        return -1;
    }
    bus_set_state(bus, EGA_BUS_STARTUP_QUARANTINE);
    int err = 0;
    (void)bus->xfer->ops->drain(bus->xfer->ctx, bus->cfg.startup_residual_ms, &err);
    if (err != 0) {
        bus_set_state(bus, EGA_BUS_FAULT);
        bus->metrics.fault_latches += 1u;
        return -1;
    }

    int unexpected = 0;
    if (bus->xfer->ops->poll_readable(bus->xfer->ctx, bus->cfg.quiet_guard_ms,
                                      &unexpected) != 0 || unexpected != 0) {
        bus_set_state(bus, EGA_BUS_FAULT);
        bus->metrics.fault_latches += 1u;
        return -1;
    }

    bus_set_state(bus, EGA_BUS_READY);
    return 0;
}

static void record_error_metric(ega_rtu_bus_t *bus, ega_mb_status_t st,
                                uint8_t exc_code) {
    switch (st) {
    case EGA_MB_OK:
        bus->metrics.polls_ok += 1u;
        break;
    case EGA_MB_ERR_EXCEPTION:
        bus->metrics.exceptions_total += 1u;
        if (exc_code < 16u) {
            bus->metrics.exception_counts[exc_code] += 1u;
        }
        break;
    case EGA_MB_ERR_TIMEOUT:
        bus->metrics.err_timeout += 1u;
        break;
    case EGA_MB_ERR_TRUNCATED:
        bus->metrics.err_truncated += 1u;
        break;
    case EGA_MB_ERR_BAD_CRC:
        bus->metrics.err_bad_crc += 1u;
        break;
    case EGA_MB_ERR_OVERLONG:
        bus->metrics.err_overlong += 1u;
        break;
    case EGA_MB_ERR_IO:
        bus->metrics.err_io += 1u;
        break;
    case EGA_MB_ERR_UNIT_MISMATCH:
    case EGA_MB_ERR_MALFORMED:
        bus->metrics.err_protocol += 1u;
        break;
    }
}

static int run_single_attempt(ega_rtu_bus_t *bus, const uint8_t *req,
                              size_t req_len, uint8_t unit, uint8_t func,
                              uint16_t qty, ega_bus_tx_result_t *res) {
    int64_t t0 = ega_clock_mono_ms();
    bus_set_state(bus, EGA_BUS_REQUEST_IN_FLIGHT);

    if (bus->xfer->ops->write_all(bus->xfer->ctx, req, req_len) != 0) {
        res->status = EGA_MB_ERR_IO;
        return -1;
    }
    bus->metrics.bytes_tx += (uint64_t)req_len;

    size_t rx_len = 0u;
    ega_xfer_status_t xst = bus->xfer->ops->read_frame(
        bus->xfer->ctx, res->rx_raw, sizeof(res->rx_raw),
        bus->cfg.response_timeout_ms, bus->cfg.byte_timeout_ms, &rx_len);

    int64_t t1 = ega_clock_mono_ms();
    res->rtt_ms = (t1 >= t0) ? (uint64_t)(t1 - t0) : 0u;
    ega_metrics_observe_rtt(&bus->metrics, res->rtt_ms);
    res->rx_len = rx_len;
    bus->metrics.bytes_rx += (uint64_t)rx_len;

    if (xst == EGA_XFER_IO_ERR) {
        res->status = EGA_MB_ERR_IO;
        return -1;
    }
    if (xst == EGA_XFER_TIMEOUT || (xst == EGA_XFER_EOF && rx_len == 0u)) {
        res->status = EGA_MB_ERR_TIMEOUT;
        return -1;
    }

    ega_mb_response_t parsed;
    ega_mb_status_t pst = ega_modbus_parse_response(
        res->rx_raw, rx_len, unit, func, qty, &parsed);
    res->status = pst;
    res->exception_code = parsed.exception_code;
    res->reg_count = parsed.reg_count;
    if (parsed.reg_count > 0u) {
        memcpy(res->regs, parsed.regs,
               (size_t)parsed.reg_count * sizeof(uint16_t));
    }

    if (pst == EGA_MB_OK || pst == EGA_MB_ERR_EXCEPTION) {
        bus_set_state(bus, EGA_BUS_RESPONSE_VALID);
        bus_set_state(bus, EGA_BUS_QUIET_GUARD);
        int unexpected = 0;
        if (bus->xfer->ops->poll_readable(bus->xfer->ctx,
                                          bus->cfg.quiet_guard_ms,
                                          &unexpected) != 0) {
            bus_set_state(bus, EGA_BUS_FAULT);
            bus->metrics.fault_latches += 1u;
            return -1;
        }
        if (unexpected != 0) {
            if (bus->cfg.fault_tolerant_guard) {
                bus_set_state(bus, EGA_BUS_QUARANTINE);
                bus->metrics.quarantine_entries += 1u;
                int derr = 0;
                (void)bus->xfer->ops->drain(bus->xfer->ctx,
                                            bus->cfg.quarantine_ms, &derr);
                bus_set_state(bus, (derr == 0) ? EGA_BUS_READY : EGA_BUS_FAULT);
                if (derr != 0) {
                    bus->metrics.fault_latches += 1u;
                }
            } else {
                bus_set_state(bus, EGA_BUS_FAULT);
                bus->metrics.fault_latches += 1u;
                return -1;
            }
        } else {
            bus_set_state(bus, EGA_BUS_READY);
        }
        return 0;
    }

    return -1;
}

int ega_bus_transact(ega_rtu_bus_t *bus, uint8_t unit, uint8_t func,
                     uint16_t addr, uint16_t qty_or_val,
                     const uint16_t *write_vals,
                     ega_bus_tx_result_t *res) {
    if (!bus || !res || bus->state != EGA_BUS_READY) {
        return -1;
    }
    memset(res, 0, sizeof(*res));

    uint8_t req[EGA_MODBUS_MAX_ADU];
    size_t req_len = 0u;
    uint16_t expected_qty = 0u;

    if (func == EGA_MB_FC_READ_HOLDING || func == EGA_MB_FC_READ_INPUT) {
        req_len = ega_modbus_build_read(req, sizeof(req), unit, func, addr,
                                        qty_or_val);
        expected_qty = qty_or_val;
    } else if (func == EGA_MB_FC_WRITE_SINGLE) {
        req_len = ega_modbus_build_write_single(req, sizeof(req), unit, addr,
                                                qty_or_val);
    } else if (func == EGA_MB_FC_WRITE_MULTIPLE) {
        req_len = ega_modbus_build_write_multiple(req, sizeof(req), unit, addr,
                                                  qty_or_val, write_vals);
    }
    if (req_len == 0u) {
        res->status = EGA_MB_ERR_MALFORMED;
        res->state_after = bus->state;
        return -1;
    }

    bus->metrics.polls_total += 1u;
    int64_t start_ms = ega_clock_mono_ms();
    uint32_t attempts = 0u;

    for (;;) {
        int rc = run_single_attempt(bus, req, req_len, unit, func,
                                    expected_qty, res);
        if (rc == 0) {
            record_error_metric(bus, res->status, res->exception_code);
            if (bus->last_poll_failed) {
                bus->metrics.recoveries += 1u;
                bus->last_poll_failed = 0;
            }
            res->state_after = bus->state;
            return 0;
        }

        if (bus->state == EGA_BUS_FAULT) {
            record_error_metric(bus, res->status, res->exception_code);
            bus->last_poll_failed = 1;
            res->state_after = bus->state;
            return -1;
        }

        /* Enter QUARANTINE to drain any late/stale bytes before next poll */
        bus_set_state(bus, EGA_BUS_QUARANTINE);
        bus->metrics.quarantine_entries += 1u;
        int derr = 0;
        (void)bus->xfer->ops->drain(bus->xfer->ctx, bus->cfg.quarantine_ms,
                                    &derr);
        if (derr != 0) {
            bus_set_state(bus, EGA_BUS_FAULT);
            bus->metrics.fault_latches += 1u;
            record_error_metric(bus, res->status, res->exception_code);
            bus->last_poll_failed = 1;
            res->state_after = bus->state;
            return -1;
        }
        bus_set_state(bus, EGA_BUS_READY);

        attempts += 1u;
        int64_t elapsed = ega_clock_mono_ms() - start_ms;
        if (attempts > bus->cfg.max_retries ||
            elapsed >= (int64_t)bus->cfg.retry_deadline_ms) {
            record_error_metric(bus, res->status, res->exception_code);
            bus->last_poll_failed = 1;
            res->state_after = bus->state;
            return -1;
        }
    }
}

void ega_bus_stop(ega_rtu_bus_t *bus) {
    if (bus) {
        bus_set_state(bus, EGA_BUS_STOPPED);
    }
}

const char *ega_bus_state_str(ega_bus_state_t s) {
    switch (s) {
    case EGA_BUS_STARTUP_UNTRUSTED:
        return "STARTUP_UNTRUSTED";
    case EGA_BUS_STARTUP_QUARANTINE:
        return "STARTUP_QUARANTINE";
    case EGA_BUS_READY:
        return "READY";
    case EGA_BUS_REQUEST_IN_FLIGHT:
        return "REQUEST_IN_FLIGHT";
    case EGA_BUS_RESPONSE_VALID:
        return "RESPONSE_VALID";
    case EGA_BUS_QUIET_GUARD:
        return "QUIET_GUARD";
    case EGA_BUS_QUARANTINE:
        return "QUARANTINE";
    case EGA_BUS_FAULT:
        return "FAULT";
    case EGA_BUS_STOPPED:
        return "STOPPED";
    }
    return "UNKNOWN";
}
