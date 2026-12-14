#ifndef EGA_RTU_BUS_H
#define EGA_RTU_BUS_H

#include "ega/metrics.h"
#include "ega/modbus_rtu.h"
#include "ega/transport.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    EGA_BUS_STARTUP_UNTRUSTED = 0,
    EGA_BUS_STARTUP_QUARANTINE = 1,
    EGA_BUS_READY = 2,
    EGA_BUS_REQUEST_IN_FLIGHT = 3,
    EGA_BUS_RESPONSE_VALID = 4,
    EGA_BUS_QUIET_GUARD = 5,
    EGA_BUS_QUARANTINE = 6,
    EGA_BUS_FAULT = 7,
    EGA_BUS_STOPPED = 8
} ega_bus_state_t;

typedef struct {
    int startup_trusted;
    uint32_t startup_residual_ms;
    uint32_t quiet_guard_ms;
    uint32_t quarantine_ms;
    uint32_t response_timeout_ms;
    uint32_t byte_timeout_ms;
    uint32_t retry_deadline_ms;
    uint32_t max_retries;
    int fault_tolerant_guard;
} ega_bus_config_t;

typedef struct {
    ega_bus_state_t state;
    ega_bus_state_t prev_state;
    uint64_t state_transitions;
    ega_bus_config_t cfg;
    ega_transport_t *xfer;
    ega_metrics_t metrics;
    int last_poll_failed;
} ega_rtu_bus_t;

typedef struct {
    ega_mb_status_t status;
    uint8_t exception_code;
    uint16_t reg_count;
    uint16_t regs[EGA_MODBUS_MAX_REGS];
    uint64_t rtt_ms;
    size_t rx_len;
    uint8_t rx_raw[512];
    ega_bus_state_t state_after;
} ega_bus_tx_result_t;

void ega_bus_config_default(ega_bus_config_t *cfg);
void ega_bus_init(ega_rtu_bus_t *bus, ega_transport_t *xfer,
                  const ega_bus_config_t *cfg);

/* Transitions STARTUP_UNTRUSTED -> STARTUP_QUARANTINE -> READY (or FAULT if untrusted) */
int ega_bus_startup(ega_rtu_bus_t *bus);

/* Performs one Modbus RTU transaction with quiet guard / quarantine recovery */
int ega_bus_transact(ega_rtu_bus_t *bus, uint8_t unit, uint8_t func,
                     uint16_t addr, uint16_t qty_or_val,
                     const uint16_t *write_vals,
                     ega_bus_tx_result_t *res);

void ega_bus_stop(ega_rtu_bus_t *bus);
const char *ega_bus_state_str(ega_bus_state_t s);

#ifdef __cplusplus
}
#endif

#endif /* EGA_RTU_BUS_H */
