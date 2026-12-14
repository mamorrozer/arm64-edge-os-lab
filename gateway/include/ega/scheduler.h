#ifndef EGA_SCHEDULER_H
#define EGA_SCHEDULER_H

#include "ega/rtu_bus.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EGA_SCHED_MAX_SLAVES 16u

typedef enum {
    EGA_SLAVE_HEALTHY = 0,
    EGA_SLAVE_ISOLATED = 1,
    EGA_SLAVE_PROBING = 2
} ega_slave_health_t;

typedef struct {
    uint8_t unit;
    uint8_t func;
    uint16_t addr;
    uint16_t count;
} ega_slave_spec_t;

typedef struct {
    ega_slave_spec_t spec;
    ega_slave_health_t health;
    uint32_t consecutive_failures;
    uint32_t cooldown_remaining;
    uint32_t current_cooldown;
    uint64_t polls_attempted;
    uint64_t polls_ok;
    uint64_t polls_skipped;
    uint64_t exceptions_total;
    uint64_t faults_total;
    uint64_t circuit_trips;
    uint64_t recoveries;
    uint64_t last_rtt_ms;
    ega_mb_status_t last_status;
} ega_slave_state_t;

typedef struct {
    uint32_t fail_threshold;
    uint32_t cooldown_rounds;
    uint32_t max_cooldown_rounds;
} ega_sched_config_t;

typedef struct {
    ega_rtu_bus_t *bus;
    ega_sched_config_t cfg;
    size_t slave_count;
    ega_slave_state_t slaves[EGA_SCHED_MAX_SLAVES];
    uint64_t rounds_completed;
} ega_scheduler_t;

void ega_sched_config_default(ega_sched_config_t *cfg);
int ega_sched_init(ega_scheduler_t *sched, ega_rtu_bus_t *bus,
                   const ega_sched_config_t *cfg);
int ega_sched_add_slave(ega_scheduler_t *sched, const ega_slave_spec_t *spec);
int ega_sched_run_round(ega_scheduler_t *sched);
const char *ega_slave_health_str(ega_slave_health_t health);
void ega_sched_write_json(const ega_scheduler_t *sched, FILE *fp);
void ega_sched_write_prometheus(const ega_scheduler_t *sched, FILE *fp);

#ifdef __cplusplus
}
#endif

#endif /* EGA_SCHEDULER_H */
