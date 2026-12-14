#include "ega/scheduler.h"

#include <string.h>

void ega_sched_config_default(ega_sched_config_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->fail_threshold = 2u;
    cfg->cooldown_rounds = 2u;
    cfg->max_cooldown_rounds = 8u;
}

int ega_sched_init(ega_scheduler_t *sched, ega_rtu_bus_t *bus,
                   const ega_sched_config_t *cfg) {
    if (!sched || !bus) {
        return -1;
    }
    memset(sched, 0, sizeof(*sched));
    sched->bus = bus;
    if (cfg) {
        sched->cfg = *cfg;
    } else {
        ega_sched_config_default(&sched->cfg);
    }
    if (sched->cfg.fail_threshold == 0u) {
        sched->cfg.fail_threshold = 1u;
    }
    if (sched->cfg.cooldown_rounds == 0u) {
        sched->cfg.cooldown_rounds = 1u;
    }
    if (sched->cfg.max_cooldown_rounds < sched->cfg.cooldown_rounds) {
        sched->cfg.max_cooldown_rounds = sched->cfg.cooldown_rounds;
    }
    return 0;
}

int ega_sched_add_slave(ega_scheduler_t *sched, const ega_slave_spec_t *spec) {
    if (!sched || !spec || sched->slave_count >= EGA_SCHED_MAX_SLAVES) {
        return -1;
    }
    if (spec->unit == 0u || spec->unit > 247u) {
        return -1;
    }
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        if (sched->slaves[i].spec.unit == spec->unit) {
            return -1;
        }
    }
    ega_slave_state_t *st = &sched->slaves[sched->slave_count++];
    memset(st, 0, sizeof(*st));
    st->spec = *spec;
    st->health = EGA_SLAVE_HEALTHY;
    st->current_cooldown = sched->cfg.cooldown_rounds;
    return 0;
}

int ega_sched_run_round(ega_scheduler_t *sched) {
    if (!sched || !sched->bus) {
        return -1;
    }
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        if (sched->bus->state == EGA_BUS_FAULT) {
            return -1;
        }
        ega_slave_state_t *sl = &sched->slaves[i];
        if (sl->health == EGA_SLAVE_ISOLATED) {
            if (sl->cooldown_remaining > 0u) {
                sl->cooldown_remaining -= 1u;
                sl->polls_skipped += 1u;
                continue;
            }
            sl->health = EGA_SLAVE_PROBING;
        }

        ega_bus_tx_result_t tx;
        int rc = ega_bus_transact(sched->bus, sl->spec.unit, sl->spec.func,
                                  sl->spec.addr, sl->spec.count, NULL, &tx);
        sl->polls_attempted += 1u;
        sl->last_status = tx.status;
        sl->last_rtt_ms = tx.rtt_ms;

        if (rc == 0) {
            if (tx.status == EGA_MB_OK) {
                sl->polls_ok += 1u;
            } else {
                sl->exceptions_total += 1u;
            }
            if (sl->health == EGA_SLAVE_PROBING) {
                sl->health = EGA_SLAVE_HEALTHY;
                sl->recoveries += 1u;
                sl->current_cooldown = sched->cfg.cooldown_rounds;
            }
            sl->consecutive_failures = 0u;
        } else {
            sl->faults_total += 1u;
            sl->consecutive_failures += 1u;
            if (sl->health == EGA_SLAVE_PROBING) {
                sl->health = EGA_SLAVE_ISOLATED;
                uint32_t next_cd = sl->current_cooldown * 2u;
                if (next_cd > sched->cfg.max_cooldown_rounds) {
                    next_cd = sched->cfg.max_cooldown_rounds;
                }
                sl->current_cooldown = next_cd;
                sl->cooldown_remaining = next_cd;
                sl->circuit_trips += 1u;
            } else if (sl->consecutive_failures >= sched->cfg.fail_threshold) {
                sl->health = EGA_SLAVE_ISOLATED;
                sl->current_cooldown = sched->cfg.cooldown_rounds;
                sl->cooldown_remaining = sched->cfg.cooldown_rounds;
                sl->circuit_trips += 1u;
            }
        }
    }
    sched->rounds_completed += 1u;
    return (sched->bus->state == EGA_BUS_FAULT) ? -1 : 0;
}

const char *ega_slave_health_str(ega_slave_health_t health) {
    switch (health) {
    case EGA_SLAVE_HEALTHY:
        return "HEALTHY";
    case EGA_SLAVE_ISOLATED:
        return "ISOLATED";
    case EGA_SLAVE_PROBING:
        return "PROBING";
    }
    return "UNKNOWN";
}

void ega_sched_write_json(const ega_scheduler_t *sched, FILE *fp) {
    if (!sched || !fp) {
        return;
    }
    fprintf(fp, "[");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp,
                "%s{\"unit\":%u,\"health\":\"%s\",\"polls_attempted\":%llu,"
                "\"polls_ok\":%llu,\"polls_skipped\":%llu,"
                "\"exceptions_total\":%llu,\"faults_total\":%llu,"
                "\"circuit_trips\":%llu,\"recoveries\":%llu,"
                "\"last_status\":\"%s\",\"last_rtt_ms\":%llu}",
                (i > 0u) ? "," : "",
                (unsigned)sl->spec.unit,
                ega_slave_health_str(sl->health),
                (unsigned long long)sl->polls_attempted,
                (unsigned long long)sl->polls_ok,
                (unsigned long long)sl->polls_skipped,
                (unsigned long long)sl->exceptions_total,
                (unsigned long long)sl->faults_total,
                (unsigned long long)sl->circuit_trips,
                (unsigned long long)sl->recoveries,
                ega_mb_status_str(sl->last_status),
                (unsigned long long)sl->last_rtt_ms);
    }
    fprintf(fp, "]");
}

void ega_sched_write_prometheus(const ega_scheduler_t *sched, FILE *fp) {
    if (!sched || !fp) {
        return;
    }
    if (sched->bus) {
        ega_metrics_write_prometheus(&sched->bus->metrics, fp);
    }
    fprintf(fp,
            "# HELP ega_slave_health_state Slave circuit-breaker state (0=healthy,1=isolated,2=probing).\n"
            "# TYPE ega_slave_health_state gauge\n");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp, "ega_slave_health_state{unit=\"%u\"} %d\n",
                (unsigned)sl->spec.unit, (int)sl->health);
    }
    fprintf(fp,
            "# HELP ega_slave_polls_attempted_total Polls attempted per slave.\n"
            "# TYPE ega_slave_polls_attempted_total counter\n");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp, "ega_slave_polls_attempted_total{unit=\"%u\"} %llu\n",
                (unsigned)sl->spec.unit,
                (unsigned long long)sl->polls_attempted);
    }
    fprintf(fp,
            "# HELP ega_slave_polls_ok_total Successful polls per slave.\n"
            "# TYPE ega_slave_polls_ok_total counter\n");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp, "ega_slave_polls_ok_total{unit=\"%u\"} %llu\n",
                (unsigned)sl->spec.unit,
                (unsigned long long)sl->polls_ok);
    }
    fprintf(fp,
            "# HELP ega_slave_polls_skipped_total Polls skipped while slave isolated.\n"
            "# TYPE ega_slave_polls_skipped_total counter\n");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp, "ega_slave_polls_skipped_total{unit=\"%u\"} %llu\n",
                (unsigned)sl->spec.unit,
                (unsigned long long)sl->polls_skipped);
    }
    fprintf(fp,
            "# HELP ega_slave_circuit_trips_total Circuit-breaker isolation trips per slave.\n"
            "# TYPE ega_slave_circuit_trips_total counter\n");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp, "ega_slave_circuit_trips_total{unit=\"%u\"} %llu\n",
                (unsigned)sl->spec.unit,
                (unsigned long long)sl->circuit_trips);
    }
    fprintf(fp,
            "# HELP ega_slave_recoveries_total Circuit-breaker recoveries per slave.\n"
            "# TYPE ega_slave_recoveries_total counter\n");
    for (size_t i = 0u; i < sched->slave_count; ++i) {
        const ega_slave_state_t *sl = &sched->slaves[i];
        fprintf(fp, "ega_slave_recoveries_total{unit=\"%u\"} %llu\n",
                (unsigned)sl->spec.unit,
                (unsigned long long)sl->recoveries);
    }
}
