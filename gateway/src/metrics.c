#include "ega/metrics.h"

void ega_metrics_init(ega_metrics_t *m) {
    if (!m) {
        return;
    }
    *m = (ega_metrics_t){0};
}

void ega_metrics_observe_rtt(ega_metrics_t *m, uint64_t rtt_ms) {
    static const uint64_t k_bounds[EGA_RTT_BUCKET_COUNT - 1u] = {
        5u, 10u, 25u, 50u, 100u, 250u, 500u};
    if (!m) {
        return;
    }
    m->rtt_count += 1u;
    m->rtt_sum_ms += rtt_ms;
    if (rtt_ms > m->max_rtt_ms) {
        m->max_rtt_ms = rtt_ms;
    }
    for (size_t i = 0u; i < EGA_RTT_BUCKET_COUNT - 1u; ++i) {
        if (rtt_ms <= k_bounds[i]) {
            m->rtt_buckets[i] += 1u;
        }
    }
    m->rtt_buckets[EGA_RTT_BUCKET_COUNT - 1u] += 1u;
}

void ega_metrics_write_json(const ega_metrics_t *m, FILE *fp) {
    if (!m || !fp) {
        return;
    }
    fprintf(fp,
            "{"
            "\"polls_total\":%llu,"
            "\"polls_ok\":%llu,"
            "\"exceptions_total\":%llu,"
            "\"err_timeout\":%llu,"
            "\"err_truncated\":%llu,"
            "\"err_bad_crc\":%llu,"
            "\"err_overlong\":%llu,"
            "\"err_io\":%llu,"
            "\"err_protocol\":%llu,"
            "\"quarantine_entries\":%llu,"
            "\"recoveries\":%llu,"
            "\"fault_latches\":%llu,"
            "\"bytes_tx\":%llu,"
            "\"bytes_rx\":%llu,"
            "\"max_rtt_ms\":%llu,"
            "\"rtt_count\":%llu,"
            "\"rtt_sum_ms\":%llu,"
            "\"rtt_buckets\":[%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu]"
            "}",
            (unsigned long long)m->polls_total,
            (unsigned long long)m->polls_ok,
            (unsigned long long)m->exceptions_total,
            (unsigned long long)m->err_timeout,
            (unsigned long long)m->err_truncated,
            (unsigned long long)m->err_bad_crc,
            (unsigned long long)m->err_overlong,
            (unsigned long long)m->err_io,
            (unsigned long long)m->err_protocol,
            (unsigned long long)m->quarantine_entries,
            (unsigned long long)m->recoveries,
            (unsigned long long)m->fault_latches,
            (unsigned long long)m->bytes_tx,
            (unsigned long long)m->bytes_rx,
            (unsigned long long)m->max_rtt_ms,
            (unsigned long long)m->rtt_count,
            (unsigned long long)m->rtt_sum_ms,
            (unsigned long long)m->rtt_buckets[0],
            (unsigned long long)m->rtt_buckets[1],
            (unsigned long long)m->rtt_buckets[2],
            (unsigned long long)m->rtt_buckets[3],
            (unsigned long long)m->rtt_buckets[4],
            (unsigned long long)m->rtt_buckets[5],
            (unsigned long long)m->rtt_buckets[6],
            (unsigned long long)m->rtt_buckets[7]);
}

void ega_metrics_write_prometheus(const ega_metrics_t *m, FILE *fp) {
    if (!m || !fp) {
        return;
    }
    fprintf(fp,
            "# HELP ega_bus_polls_total Total Modbus RTU polls attempted.\n"
            "# TYPE ega_bus_polls_total counter\n"
            "ega_bus_polls_total %llu\n"
            "# HELP ega_bus_polls_ok_total Total successful Modbus RTU polls.\n"
            "# TYPE ega_bus_polls_ok_total counter\n"
            "ega_bus_polls_ok_total %llu\n"
            "# HELP ega_bus_exceptions_total Total Modbus application exceptions.\n"
            "# TYPE ega_bus_exceptions_total counter\n"
            "ega_bus_exceptions_total %llu\n"
            "# HELP ega_bus_errors_total Modbus bus errors by category.\n"
            "# TYPE ega_bus_errors_total counter\n"
            "ega_bus_errors_total{kind=\"timeout\"} %llu\n"
            "ega_bus_errors_total{kind=\"truncated\"} %llu\n"
            "ega_bus_errors_total{kind=\"bad_crc\"} %llu\n"
            "ega_bus_errors_total{kind=\"overlong\"} %llu\n"
            "ega_bus_errors_total{kind=\"io\"} %llu\n"
            "ega_bus_errors_total{kind=\"protocol\"} %llu\n"
            "# HELP ega_bus_quarantine_entries_total Total RTU bus quarantine entries.\n"
            "# TYPE ega_bus_quarantine_entries_total counter\n"
            "ega_bus_quarantine_entries_total %llu\n"
            "# HELP ega_bus_recoveries_total Total post-fault bus recoveries.\n"
            "# TYPE ega_bus_recoveries_total counter\n"
            "ega_bus_recoveries_total %llu\n"
            "# HELP ega_bus_fault_latches_total Total fatal bus fault latches.\n"
            "# TYPE ega_bus_fault_latches_total counter\n"
            "ega_bus_fault_latches_total %llu\n"
            "# HELP ega_bus_bytes_total Total wire bytes transferred by direction.\n"
            "# TYPE ega_bus_bytes_total counter\n"
            "ega_bus_bytes_total{direction=\"tx\"} %llu\n"
            "ega_bus_bytes_total{direction=\"rx\"} %llu\n"
            "# HELP ega_bus_max_rtt_ms Maximum observed round-trip time in milliseconds.\n"
            "# TYPE ega_bus_max_rtt_ms gauge\n"
            "ega_bus_max_rtt_ms %llu\n"
            "# HELP ega_bus_rtt_ms Modbus RTU transaction round-trip time in milliseconds.\n"
            "# TYPE ega_bus_rtt_ms histogram\n"
            "ega_bus_rtt_ms_bucket{le=\"5\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"10\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"25\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"50\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"100\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"250\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"500\"} %llu\n"
            "ega_bus_rtt_ms_bucket{le=\"+Inf\"} %llu\n"
            "ega_bus_rtt_ms_sum %llu\n"
            "ega_bus_rtt_ms_count %llu\n",
            (unsigned long long)m->polls_total,
            (unsigned long long)m->polls_ok,
            (unsigned long long)m->exceptions_total,
            (unsigned long long)m->err_timeout,
            (unsigned long long)m->err_truncated,
            (unsigned long long)m->err_bad_crc,
            (unsigned long long)m->err_overlong,
            (unsigned long long)m->err_io,
            (unsigned long long)m->err_protocol,
            (unsigned long long)m->quarantine_entries,
            (unsigned long long)m->recoveries,
            (unsigned long long)m->fault_latches,
            (unsigned long long)m->bytes_tx,
            (unsigned long long)m->bytes_rx,
            (unsigned long long)m->max_rtt_ms,
            (unsigned long long)m->rtt_buckets[0],
            (unsigned long long)m->rtt_buckets[1],
            (unsigned long long)m->rtt_buckets[2],
            (unsigned long long)m->rtt_buckets[3],
            (unsigned long long)m->rtt_buckets[4],
            (unsigned long long)m->rtt_buckets[5],
            (unsigned long long)m->rtt_buckets[6],
            (unsigned long long)m->rtt_buckets[7],
            (unsigned long long)m->rtt_sum_ms,
            (unsigned long long)m->rtt_count);
}
