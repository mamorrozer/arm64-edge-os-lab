#ifndef EGA_METRICS_H
#define EGA_METRICS_H

#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EGA_RTT_BUCKET_COUNT 8u

typedef struct {
    uint64_t polls_total;
    uint64_t polls_ok;
    uint64_t exceptions_total;
    uint64_t exception_counts[16];
    uint64_t err_timeout;
    uint64_t err_truncated;
    uint64_t err_bad_crc;
    uint64_t err_overlong;
    uint64_t err_io;
    uint64_t err_protocol;
    uint64_t quarantine_entries;
    uint64_t recoveries;
    uint64_t fault_latches;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t max_rtt_ms;
    uint64_t rtt_count;
    uint64_t rtt_sum_ms;
    uint64_t rtt_buckets[EGA_RTT_BUCKET_COUNT];
} ega_metrics_t;

void ega_metrics_init(ega_metrics_t *m);
void ega_metrics_observe_rtt(ega_metrics_t *m, uint64_t rtt_ms);
void ega_metrics_write_json(const ega_metrics_t *m, FILE *fp);
void ega_metrics_write_prometheus(const ega_metrics_t *m, FILE *fp);

#ifdef __cplusplus
}
#endif

#endif /* EGA_METRICS_H */
