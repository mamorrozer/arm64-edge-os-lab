#include "ega/scheduler.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void build_resp(uint8_t *out, uint8_t unit, uint16_t r0, uint16_t r1) {
    out[0] = unit;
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

static void build_exc(uint8_t *out, uint8_t unit, uint8_t code) {
    out[0] = unit;
    out[1] = 0x83u;
    out[2] = code;
    uint16_t crc = ega_crc16_modbus(out, 3u);
    out[3] = (uint8_t)(crc & 0xFFu);
    out[4] = (uint8_t)((crc >> 8u) & 0xFFu);
}

static void test_init_and_validation(void) {
    ega_sched_config_default(NULL);

    ega_sched_config_t cfg = {0u, 0u, 0u};
    assert(ega_sched_init(NULL, NULL, &cfg) != 0);

    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);
    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, NULL);

    ega_scheduler_t sched;
    assert(ega_sched_init(&sched, &bus, &cfg) == 0);
    assert(sched.cfg.fail_threshold == 1u);
    assert(sched.cfg.cooldown_rounds == 1u);
    assert(sched.cfg.max_cooldown_rounds == 1u);

    assert(ega_sched_add_slave(NULL, NULL) != 0);
    ega_slave_spec_t bad_zero = {0u, 3u, 0u, 2u};
    assert(ega_sched_add_slave(&sched, &bad_zero) != 0);
    ega_slave_spec_t bad_high = {248u, 3u, 0u, 2u};
    assert(ega_sched_add_slave(&sched, &bad_high) != 0);

    ega_slave_spec_t s1 = {1u, 3u, 0u, 2u};
    assert(ega_sched_add_slave(&sched, &s1) == 0);
    /* Duplicate unit rejected */
    assert(ega_sched_add_slave(&sched, &s1) != 0);

    for (uint8_t u = 2u; u <= EGA_SCHED_MAX_SLAVES; ++u) {
        ega_slave_spec_t su = {u, 3u, 0u, 2u};
        assert(ega_sched_add_slave(&sched, &su) == 0);
    }
    ega_slave_spec_t extra = {20u, 3u, 0u, 2u};
    assert(ega_sched_add_slave(&sched, &extra) != 0);

    assert(strcmp(ega_slave_health_str(EGA_SLAVE_HEALTHY), "HEALTHY") == 0);
    assert(strcmp(ega_slave_health_str(EGA_SLAVE_ISOLATED), "ISOLATED") == 0);
    assert(strcmp(ega_slave_health_str(EGA_SLAVE_PROBING), "PROBING") == 0);
    assert(strcmp(ega_slave_health_str((ega_slave_health_t)99), "UNKNOWN") == 0);
}

static void test_circuit_breaker_backoff_and_recovery(void) {
    ega_transport_mock_t mock;
    ega_transport_t xfer;
    ega_transport_mock_init(&mock, &xfer);

    ega_bus_config_t bcfg;
    ega_bus_config_default(&bcfg);
    bcfg.quiet_guard_ms = 1u;
    bcfg.quarantine_ms = 1u;
    bcfg.startup_residual_ms = 1u;

    ega_rtu_bus_t bus;
    ega_bus_init(&bus, &xfer, &bcfg);
    assert(ega_bus_startup(&bus) == 0);

    ega_sched_config_t scfg = {2u, 1u, 2u};
    ega_scheduler_t sched;
    assert(ega_sched_init(&sched, &bus, &scfg) == 0);

    ega_slave_spec_t s1 = {1u, 3u, 0u, 2u};
    ega_slave_spec_t s2 = {2u, 3u, 0u, 2u};
    ega_slave_spec_t s3 = {3u, 3u, 0u, 2u};
    assert(ega_sched_add_slave(&sched, &s1) == 0);
    assert(ega_sched_add_slave(&sched, &s2) == 0);
    assert(ega_sched_add_slave(&sched, &s3) == 0);

    uint8_t ok1[9], ok2[9], exc3[5];
    build_resp(ok1, 1u, 10u, 20u);
    build_resp(ok2, 2u, 30u, 40u);
    build_exc(exc3, 3u, 0x02u);

    /* Round 1: s1 ok, s2 timeout (fail 1/2), s3 exception (does not trip!) */
    ega_transport_mock_push_rx(&mock, ok1, sizeof(ok1), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_TIMEOUT);
    ega_transport_mock_push_rx(&mock, exc3, sizeof(exc3), EGA_XFER_OK);
    assert(ega_sched_run_round(&sched) == 0);
    assert(sched.slaves[1].health == EGA_SLAVE_HEALTHY);
    assert(sched.slaves[2].health == EGA_SLAVE_HEALTHY);
    assert(sched.slaves[2].exceptions_total == 1u);

    /* Round 2: s1 ok, s2 timeout (fail 2/2 -> ISOLATED, cooldown=1), s3 exc */
    ega_transport_mock_push_rx(&mock, ok1, sizeof(ok1), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_TIMEOUT);
    ega_transport_mock_push_rx(&mock, exc3, sizeof(exc3), EGA_XFER_OK);
    assert(ega_sched_run_round(&sched) == 0);
    assert(sched.slaves[1].health == EGA_SLAVE_ISOLATED);
    assert(sched.slaves[1].circuit_trips == 1u);

    /* Round 3: s1 ok, s2 SKIPPED (cooldown 1->0), s3 exc */
    ega_transport_mock_push_rx(&mock, ok1, sizeof(ok1), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, exc3, sizeof(exc3), EGA_XFER_OK);
    assert(ega_sched_run_round(&sched) == 0);
    assert(sched.slaves[1].polls_skipped == 1u);

    /* Round 4: s1 ok, s2 PROBING fails -> re-isolated with doubled cooldown=2, s3 exc */
    ega_transport_mock_push_rx(&mock, ok1, sizeof(ok1), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, NULL, 0u, EGA_XFER_TIMEOUT);
    ega_transport_mock_push_rx(&mock, exc3, sizeof(exc3), EGA_XFER_OK);
    assert(ega_sched_run_round(&sched) == 0);
    assert(sched.slaves[1].health == EGA_SLAVE_ISOLATED);
    assert(sched.slaves[1].circuit_trips == 2u);
    assert(sched.slaves[1].current_cooldown == 2u);

    /* Rounds 5 & 6: s2 SKIPPED twice */
    for (int r = 0; r < 2; ++r) {
        ega_transport_mock_push_rx(&mock, ok1, sizeof(ok1), EGA_XFER_OK);
        ega_transport_mock_push_rx(&mock, exc3, sizeof(exc3), EGA_XFER_OK);
        assert(ega_sched_run_round(&sched) == 0);
    }
    assert(sched.slaves[1].polls_skipped == 3u);

    /* Round 7: s1 ok, s2 PROBING succeeds -> HEALTHY + recovery! */
    ega_transport_mock_push_rx(&mock, ok1, sizeof(ok1), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, ok2, sizeof(ok2), EGA_XFER_OK);
    ega_transport_mock_push_rx(&mock, exc3, sizeof(exc3), EGA_XFER_OK);
    assert(ega_sched_run_round(&sched) == 0);
    assert(sched.slaves[1].health == EGA_SLAVE_HEALTHY);
    assert(sched.slaves[1].recoveries == 1u);
    assert(sched.rounds_completed == 7u);

    /* Verify JSON and Prometheus export */
    FILE *jfp = tmpfile();
    assert(jfp != NULL);
    ega_sched_write_json(&sched, jfp);
    rewind(jfp);
    char jbuf[2048];
    size_t jn = fread(jbuf, 1u, sizeof(jbuf) - 1u, jfp);
    jbuf[jn] = '\0';
    fclose(jfp);
    assert(strstr(jbuf, "\"unit\":2") != NULL);
    assert(strstr(jbuf, "\"circuit_trips\":2") != NULL);

    FILE *pfp = tmpfile();
    assert(pfp != NULL);
    ega_sched_write_prometheus(&sched, pfp);
    rewind(pfp);
    char pbuf[4096];
    size_t pn = fread(pbuf, 1u, sizeof(pbuf) - 1u, pfp);
    pbuf[pn] = '\0';
    fclose(pfp);
    assert(strstr(pbuf, "# TYPE ega_bus_polls_total counter") != NULL);
    assert(strstr(pbuf, "ega_slave_polls_skipped_total{unit=\"2\"} 3") != NULL);
    assert(strstr(pbuf, "ega_slave_recoveries_total{unit=\"2\"} 1") != NULL);

    /* NULL safety on writers & bus FAULT stop */
    ega_metrics_init(NULL);
    ega_metrics_observe_rtt(NULL, 10u);
    ega_metrics_write_json(NULL, NULL);
    ega_metrics_write_prometheus(NULL, NULL);
    ega_sched_write_json(NULL, NULL);
    ega_sched_write_prometheus(NULL, NULL);
    assert(ega_sched_run_round(NULL) != 0);

    /* RTT histogram bucket monotonicity & Prometheus output */
    ega_metrics_t hm;
    ega_metrics_init(&hm);
    ega_metrics_observe_rtt(&hm, 2u);
    ega_metrics_observe_rtt(&hm, 15u);
    ega_metrics_observe_rtt(&hm, 600u);
    assert(hm.rtt_count == 3u);
    assert(hm.rtt_sum_ms == 617u);
    assert(hm.max_rtt_ms == 600u);
    assert(hm.rtt_buckets[0] == 1u);
    assert(hm.rtt_buckets[2] == 2u);
    assert(hm.rtt_buckets[EGA_RTT_BUCKET_COUNT - 1u] == 3u);
    FILE *hfp = tmpfile();
    assert(hfp != NULL);
    ega_metrics_write_prometheus(&hm, hfp);
    rewind(hfp);
    char hbuf[2048];
    size_t hn = fread(hbuf, 1u, sizeof(hbuf) - 1u, hfp);
    hbuf[hn] = '\0';
    fclose(hfp);
    assert(strstr(hbuf, "# TYPE ega_bus_rtt_ms histogram") != NULL);
    assert(strstr(hbuf, "ega_bus_rtt_ms_bucket{le=\"+Inf\"} 3") != NULL);
    assert(strstr(hbuf, "ega_bus_rtt_ms_sum 617") != NULL);

    ega_bus_stop(&bus);
    bus.state = EGA_BUS_FAULT;
    assert(ega_sched_run_round(&sched) != 0);
}

int main(void) {
    test_init_and_validation();
    test_circuit_breaker_backoff_and_recovery();
    printf("test_scheduler: all multi-slave circuit-breaker & metrics tests passed\n");
    return 0;
}
