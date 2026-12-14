#include "ega/modbus_rtu.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void append_crc(uint8_t *buf, size_t body_len) {
    uint16_t crc = ega_crc16_modbus(buf, body_len);
    buf[body_len] = (uint8_t)(crc & 0xFFu);
    buf[body_len + 1u] = (uint8_t)((crc >> 8u) & 0xFFu);
}

static void test_crc_vectors(void) {
    /* Standard Modbus RTU frame: 01 03 00 00 00 02 -> CRC 0x0BC4 (C4 0B) */
    const uint8_t req[] = {0x01u, 0x03u, 0x00u, 0x00u, 0x00u, 0x02u};
    assert(ega_crc16_modbus(req, sizeof(req)) == 0x0BC4u);

    uint8_t out[16];
    size_t n = ega_modbus_build_read(out, sizeof(out), 1u,
                                     EGA_MB_FC_READ_HOLDING, 0u, 2u);
    assert(n == 8u);
    assert(out[6] == 0xC4u && out[7] == 0x0Bu);

    uint8_t ws[16];
    assert(ega_modbus_build_write_single(ws, sizeof(ws), 1u, 3u, 0x1234u) == 8u);
    assert(ega_crc16_modbus(ws, 6u) ==
           (uint16_t)(ws[6] | ((uint16_t)ws[7] << 8u)));

    const uint16_t vals[2] = {100u, 200u};
    uint8_t wm[32];
    assert(ega_modbus_build_write_multiple(wm, sizeof(wm), 1u, 0u, 2u, vals) == 13u);
    assert(ega_crc16_modbus(wm, 11u) ==
           (uint16_t)(wm[11] | ((uint16_t)wm[12] << 8u)));

    /* Builder NULL and capacity boundary checks */
    assert(ega_crc16_modbus(NULL, 0u) == 0xFFFFu);
    assert(ega_modbus_build_read(NULL, 16u, 1u, 3u, 0u, 2u) == 0u);
    assert(ega_modbus_build_read(out, 7u, 1u, 3u, 0u, 2u) == 0u);
    assert(ega_modbus_build_write_single(NULL, 16u, 1u, 0u, 1u) == 0u);
    assert(ega_modbus_build_write_single(ws, 7u, 1u, 0u, 1u) == 0u);
    assert(ega_modbus_build_write_multiple(NULL, 32u, 1u, 0u, 2u, vals) == 0u);
    assert(ega_modbus_build_write_multiple(wm, 32u, 1u, 0u, 2u, NULL) == 0u);
    assert(ega_modbus_build_write_multiple(wm, 32u, 1u, 0u, 0u, vals) == 0u);
    assert(ega_modbus_build_write_multiple(wm, 32u, 1u, 0u, 124u, vals) == 0u);
    assert(ega_modbus_build_write_multiple(wm, 12u, 1u, 0u, 2u, vals) == 0u);
}

static void test_valid_and_exception_responses(void) {
    ega_mb_response_t res;
    uint8_t ok_rx[9] = {0x01u, 0x03u, 0x04u, 0x03u, 0xE8u, 0x03u, 0xE9u, 0u, 0u};
    append_crc(ok_rx, 7u);
    assert(ega_modbus_parse_response(ok_rx, 9u, 1u, EGA_MB_FC_READ_HOLDING, 2u,
                                     &res) == EGA_MB_OK);
    assert(res.reg_count == 2u);
    assert(res.regs[0] == 1000u && res.regs[1] == 1001u);

    /* All 8 standard exception codes */
    const uint8_t codes[8] = {0x01u, 0x02u, 0x03u, 0x04u,
                              0x05u, 0x06u, 0x0Au, 0x0Bu};
    for (size_t i = 0; i < 8u; ++i) {
        uint8_t exc[5] = {0x01u, 0x83u, codes[i], 0u, 0u};
        append_crc(exc, 3u);
        assert(ega_modbus_parse_response(exc, 5u, 1u, EGA_MB_FC_READ_HOLDING,
                                         2u, &res) == EGA_MB_ERR_EXCEPTION);
        assert(res.exception_code == codes[i]);
        assert(ega_mb_exception_str(codes[i]) != NULL);
    }
}

static void test_negative_frames(void) {
    ega_mb_response_t res;

    /* Timeout (empty) */
    assert(ega_modbus_parse_response(NULL, 0u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_TIMEOUT);

    /* Truncated */
    uint8_t half[4] = {0x01u, 0x03u, 0x04u, 0x03u};
    assert(ega_modbus_parse_response(half, 4u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_TRUNCATED);

    /* Bad CRC */
    uint8_t bad_crc[9] = {0x01u, 0x03u, 0x04u, 0x03u, 0xE8u,
                          0x03u, 0xE9u, 0x00u, 0x00u};
    assert(ega_modbus_parse_response(bad_crc, 9u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_BAD_CRC);

    /* Overlong */
    uint8_t overlong[300];
    memset(overlong, 0xAA, sizeof(overlong));
    assert(ega_modbus_parse_response(overlong, sizeof(overlong), 1u, 3u, 2u,
                                     &res) == EGA_MB_ERR_OVERLONG);

    /* Unit mismatch */
    uint8_t wrong_unit[9] = {0x02u, 0x03u, 0x04u, 0x00u, 0x01u,
                             0x00u, 0x02u, 0u, 0u};
    append_crc(wrong_unit, 7u);
    assert(ega_modbus_parse_response(wrong_unit, 9u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_UNIT_MISMATCH);

    /* NULL out, bad exception length, wrong FC, zero/odd byte_count, length mismatch */
    assert(ega_modbus_parse_response(wrong_unit, 9u, 1u, 3u, 2u, NULL) ==
           EGA_MB_ERR_MALFORMED);

    uint8_t bad_exc[6] = {0x01u, 0x83u, 0x02u, 0x00u, 0u, 0u};
    append_crc(bad_exc, 4u);
    assert(ega_modbus_parse_response(bad_exc, 6u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_MALFORMED);

    uint8_t fc4[9] = {0x01u, 0x04u, 0x04u, 0x00u, 0x0Au, 0x00u, 0x0Bu, 0u, 0u};
    append_crc(fc4, 7u);
    assert(ega_modbus_parse_response(fc4, 9u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_MALFORMED);
    assert(ega_modbus_parse_response(fc4, 9u, 1u, 4u, 0u, &res) == EGA_MB_OK);
    assert(res.reg_count == 2u && res.regs[0] == 10u && res.regs[1] == 11u);
    assert(ega_modbus_parse_response(fc4, 9u, 1u, 4u, 3u, &res) ==
           EGA_MB_ERR_MALFORMED);

    uint8_t zero_bc[5] = {0x01u, 0x03u, 0x00u, 0u, 0u};
    append_crc(zero_bc, 3u);
    assert(ega_modbus_parse_response(zero_bc, 5u, 1u, 3u, 0u, &res) ==
           EGA_MB_ERR_MALFORMED);

    uint8_t odd_bc[8] = {0x01u, 0x03u, 0x03u, 0x01u, 0x02u, 0x03u, 0u, 0u};
    append_crc(odd_bc, 6u);
    assert(ega_modbus_parse_response(odd_bc, 8u, 1u, 3u, 0u, &res) ==
           EGA_MB_ERR_MALFORMED);

    uint8_t short_bc[7] = {0x01u, 0x03u, 0x04u, 0x00u, 0x01u, 0u, 0u};
    append_crc(short_bc, 5u);
    assert(ega_modbus_parse_response(short_bc, 7u, 1u, 3u, 2u, &res) ==
           EGA_MB_ERR_TRUNCATED);

    /* FC 0x06 and FC 0x10 valid, truncated, and malformed */
    uint8_t wr6[8] = {0x01u, 0x06u, 0x00u, 0x01u, 0x12u, 0x34u, 0u, 0u};
    append_crc(wr6, 6u);
    assert(ega_modbus_parse_response(wr6, 8u, 1u, 6u, 0u, &res) == EGA_MB_OK);

    uint8_t wr10_short[7] = {0x01u, 0x10u, 0x00u, 0x01u, 0x00u, 0u, 0u};
    append_crc(wr10_short, 5u);
    assert(ega_modbus_parse_response(wr10_short, 7u, 1u, 0x10u, 0u, &res) ==
           EGA_MB_ERR_TRUNCATED);

    uint8_t wr10_long[9] = {0x01u, 0x10u, 0x00u, 0x01u, 0x00u, 0x02u, 0x00u, 0u, 0u};
    append_crc(wr10_long, 7u);
    assert(ega_modbus_parse_response(wr10_long, 9u, 1u, 0x10u, 0u, &res) ==
           EGA_MB_ERR_MALFORMED);

    uint8_t fc_unknown[6] = {0x01u, 0x01u, 0x01u, 0x00u, 0u, 0u};
    append_crc(fc_unknown, 4u);
    assert(ega_modbus_parse_response(fc_unknown, 6u, 1u, 0x01u, 0u, &res) ==
           EGA_MB_ERR_MALFORMED);

    /* Status & exception string lookups including unknown defaults */
    assert(strcmp(ega_mb_status_str(EGA_MB_ERR_IO), "io_error") == 0);
    assert(strcmp(ega_mb_status_str((ega_mb_status_t)99), "unknown") == 0);
    assert(strcmp(ega_mb_exception_str(0x99u), "UNKNOWN_EXCEPTION") == 0);
}

static uint32_t fuzz_next_u32(uint32_t *rng) {
    *rng = (*rng) * 1664525u + 1013904223u;
    return *rng;
}

static void test_fuzz_parser(void) {
    uint32_t rng = 0x12345678u;
    uint8_t buf[320];
    ega_mb_response_t res;
    const uint8_t funcs[4] = {
        EGA_MB_FC_READ_HOLDING,
        EGA_MB_FC_READ_INPUT,
        EGA_MB_FC_WRITE_SINGLE,
        EGA_MB_FC_WRITE_MULTIPLE,
    };

    /* Tier 1 (200k): Pure random frames across lengths 0..299 */
    for (uint32_t i = 0; i < 200000u; ++i) {
        size_t len = (size_t)(fuzz_next_u32(&rng) % 300u);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = (uint8_t)(fuzz_next_u32(&rng) >> 24u);
        }
        uint8_t exp_unit = (uint8_t)(1u + (fuzz_next_u32(&rng) % 4u));
        uint8_t exp_fc = funcs[fuzz_next_u32(&rng) % 4u];
        uint16_t exp_qty = (uint16_t)(fuzz_next_u32(&rng) % 10u);
        ega_mb_status_t st =
            ega_modbus_parse_response(buf, len, exp_unit, exp_fc, exp_qty, &res);
        assert(ega_mb_status_str(st) != NULL);
        if (len == 0u) {
            assert(st == EGA_MB_ERR_TIMEOUT);
        } else if (len > EGA_MODBUS_MAX_ADU) {
            assert(st == EGA_MB_ERR_OVERLONG);
        } else if (len < 5u) {
            assert(st == EGA_MB_ERR_TRUNCATED);
        } else if (st == EGA_MB_OK &&
                   (exp_fc == EGA_MB_FC_READ_HOLDING ||
                    exp_fc == EGA_MB_FC_READ_INPUT)) {
            assert(res.reg_count <= EGA_MODBUS_MAX_REGS);
            if (exp_qty > 0u) {
                assert(res.reg_count == exp_qty);
            }
        }
    }

    /* Tier 2 (300k): Structure-aware CRC-valid mutation fuzzer */
    const uint8_t mut_fcs[9] = {
        EGA_MB_FC_READ_HOLDING, EGA_MB_FC_READ_INPUT,
        EGA_MB_FC_WRITE_SINGLE, EGA_MB_FC_WRITE_MULTIPLE,
        0x83u, 0x84u, 0x86u, 0x90u, 0x7Fu
    };
    for (uint32_t i = 0; i < 300000u; ++i) {
        size_t len = 5u + (size_t)(fuzz_next_u32(&rng) % (EGA_MODBUS_MAX_ADU - 4u));
        for (size_t j = 0; j < len - 2u; ++j) {
            buf[j] = (uint8_t)(fuzz_next_u32(&rng) >> 24u);
        }
        uint8_t exp_unit = 1u;
        uint8_t exp_fc = funcs[fuzz_next_u32(&rng) % 4u];
        uint16_t exp_qty = (uint16_t)(fuzz_next_u32(&rng) % 6u);
        buf[0] = exp_unit;
        buf[1] = mut_fcs[fuzz_next_u32(&rng) % 9u];
        if ((fuzz_next_u32(&rng) % 3u) == 0u) {
            buf[2] = (uint8_t)(len - 5u);
        }
        append_crc(buf, len - 2u);

        ega_mb_status_t st =
            ega_modbus_parse_response(buf, len, exp_unit, exp_fc, exp_qty, &res);
        assert(ega_mb_status_str(st) != NULL);
        assert(st != EGA_MB_ERR_BAD_CRC);
        assert(st != EGA_MB_ERR_UNIT_MISMATCH);
        if (st == EGA_MB_ERR_EXCEPTION) {
            assert(len == 5u);
        } else if (st == EGA_MB_OK &&
                   (exp_fc == EGA_MB_FC_READ_HOLDING ||
                    exp_fc == EGA_MB_FC_READ_INPUT)) {
            assert(res.reg_count > 0u && res.reg_count <= EGA_MODBUS_MAX_REGS);
            if (exp_qty > 0u) {
                assert(res.reg_count == exp_qty);
            }
        }
    }
}

int main(void) {
    test_crc_vectors();
    test_valid_and_exception_responses();
    test_negative_frames();
    test_fuzz_parser();
    printf("test_modbus_rtu: all assertions + 500k fuzz passed\n");
    return 0;
}
