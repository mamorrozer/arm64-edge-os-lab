#include "ega/modbus_rtu.h"

#include <string.h>

uint16_t ega_crc16_modbus(const uint8_t *buf, size_t len) {
    uint16_t crc = 0xFFFFu;
    if (!buf) {
        return crc;
    }
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)buf[i];
        for (int b = 0; b < 8; ++b) {
            if ((crc & 1u) != 0u) {
                crc = (uint16_t)((crc >> 1u) ^ 0xA001u);
            } else {
                crc = (uint16_t)(crc >> 1u);
            }
        }
    }
    return crc;
}

static size_t append_crc(uint8_t *out, size_t body_len) {
    uint16_t crc = ega_crc16_modbus(out, body_len);
    out[body_len] = (uint8_t)(crc & 0xFFu);
    out[body_len + 1u] = (uint8_t)((crc >> 8u) & 0xFFu);
    return body_len + 2u;
}

size_t ega_modbus_build_read(uint8_t *out, size_t cap, uint8_t unit, uint8_t func,
                             uint16_t addr, uint16_t count) {
    if (!out || cap < 8u) {
        return 0u;
    }
    out[0] = unit;
    out[1] = func;
    out[2] = (uint8_t)((addr >> 8u) & 0xFFu);
    out[3] = (uint8_t)(addr & 0xFFu);
    out[4] = (uint8_t)((count >> 8u) & 0xFFu);
    out[5] = (uint8_t)(count & 0xFFu);
    return append_crc(out, 6u);
}

size_t ega_modbus_build_write_single(uint8_t *out, size_t cap, uint8_t unit,
                                     uint16_t addr, uint16_t value) {
    if (!out || cap < 8u) {
        return 0u;
    }
    out[0] = unit;
    out[1] = EGA_MB_FC_WRITE_SINGLE;
    out[2] = (uint8_t)((addr >> 8u) & 0xFFu);
    out[3] = (uint8_t)(addr & 0xFFu);
    out[4] = (uint8_t)((value >> 8u) & 0xFFu);
    out[5] = (uint8_t)(value & 0xFFu);
    return append_crc(out, 6u);
}

size_t ega_modbus_build_write_multiple(uint8_t *out, size_t cap, uint8_t unit,
                                       uint16_t addr, uint16_t count,
                                       const uint16_t *values) {
    if (!out || !values || count == 0u || count > 123u) {
        return 0u;
    }
    size_t needed = 9u + (size_t)count * 2u;
    if (cap < needed || needed > EGA_MODBUS_MAX_ADU) {
        return 0u;
    }
    out[0] = unit;
    out[1] = EGA_MB_FC_WRITE_MULTIPLE;
    out[2] = (uint8_t)((addr >> 8u) & 0xFFu);
    out[3] = (uint8_t)(addr & 0xFFu);
    out[4] = (uint8_t)((count >> 8u) & 0xFFu);
    out[5] = (uint8_t)(count & 0xFFu);
    out[6] = (uint8_t)(count * 2u);
    for (uint16_t i = 0; i < count; ++i) {
        size_t off = 7u + (size_t)i * 2u;
        out[off] = (uint8_t)((values[i] >> 8u) & 0xFFu);
        out[off + 1u] = (uint8_t)(values[i] & 0xFFu);
    }
    return append_crc(out, 7u + (size_t)count * 2u);
}

ega_mb_status_t ega_modbus_parse_response(const uint8_t *rx, size_t rx_len,
                                          uint8_t expected_unit,
                                          uint8_t expected_func,
                                          uint16_t expected_qty,
                                          ega_mb_response_t *out) {
    if (!out) {
        return EGA_MB_ERR_MALFORMED;
    }
    memset(out, 0, sizeof(*out));

    if (!rx || rx_len == 0u) {
        out->status = EGA_MB_ERR_TIMEOUT;
        return out->status;
    }
    if (rx_len > EGA_MODBUS_MAX_ADU) {
        out->status = EGA_MB_ERR_OVERLONG;
        return out->status;
    }
    if (rx_len < 5u) {
        out->status = EGA_MB_ERR_TRUNCATED;
        return out->status;
    }

    if (rx[0] != expected_unit) {
        out->status = EGA_MB_ERR_UNIT_MISMATCH;
        return out->status;
    }

    uint16_t calc_crc = ega_crc16_modbus(rx, rx_len - 2u);
    uint16_t wire_crc = (uint16_t)((uint16_t)rx[rx_len - 2u] |
                                   ((uint16_t)rx[rx_len - 1u] << 8u));
    if (calc_crc != wire_crc) {
        out->status = EGA_MB_ERR_BAD_CRC;
        return out->status;
    }

    uint8_t fc = rx[1];
    if (fc == (uint8_t)(expected_func | 0x80u)) {
        if (rx_len != 5u) {
            out->status = EGA_MB_ERR_MALFORMED;
            return out->status;
        }
        out->exception_code = rx[2];
        out->status = EGA_MB_ERR_EXCEPTION;
        return out->status;
    }

    if (fc != expected_func) {
        out->status = EGA_MB_ERR_MALFORMED;
        return out->status;
    }

    if (fc == EGA_MB_FC_READ_HOLDING || fc == EGA_MB_FC_READ_INPUT) {
        uint8_t byte_count = rx[2];
        size_t expected_len = 5u + (size_t)byte_count;
        if (rx_len < expected_len) {
            out->status = EGA_MB_ERR_TRUNCATED;
            return out->status;
        }
        if (rx_len > expected_len || byte_count == 0u || (byte_count % 2u) != 0u) {
            out->status = EGA_MB_ERR_MALFORMED;
            return out->status;
        }
        uint16_t regs = (uint16_t)(byte_count / 2u);
        if (expected_qty > 0u && regs != expected_qty) {
            out->status = EGA_MB_ERR_MALFORMED;
            return out->status;
        }
        _Static_assert((EGA_MODBUS_MAX_ADU - 5u) / 2u <= EGA_MODBUS_MAX_REGS,
                       "ADU/regs invariant");
        out->reg_count = regs;
        for (uint16_t i = 0; i < regs; ++i) {
            size_t off = 3u + (size_t)i * 2u;
            out->regs[i] = (uint16_t)(((uint16_t)rx[off] << 8u) |
                                      (uint16_t)rx[off + 1u]);
        }
        out->status = EGA_MB_OK;
        return EGA_MB_OK;
    }

    if (fc == EGA_MB_FC_WRITE_SINGLE || fc == EGA_MB_FC_WRITE_MULTIPLE) {
        if (rx_len != 8u) {
            out->status = (rx_len < 8u) ? EGA_MB_ERR_TRUNCATED : EGA_MB_ERR_MALFORMED;
            return out->status;
        }
        out->status = EGA_MB_OK;
        return EGA_MB_OK;
    }

    out->status = EGA_MB_ERR_MALFORMED;
    return out->status;
}

const char *ega_mb_status_str(ega_mb_status_t status) {
    switch (status) {
    case EGA_MB_OK:
        return "ok";
    case EGA_MB_ERR_TIMEOUT:
        return "timeout";
    case EGA_MB_ERR_TRUNCATED:
        return "truncated";
    case EGA_MB_ERR_BAD_CRC:
        return "bad_crc";
    case EGA_MB_ERR_OVERLONG:
        return "overlong";
    case EGA_MB_ERR_EXCEPTION:
        return "exception";
    case EGA_MB_ERR_UNIT_MISMATCH:
        return "unit_mismatch";
    case EGA_MB_ERR_MALFORMED:
        return "malformed";
    case EGA_MB_ERR_IO:
        return "io_error";
    }
    return "unknown";
}

const char *ega_mb_exception_str(uint8_t code) {
    switch (code) {
    case 0x01u:
        return "ILLEGAL_FUNCTION";
    case 0x02u:
        return "ILLEGAL_DATA_ADDRESS";
    case 0x03u:
        return "ILLEGAL_DATA_VALUE";
    case 0x04u:
        return "SLAVE_OR_SERVER_FAILURE";
    case 0x05u:
        return "ACKNOWLEDGE";
    case 0x06u:
        return "SLAVE_OR_SERVER_BUSY";
    case 0x0Au:
        return "GATEWAY_PATH_UNAVAILABLE";
    case 0x0Bu:
        return "GATEWAY_TARGET_FAILED";
    default:
        return "UNKNOWN_EXCEPTION";
    }
}
