#ifndef EGA_MODBUS_RTU_H
#define EGA_MODBUS_RTU_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EGA_MODBUS_MAX_ADU 256u
#define EGA_MODBUS_MAX_REGS 125u

enum {
    EGA_MB_FC_READ_HOLDING = 0x03u,
    EGA_MB_FC_READ_INPUT = 0x04u,
    EGA_MB_FC_WRITE_SINGLE = 0x06u,
    EGA_MB_FC_WRITE_MULTIPLE = 0x10u
};

typedef enum {
    EGA_MB_OK = 0,
    EGA_MB_ERR_TIMEOUT = 1,
    EGA_MB_ERR_TRUNCATED = 2,
    EGA_MB_ERR_BAD_CRC = 3,
    EGA_MB_ERR_OVERLONG = 4,
    EGA_MB_ERR_EXCEPTION = 5,
    EGA_MB_ERR_UNIT_MISMATCH = 6,
    EGA_MB_ERR_MALFORMED = 7,
    EGA_MB_ERR_IO = 8
} ega_mb_status_t;

typedef struct {
    ega_mb_status_t status;
    uint8_t exception_code;
    uint16_t reg_count;
    uint16_t regs[EGA_MODBUS_MAX_REGS];
} ega_mb_response_t;

uint16_t ega_crc16_modbus(const uint8_t *buf, size_t len);

size_t ega_modbus_build_read(uint8_t *out, size_t cap, uint8_t unit, uint8_t func,
                             uint16_t addr, uint16_t count);

size_t ega_modbus_build_write_single(uint8_t *out, size_t cap, uint8_t unit,
                                     uint16_t addr, uint16_t value);

size_t ega_modbus_build_write_multiple(uint8_t *out, size_t cap, uint8_t unit,
                                       uint16_t addr, uint16_t count,
                                       const uint16_t *values);

ega_mb_status_t ega_modbus_parse_response(const uint8_t *rx, size_t rx_len,
                                          uint8_t expected_unit,
                                          uint8_t expected_func,
                                          uint16_t expected_qty,
                                          ega_mb_response_t *out);

const char *ega_mb_status_str(ega_mb_status_t status);
const char *ega_mb_exception_str(uint8_t code);

#ifdef __cplusplus
}
#endif

#endif /* EGA_MODBUS_RTU_H */
