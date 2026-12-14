#ifndef EGA_OTA_CRYPTO_SHA256_H
#define EGA_OTA_CRYPTO_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EGA_SHA256_DIGEST_SIZE 32u
#define EGA_SHA256_HEX_SIZE 65u

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} ega_sha256_ctx_t;

void ega_sha256_init(ega_sha256_ctx_t *ctx);
void ega_sha256_update(ega_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void ega_sha256_final(ega_sha256_ctx_t *ctx, uint8_t hash[EGA_SHA256_DIGEST_SIZE]);

void ega_sha256_bytes(const uint8_t *data, size_t len, uint8_t hash[EGA_SHA256_DIGEST_SIZE]);
int ega_sha256_file(const char *path, uint8_t hash[EGA_SHA256_DIGEST_SIZE], uint64_t *size_out);

void ega_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t mac[EGA_SHA256_DIGEST_SIZE]);

void ega_hex_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);
int ega_consttime_eq_hex(const char *a, const char *b);

#ifdef __cplusplus
}
#endif

#endif /* EGA_OTA_CRYPTO_SHA256_H */
