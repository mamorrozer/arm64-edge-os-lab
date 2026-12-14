#include "crypto_sha256.h"

#include <stdio.h>
#include <string.h>

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_transform(ega_sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (uint32_t i = 0u, j = 0u; i < 16u; ++i, j += 4u) {
        m[i] = ((uint32_t)data[j] << 24) |
               ((uint32_t)data[j + 1u] << 16) |
               ((uint32_t)data[j + 2u] << 8) |
               ((uint32_t)data[j + 3u]);
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(m[i - 15u], 7u) ^ rotr32(m[i - 15u], 18u) ^ (m[i - 15u] >> 3);
        uint32_t s1 = rotr32(m[i - 2u], 17u) ^ rotr32(m[i - 2u], 19u) ^ (m[i - 2u] >> 10);
        m[i] = m[i - 16u] + s0 + m[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + K256[i] + m[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void ega_sha256_init(ega_sha256_ctx_t *ctx) {
    ctx->datalen = 0u;
    ctx->bitlen = 0u;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

void ega_sha256_update(ega_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0u; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64u) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512u;
            ctx->datalen = 0u;
        }
    }
}

void ega_sha256_final(ega_sha256_ctx_t *ctx, uint8_t hash[EGA_SHA256_DIGEST_SIZE]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56u) {
        ctx->data[i++] = 0x80u;
        while (i < 56u) {
            ctx->data[i++] = 0x00u;
        }
    } else {
        ctx->data[i++] = 0x80u;
        while (i < 64u) {
            ctx->data[i++] = 0x00u;
        }
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56u);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

    for (uint32_t j = 0u; j < 8u; ++j) {
        hash[j * 4u]     = (uint8_t)(ctx->state[j] >> 24);
        hash[j * 4u + 1] = (uint8_t)(ctx->state[j] >> 16);
        hash[j * 4u + 2] = (uint8_t)(ctx->state[j] >> 8);
        hash[j * 4u + 3] = (uint8_t)(ctx->state[j]);
    }
}

void ega_sha256_bytes(const uint8_t *data, size_t len, uint8_t hash[EGA_SHA256_DIGEST_SIZE]) {
    ega_sha256_ctx_t ctx;
    ega_sha256_init(&ctx);
    ega_sha256_update(&ctx, data, len);
    ega_sha256_final(&ctx, hash);
}

int ega_sha256_file(const char *path, uint8_t hash[EGA_SHA256_DIGEST_SIZE], uint64_t *size_out) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    ega_sha256_ctx_t ctx;
    ega_sha256_init(&ctx);
    uint8_t buf[65536];
    uint64_t total = 0u;
    for (;;) {
        size_t n = fread(buf, 1u, sizeof(buf), fp);
        if (n > 0u) {
            ega_sha256_update(&ctx, buf, n);
            total += (uint64_t)n;
        }
        if (n < sizeof(buf)) {
            if (ferror(fp)) {
                fclose(fp);
                return -1;
            }
            break;
        }
    }
    fclose(fp);
    ega_sha256_final(&ctx, hash);
    if (size_out) {
        *size_out = total;
    }
    return 0;
}

void ega_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t mac[EGA_SHA256_DIGEST_SIZE]) {
    uint8_t k0[64];
    memset(k0, 0, sizeof(k0));
    if (key_len > sizeof(k0)) {
        ega_sha256_bytes(key, key_len, k0);
    } else if (key && key_len > 0u) {
        memcpy(k0, key, key_len);
    }

    uint8_t ipad[64];
    uint8_t opad[64];
    for (size_t i = 0u; i < 64u; ++i) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36u);
        opad[i] = (uint8_t)(k0[i] ^ 0x5cu);
    }

    uint8_t inner[EGA_SHA256_DIGEST_SIZE];
    ega_sha256_ctx_t ctx;
    ega_sha256_init(&ctx);
    ega_sha256_update(&ctx, ipad, sizeof(ipad));
    if (msg && msg_len > 0u) {
        ega_sha256_update(&ctx, msg, msg_len);
    }
    ega_sha256_final(&ctx, inner);

    ega_sha256_init(&ctx);
    ega_sha256_update(&ctx, opad, sizeof(opad));
    ega_sha256_update(&ctx, inner, sizeof(inner));
    ega_sha256_final(&ctx, mac);
}

void ega_hex_encode(const uint8_t *in, size_t len, char *out, size_t out_cap) {
    static const char HEX[] = "0123456789abcdef";
    if (!out || out_cap == 0u) {
        return;
    }
    size_t pos = 0u;
    for (size_t i = 0u; i < len && (pos + 2u) < out_cap; ++i) {
        out[pos++] = HEX[(in[i] >> 4) & 0x0fu];
        out[pos++] = HEX[in[i] & 0x0fu];
    }
    out[pos] = '\0';
}

int ega_consttime_eq_hex(const char *a, const char *b) {
    if (!a || !b) {
        return 0;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb || la == 0u) {
        return 0;
    }
    unsigned char diff = 0u;
    for (size_t i = 0u; i < la; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'F') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'F') cb = (unsigned char)(cb - 'A' + 'a');
        diff |= (unsigned char)(ca ^ cb);
    }
    return (diff == 0u) ? 1 : 0;
}
