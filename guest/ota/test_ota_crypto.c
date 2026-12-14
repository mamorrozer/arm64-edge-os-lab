#include "crypto_sha256.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    /* FIPS 180-4 / RFC 4634: SHA-256("abc") */
    uint8_t digest[EGA_SHA256_DIGEST_SIZE];
    char hex[EGA_SHA256_HEX_SIZE];
    ega_sha256_bytes((const uint8_t *)"abc", 3u, digest);
    ega_hex_encode(digest, sizeof(digest), hex, sizeof(hex));
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    uint8_t mac[EGA_SHA256_DIGEST_SIZE];
    const char *msg = "what do ya want for nothing?";
    ega_hmac_sha256((const uint8_t *)"Jefe", 4u,
                    (const uint8_t *)msg, strlen(msg), mac);
    ega_hex_encode(mac, sizeof(mac), hex, sizeof(hex));
    assert(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);

    /* Constant-time case-insensitive hex equality */
    assert(ega_consttime_eq_hex(hex, "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843") == 1);
    assert(ega_consttime_eq_hex(hex, "0000000000000000000000000000000000000000000000000000000000000000") == 0);

    printf("test_ota_crypto: PASS\n");
    return 0;
}
