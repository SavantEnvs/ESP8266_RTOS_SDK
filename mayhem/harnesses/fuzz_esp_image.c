// fuzz_esp_image: app-image verification (bootloader_support/src/esp_image_format.c, the
// CONFIG_IDF_TARGET_ESP8266 branch), which runs on every OTA update (esp_ota_end() and
// esp_ota_set_boot_partition() call esp_image_load(ESP_IMAGE_VERIFY)) over an image
// downloaded from the network, and in the bootloader before it boots a partition. It parses the image header, walks segment headers, checks load addresses
// and lengths against the partition, and computes the XOR checksum and the appended SHA-256.
// The input is the partition contents: bootloader_flash_read() serves it (reads past the end of
// the input fail, as reads past the flash chip would), and bootloader_sha256_* is a plain
// SHA-256 (the device uses its ROM/mbedtls SHA). esp_image_load(ESP_IMAGE_VERIFY) is called in app mode
// (no BOOTLOADER_BUILD, so nothing is loaded into RAM).
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "esp_image_format.h"
#include "bootloader_flash.h"
#include "bootloader_sha.h"

static const uint8_t *g_img;
static size_t g_len;

esp_err_t bootloader_flash_read(size_t src_addr, void *dest, size_t size, bool allow_decrypt)
{
    (void)allow_decrypt;
    if (src_addr > g_len || size > g_len - src_addr) return ESP_FAIL;
    memcpy(dest, g_img + src_addr, size);
    return ESP_OK;
}

typedef struct { uint32_t h[8]; uint8_t blk[64]; size_t n; uint64_t total; } sha256_ctx;

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t *h, const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

bootloader_sha256_handle_t bootloader_sha256_start(void)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    sha256_ctx *c = calloc(1, sizeof(*c));
    if (c) memcpy(c->h, iv, sizeof(iv));
    return c;
}

void bootloader_sha256_data(bootloader_sha256_handle_t handle, const void *data, size_t len)
{
    sha256_ctx *c = handle;
    const uint8_t *p = data;
    c->total += len;
    while (len--) {
        c->blk[c->n++] = *p++;
        if (c->n == 64) { sha256_block(c->h, c->blk); c->n = 0; }
    }
}

void bootloader_sha256_finish(bootloader_sha256_handle_t handle, uint8_t *digest)
{
    sha256_ctx *c = handle;
    if (digest) {
        uint64_t bits = c->total * 8;
        uint8_t pad = 0x80, z = 0;
        bootloader_sha256_data(c, &pad, 1);
        while (c->n != 56) bootloader_sha256_data(c, &z, 1);
        for (int i = 7; i >= 0; i--) { uint8_t b = (uint8_t)(bits >> (8 * i)); bootloader_sha256_data(c, &b, 1); }
        for (int i = 0; i < 8; i++) {
            digest[4 * i] = c->h[i] >> 24; digest[4 * i + 1] = c->h[i] >> 16;
            digest[4 * i + 2] = c->h[i] >> 8; digest[4 * i + 3] = c->h[i];
        }
    }
    free(c);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    g_img = data;
    g_len = size;
    esp_partition_pos_t part = {.offset = 0, .size = (uint32_t)size};
    esp_image_metadata_t md;
    memset(&md, 0, sizeof(md));
    esp_image_load(ESP_IMAGE_VERIFY, &part, &md);
    return 0;
}
