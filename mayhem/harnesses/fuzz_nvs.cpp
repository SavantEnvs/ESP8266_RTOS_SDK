// fuzz_nvs: NVS (components/nvs_flash) mounting and reading a flash partition whose contents are
// the fuzz input. On the device the partition is whatever was last written to flash (or a
// factory image made by nvs_partition_gen.py), so its page headers, entry state bitmaps, item
// headers, CRCs, blob indexes and string spans are untrusted. The input becomes the first bytes
// of a 3..8-sector partition (bytes past 8 sectors are ignored) (the rest erased, 0xff). esp_partition_* is backed by that buffer
// with NOR semantics (a write can only clear bits, erase sets 0xff), like the upstream host
// emulator (test_nvs_host/spi_flash_emulation.cpp). The harness then runs the public API:
// nvs_flash_init_partition_ptr (page manager load + recovery), nvs_entry_find/next over every
// entry, nvs_get_* on each, one set+commit (page-full/erase paths), and deinit.
// Everything (flash buffer, partition manager, handles) is reset per input.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "esp_partition.h"
#include "nvs.h"
#include "nvs_flash.h"

static const size_t kSec = SPI_FLASH_SEC_SIZE;
static std::vector<uint8_t> g_flash;

static bool in_range(const esp_partition_t *p, size_t off, size_t size)
{
    return off <= p->size && size <= p->size - off;
}

extern "C" esp_err_t esp_partition_read(const esp_partition_t *p, size_t off, void *dst, size_t size)
{
    if (!in_range(p, off, size)) return ESP_ERR_INVALID_SIZE;
    memcpy(dst, g_flash.data() + p->address + off, size);
    return ESP_OK;
}

extern "C" esp_err_t esp_partition_write(const esp_partition_t *p, size_t off, const void *src, size_t size)
{
    if (!in_range(p, off, size)) return ESP_ERR_INVALID_SIZE;
    const uint8_t *s = static_cast<const uint8_t *>(src);
    uint8_t *d = g_flash.data() + p->address + off;
    for (size_t i = 0; i < size; i++) d[i] &= s[i];   // NOR flash: program clears bits only
    return ESP_OK;
}

extern "C" esp_err_t esp_partition_erase_range(const esp_partition_t *p, uint32_t off, uint32_t size)
{
    if (!in_range(p, off, size) || off % kSec || size % kSec) return ESP_ERR_INVALID_SIZE;
    memset(g_flash.data() + p->address + off, 0xff, size);
    return ESP_OK;
}

// ESP_ERROR_CHECK failure handler (esp_common's panic path on the device): report and abort, as
// upstream's test_nvs_host/esp_error_check_stub.cpp does (that file needs Catch, not in the tree).
extern "C" void _esp_error_check_failed(esp_err_t rc, const char *file, int line, const char *function,
                                        const char *expression)
{
    fprintf(stderr, "ESP_ERROR_CHECK failed: 0x%x at %s:%d %s: %s\n", rc, file, line, function, expression);
    abort();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 8 * kSec) size = 8 * kSec;   // partition is at most 8 sectors (32 KiB)
    size_t secs = (size + kSec - 1) / kSec;
    if (secs < 3) secs = 3;                 // NVS needs >= 3 pages (one is kept free for GC)
    g_flash.assign(secs * kSec, 0xff);
    memcpy(g_flash.data(), data, size);

    esp_partition_t part = {};
    part.type = ESP_PARTITION_TYPE_DATA;
    part.subtype = ESP_PARTITION_SUBTYPE_DATA_NVS;
    part.address = 0;
    part.size = secs * kSec;
    strcpy(part.label, "fuzz");

    if (nvs_flash_init_partition_ptr(&part) != ESP_OK) return 0;

    nvs_stats_t st;
    nvs_get_stats(part.label, &st);

    nvs_iterator_t it = nvs_entry_find(part.label, NULL, NVS_TYPE_ANY);
    int n = 0;
    while (it != NULL && n++ < 512) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        nvs_handle_t h;
        if (nvs_open_from_partition(part.label, info.namespace_name, NVS_READONLY, &h) == ESP_OK) {
            union { int8_t i8; uint8_t u8; int16_t i16; uint16_t u16; int32_t i32; uint32_t u32;
                    int64_t i64; uint64_t u64; } v;
            size_t len = 0;
            switch (info.type) {
            case NVS_TYPE_I8:  nvs_get_i8(h, info.key, &v.i8); break;
            case NVS_TYPE_U8:  nvs_get_u8(h, info.key, &v.u8); break;
            case NVS_TYPE_I16: nvs_get_i16(h, info.key, &v.i16); break;
            case NVS_TYPE_U16: nvs_get_u16(h, info.key, &v.u16); break;
            case NVS_TYPE_I32: nvs_get_i32(h, info.key, &v.i32); break;
            case NVS_TYPE_U32: nvs_get_u32(h, info.key, &v.u32); break;
            case NVS_TYPE_I64: nvs_get_i64(h, info.key, &v.i64); break;
            case NVS_TYPE_U64: nvs_get_u64(h, info.key, &v.u64); break;
            case NVS_TYPE_STR:
                if (nvs_get_str(h, info.key, NULL, &len) == ESP_OK && len <= (1u << 20)) {
                    std::vector<char> b(len ? len : 1);
                    nvs_get_str(h, info.key, b.data(), &len);
                }
                break;
            case NVS_TYPE_BLOB:
                if (nvs_get_blob(h, info.key, NULL, &len) == ESP_OK && len <= (1u << 20)) {
                    std::vector<uint8_t> b(len ? len : 1);
                    nvs_get_blob(h, info.key, b.data(), &len);
                }
                break;
            default: break;
            }
            nvs_close(h);
        }
        it = nvs_entry_next(it);
    }
    nvs_release_iterator(it);

    // One write on top of the loaded state: exercises free-page selection, page-full handling,
    // and erasing/compacting the pages the load recovered.
    nvs_handle_t h;
    if (nvs_open_from_partition(part.label, "fuzz", NVS_READWRITE, &h) == ESP_OK) {
        static const uint8_t blob[600] = {1};
        nvs_set_blob(h, "b", blob, sizeof(blob));
        nvs_set_str(h, "s", "value");
        nvs_commit(h);
        nvs_close(h);
    }
    nvs_flash_deinit_partition(part.label);
    return 0;
}
