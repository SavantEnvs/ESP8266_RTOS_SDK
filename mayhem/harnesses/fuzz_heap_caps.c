/*
 * Drives the SDK allocator (components/heap/src/esp_heap_caps.c) through its public API:
 * heap_caps_malloc/calloc/zalloc/realloc/free, as heap_caps_init() would set it up, but on a
 * 96 KB region in this process (HEAP_MAX_SIZE). The input is an op stream.
 *
 * Built -m32: the allocator stores block pointers in uint32_t words with bit 31 as the "used"
 * tag, which is the ESP8266 (32-bit) ABI.
 *
 * Oracle beyond ASan: every live block is filled with its slot tag; before a block is freed or
 * realloc'd its bytes must still be intact (two blocks overlapping = allocator bug -> abort).
 * A block is written over the size the caller asked for (capped at 2x the region, so an
 * allocator that hands out a short block for a huge size runs off the region into the ASan
 * redzone).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "esp_heap_caps.h"

#define REGION_SIZE (96 * 1024) /* HEAP_MAX_SIZE in port/esp8266/include/priv/esp_heap_caps_priv.h */
#define NSLOTS 32
#define FILL_CAP (2 * REGION_SIZE)

heap_region_t g_heap_region[HEAP_REGIONS_MAX];
static uint8_t region_mem[REGION_SIZE] __attribute__((aligned(16)));

/* Port hooks _heap_caps_lock/unlock/feed_wdt call: single-threaded here. */
void vPortETSIntrLock(void) {}
void vPortETSIntrUnlock(void) {}
void esp_task_wdt_reset(void) {}

struct slot { uint8_t *p; size_t len; uint8_t tag; };
static struct slot slots[NSLOTS];

static void fill(struct slot *s) { if (s->p && s->len) memset(s->p, s->tag, s->len < FILL_CAP ? s->len : FILL_CAP); }
static void check(const struct slot *s) {
    size_t n = s->len < FILL_CAP ? s->len : FILL_CAP;
    for (size_t i = 0; s->p && i < n; i++)
        if (s->p[i] != s->tag) {
            fprintf(stderr, "heap block %p (len %zu) corrupted at %zu\n", (void *)s->p, s->len, i);
            abort();
        }
}

static uint32_t rd32(const uint8_t **d, size_t *n) {
    uint32_t v = 0;
    for (int i = 0; i < 4 && *n; i++, (*d)++, (*n)--) v |= (uint32_t)**d << (8 * i);
    return v;
}
/* Mostly small sizes, sometimes the raw 32-bit value (reaches the size-overflow checks). */
static size_t rdsize(const uint8_t **d, size_t *n) {
    uint32_t v = rd32(d, n);
    return (v & 0x80000000u) ? v : (v & 0x1ffff);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    memset(region_mem, 0, sizeof(region_mem));
    memset(g_heap_region, 0, sizeof(g_heap_region));
    g_heap_region[0].start_addr = region_mem;
    g_heap_region[0].total_size = sizeof(region_mem);
    g_heap_region[0].caps = MALLOC_CAP_8BIT | MALLOC_CAP_32BIT | MALLOC_CAP_DMA;
    esp_heap_caps_init_region(g_heap_region, 1);
    memset(slots, 0, sizeof(slots));

    uint8_t tag = 1;
    while (size > 0) {
        uint8_t op = *data++; size--;
        struct slot *s = &slots[(op >> 3) % NSLOTS];
        uint32_t caps = MALLOC_CAP_8BIT;
        switch (op & 7) {
        case 0: case 1: { /* malloc / zalloc */
            if (s->p) break;
            size_t sz = rdsize(&data, &size);
            uint8_t *p = (op & 7) ? _heap_caps_zalloc(sz, caps, "fuzz", 1)
                                  : _heap_caps_malloc(sz, caps, "fuzz", 1);
            if (p && (op & 7))
                for (size_t i = 0; i < (sz < FILL_CAP ? sz : FILL_CAP); i++)
                    if (p[i]) { fprintf(stderr, "zalloc not zeroed\n"); abort(); }
            if (p) { s->p = p; s->len = sz; s->tag = tag++ | 1; fill(s); }
            break;
        }
        case 2: { /* calloc */
            if (s->p) break;
            size_t cnt = rd32(&data, &size), sz = rdsize(&data, &size);
            if (!(cnt & 0x80000000u)) cnt &= 0x3ff;
            uint8_t *p = _heap_caps_calloc(cnt, sz, caps, "fuzz", 1);
            if (p) {
                uint64_t want = (uint64_t)cnt * sz;
                s->p = p; s->len = want > FILL_CAP ? FILL_CAP : (size_t)want;
                for (size_t i = 0; i < s->len; i++)
                    if (p[i]) { fprintf(stderr, "calloc not zeroed\n"); abort(); }
                s->tag = tag++ | 1; fill(s);
            }
            break;
        }
        case 3: case 4: { /* realloc (also realloc(NULL)) */
            size_t sz = rdsize(&data, &size);
            check(s);
            uint8_t *p = _heap_caps_realloc(s->p, sz, caps, "fuzz", 1);
            if (p) {
                size_t keep = s->len < sz ? s->len : sz;
                if (keep > FILL_CAP) keep = FILL_CAP;
                for (size_t i = 0; s->p && i < keep; i++)
                    if (p[i] != s->tag) { fprintf(stderr, "realloc lost data\n"); abort(); }
                s->p = p; s->len = sz; if (!s->tag) s->tag = tag++ | 1; fill(s);
            } /* NULL: the old block is left untouched */
            break;
        }
        default: /* free */
            if (!s->p) break;
            check(s);
            _heap_caps_free(s->p, "fuzz", 1);
            s->p = NULL; s->len = 0;
            break;
        }
        (void)heap_caps_get_free_size(MALLOC_CAP_8BIT);
    }
    for (int i = 0; i < NSLOTS; i++) check(&slots[i]);
    return 0;
}
