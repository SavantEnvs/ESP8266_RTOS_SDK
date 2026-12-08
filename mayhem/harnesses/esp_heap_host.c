/* Host stand-in for the chip allocator: wpa_supplicant's os.h/esp_libc.h route malloc() to
 * heap_caps_*; on the host they go to libc so ASan tracks every buffer the parsers allocate. */
#include <stdlib.h>
#include <stdint.h>
void *_heap_caps_malloc(size_t s, uint32_t c, const char *f, size_t l) { (void)c; (void)f; (void)l; return malloc(s); }
void *_heap_caps_zalloc(size_t s, uint32_t c, const char *f, size_t l) { (void)c; (void)f; (void)l; return calloc(1, s); }
void *_heap_caps_calloc(size_t n, size_t s, uint32_t c, const char *f, size_t l) { (void)c; (void)f; (void)l; return calloc(n, s); }
void *_heap_caps_realloc(void *p, size_t s, uint32_t c, const char *f, size_t l) { (void)c; (void)f; (void)l; return realloc(p, s); }
void _heap_caps_free(void *p, const char *f, size_t l) { (void)f; (void)l; free(p); }
