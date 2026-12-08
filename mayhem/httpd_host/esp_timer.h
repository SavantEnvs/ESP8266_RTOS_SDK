/* Host stand-in: httpd_sess.c uses esp_timer_get_time() only for its LRU counter. */
#pragma once
#include <stdint.h>
static inline int64_t esp_timer_get_time(void) { return 0; }
