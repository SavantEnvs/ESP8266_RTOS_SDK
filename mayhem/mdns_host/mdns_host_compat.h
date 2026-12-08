/* Event-loop types mdns.c now uses that upstream test_afl_fuzz_host/esp32_mock.h predates
 * (the harness defines ESP_EVENT_H_ to keep the real esp_event.h out). */
#pragma once
#include <stdint.h>
typedef const char *esp_event_base_t;
#define ESP_EVENT_ANY_ID -1
