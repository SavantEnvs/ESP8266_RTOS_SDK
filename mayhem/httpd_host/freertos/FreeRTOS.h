/* Host stand-in for the fuzz_httpd_req harness: esp_http_server only needs FreeRTOS types and
 * tick macros for its osal.h thread wrappers (never called on the request-parsing path). */
#pragma once
#include <stdint.h>
#include <stddef.h>
/* the real FreeRTOS.h pulls these in through its port headers, and the httpd sources rely on it */
#include <stdbool.h>
#include <stdlib.h>
#include <errno.h>
typedef void *TaskHandle_t;
typedef uint32_t TickType_t;
#define pdPASS 1
#define tskIDLE_PRIORITY 0
#define portTICK_RATE_MS 1
#define portMAX_DELAY 0xffffffffu
