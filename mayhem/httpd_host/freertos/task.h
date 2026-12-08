/* Host stand-in (see FreeRTOS.h): the single-threaded harness is "the httpd task". */
#pragma once
#include "FreeRTOS.h"
static inline int xTaskCreate(void (*fn)(void *), const char *name, uint32_t stack, void *arg, int prio,
                              TaskHandle_t *out) { (void)fn; (void)name; (void)stack; (void)arg; (void)prio; (void)out; return 0; }
static inline void vTaskDelete(TaskHandle_t t) { (void)t; }
static inline void vTaskDelay(TickType_t t) { (void)t; }
static inline TaskHandle_t xTaskGetCurrentTaskHandle(void) { return (TaskHandle_t)0; }
