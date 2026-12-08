/* Host stand-in: freemodbus port.h includes FreeRTOS only for tick macros. */
#pragma once
#define pdMS_TO_TICKS(ms) (ms)
