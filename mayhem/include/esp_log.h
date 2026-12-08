/* Host-build stand-in: logging compiled out (the heap sets ESP_LOG_NONE anyway). */
#pragma once
#define ESP_LOG_NONE 0
#define ESP_EARLY_LOGE(tag, ...) ((void)(tag))
#define ESP_EARLY_LOGW(tag, ...) ((void)(tag))
#define ESP_EARLY_LOGI(tag, ...) ((void)(tag))
#define ESP_EARLY_LOGD(tag, ...) ((void)(tag))
#define ESP_EARLY_LOGV(tag, ...) ((void)(tag))
#define ESP_LOGE(tag, ...) ((void)(tag))
#define ESP_LOGW(tag, ...) ((void)(tag))
#define ESP_LOGI(tag, ...) ((void)(tag))
#define ESP_LOGD(tag, ...) ((void)(tag))
#define ESP_LOGV(tag, ...) ((void)(tag))
#define ESP_LOG_ERROR 1
#define ESP_LOG_WARN 2
#define ESP_LOG_INFO 3
#define ESP_LOG_DEBUG 4
#define ESP_LOG_VERBOSE 5
#define ESP_LOG_BUFFER_HEX_LEVEL(tag, buf, len, level) ((void)(tag), (void)(buf), (void)(len))
