/* Host stand-ins for the OS hooks wpa_supplicant's port layer (port/os_xtensa.c) provides on the
 * chip. Only the environment is mocked; no parser code is replaced. */
#include <string.h>
#include <sys/time.h>
#include "utils/includes.h"
#include "utils/common.h"

int os_get_time(struct os_time *t) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    t->sec = tv.tv_sec; t->usec = tv.tv_usec;
    return 0;
}
int os_get_random(unsigned char *buf, size_t len) { memset(buf, 0x5a, len); return 0; }
unsigned long os_random(void) { return 0x5a5a5a5a; }
