/* wpa_supplicant/src/wps/wps_attr_parse.c: the WPS attribute TLV parser that reads WPS IEs from
 * beacons/probe responses and EAP-WSC messages (M1..M8) from the peer. */
#include "utils/includes.h"
#include "utils/common.h"
#include "utils/wpabuf.h"
#include "wps/wps_attr_parse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct wpabuf *buf = wpabuf_alloc_copy(data, size);
    if (!buf) return 0;
    struct wps_parse_attr attr;
    (void)wps_parse_msg(buf, &attr);
    wpabuf_free(buf);
    return 0;
}
