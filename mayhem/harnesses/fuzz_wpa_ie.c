/* wpa_supplicant/src/common/wpa_common.c: RSN and WPA information-element parsing, applied to
 * IEs from beacons, probe responses, (re)association requests and EAPOL-Key frames of any
 * nearby station/AP. Byte 0 picks the parser; the rest is the IE (element header included,
 * as the callers pass it). */
#include "utils/includes.h"
#include "utils/common.h"
#include "common/defs.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t sel = data[0];
    const u8 *ie = data + 1;
    size_t len = size - 1;
    struct wpa_ie_data d;
    memset(&d, 0, sizeof(d));
    switch (sel % 3) {
    case 0: (void)wpa_parse_wpa_ie_rsn(ie, len, &d); break;
    case 1: (void)wpa_parse_wpa_ie_wpa(ie, len, &d); break;
    default: { size_t a = len ? (sel % (len + 1)) : 0;
               (void)wpa_compare_rsn_ie(sel & 0x80, ie, a, ie + a, len - a); break; }
    }
    if (d.num_pmkid && d.pmkid) {
        volatile u8 x = d.pmkid[d.num_pmkid * 16 - 1];
        (void)x;
    }
    return 0;
}
