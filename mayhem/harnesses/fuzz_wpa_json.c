/* wpa_supplicant/src/utils/json.c: the JSON parser wpa_supplicant uses for DPP configuration
 * objects. Parse, print the tree, look up the members DPP reads, free. */
#include "utils/includes.h"
#include "utils/common.h"
#include "utils/json.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct json_token *root = json_parse((const char *)data, size);
    if (root) {
        char buf[512];
        json_print_tree(root, buf, sizeof(buf));
        static const char *names[] = {"wi-fi_tech", "discovery", "cred", "ssid", "akm", "pass", "signedConnector"};
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            struct json_token *t = json_get_member(root, names[i]);
            if (t && t->type == JSON_OBJECT) (void)json_get_member(t, "ssid");
        }
        json_free(root);
    }
    return 0;
}
