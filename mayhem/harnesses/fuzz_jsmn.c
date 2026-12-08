/* components/jsmn: the JSON tokenizer the SDK ships for application/cloud JSON. Parses once
 * with NULL tokens (count only), then into a token array, then walks the tokens. */
#include <stdint.h>
#include <string.h>
#include "jsmn.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    jsmn_parser p;
    jsmntok_t tok[128];
    jsmn_init(&p);
    (void)jsmn_parse(&p, (const char *)data, size, NULL, 0);
    jsmn_init(&p);
    int r = jsmn_parse(&p, (const char *)data, size, tok, sizeof(tok) / sizeof(tok[0]));
    volatile unsigned sum = 0;
    for (int i = 0; i < r; i++) {
        if (tok[i].start >= 0 && tok[i].end >= tok[i].start && (size_t)tok[i].end <= size && tok[i].end > tok[i].start)
            sum += data[tok[i].start] + data[tok[i].end - 1] + tok[i].size + tok[i].type;
    }
    return 0;
}
