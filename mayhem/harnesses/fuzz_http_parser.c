/* components/http_parser: the HTTP/1.x parser behind esp_http_server and esp_http_client.
 * The input goes through a request, a response and an auto-detecting (HTTP_BOTH) parser,
 * delivered in two chunks so the parser's resumption across buffers is exercised, then
 * through http_parser_parse_url (as a URL and as a CONNECT host:port). */
#include <stdint.h>
#include <string.h>
#include "http_parser.h"

static size_t total;
static int on_data(http_parser *p, const char *at, size_t len) {
    (void)p;
    if (len) total += (unsigned char)at[0] + (unsigned char)at[len - 1];
    return 0;
}
static int on_cb(http_parser *p) { (void)p; return 0; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const enum http_parser_type types[] = {HTTP_REQUEST, HTTP_RESPONSE, HTTP_BOTH};
    http_parser_settings st;
    memset(&st, 0, sizeof(st));
    st.on_message_begin = on_cb; st.on_headers_complete = on_cb; st.on_message_complete = on_cb;
    st.on_chunk_header = on_cb; st.on_chunk_complete = on_cb;
    st.on_url = on_data; st.on_status = on_data; st.on_header_field = on_data;
    st.on_header_value = on_data; st.on_body = on_data;
    size_t split = size ? data[0] % (size + 1) : 0;
    for (int i = 0; i < 3; i++) {
        http_parser p;
        http_parser_init(&p, types[i]);
        size_t n = http_parser_execute(&p, &st, (const char *)data, split);
        if (n == split && HTTP_PARSER_ERRNO(&p) == HPE_OK)
            http_parser_execute(&p, &st, (const char *)data + split, size - split);
        (void)http_should_keep_alive(&p);
        (void)http_errno_name(HTTP_PARSER_ERRNO(&p));
        http_parser_execute(&p, &st, NULL, 0); /* EOF */
    }
    struct http_parser_url u;
    http_parser_url_init(&u);
    http_parser_parse_url((const char *)data, size, 0, &u);
    http_parser_parse_url((const char *)data, size, 1, &u);
    return 0;
}
