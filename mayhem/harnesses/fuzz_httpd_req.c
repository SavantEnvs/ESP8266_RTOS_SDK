// fuzz_httpd_req: esp_http_server request handling (httpd_parse.c, httpd_uri.c, httpd_txrx.c).
// The fuzz input is the byte stream a client sends on one connection. A single session's
// recv_fn serves it in the chunk sizes the server asks for (as a socket would), then reports a
// receive timeout; send_fn discards the response. httpd_req_new() runs the real request-line/header parser and URI
// dispatch; the registered handlers then do what application handlers do with a request:
// read the query string and its key/values, look up headers, read the body, and send a
// response with extra headers. httpd_req_delete() drains any unread body. All server and
// session state is rebuilt for each input.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <esp_http_server.h>
#include "esp_httpd_priv.h"

static const uint8_t *g_in;
static size_t g_len, g_pos;

static int fuzz_recv(httpd_handle_t h, int fd, char *buf, size_t len, int flags)
{
    (void)h; (void)fd; (void)flags;
    size_t n = g_len - g_pos;
    // Input exhausted: the client stops sending but keeps the connection open, so the socket's
    // receive timeout (recv_wait_timeout) fires. Not "peer closed" (recv() == 0): with that,
    // httpd_req_delete() spins forever whenever Content-Length exceeds the body sent (it only
    // stops on ret < 0), a known hang that would otherwise stall most body-carrying inputs.
    if (n == 0) return HTTPD_SOCK_ERR_TIMEOUT;
    if (n > len) n = len;
    memcpy(buf, g_in + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_send(httpd_handle_t h, int fd, const char *buf, size_t len, int flags)
{
    (void)h; (void)fd; (void)buf; (void)flags;
    return (int)len;
}

// httpd_main.c (the server task, sockets, control queue) is not built. On the device
// httpd_queue_work() posts work, e.g. closing the session after an error response, to the
// server task's control socket; here the connection ends with the input anyway, so it is a no-op.
esp_err_t httpd_queue_work(httpd_handle_t h, httpd_work_fn_t work, void *arg)
{
    (void)h; (void)work; (void)arg;
    return ESP_OK;
}

static esp_err_t handler(httpd_req_t *req)
{
    char buf[128];
    size_t qlen = httpd_req_get_url_query_len(req);
    if (qlen) {
        char *q = malloc(qlen + 1);
        if (q && httpd_req_get_url_query_str(req, q, qlen + 1) == ESP_OK) {
            static const char *keys[] = {"id", "name", "ssid", "password", "a", ""};
            for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
                httpd_query_key_value(q, keys[i], buf, sizeof(buf));
                httpd_query_key_value(q, keys[i], buf, 4);   // truncating path
            }
        }
        free(q);
    }
    static const char *hdrs[] = {"Host", "Content-Type", "Authorization", "Cookie", "Content-Length"};
    for (size_t i = 0; i < sizeof(hdrs) / sizeof(hdrs[0]); i++) {
        size_t hl = httpd_req_get_hdr_value_len(req, hdrs[i]);
        if (hl) {
            char *v = malloc(hl + 1);
            if (v) httpd_req_get_hdr_value_str(req, hdrs[i], v, hl + 1);
            free(v);
            httpd_req_get_hdr_value_str(req, hdrs[i], buf, 8);  // truncating path
        }
    }
    size_t remaining = req->content_len;
    while (remaining > 0) {
        int r = httpd_req_recv(req, buf, remaining < sizeof(buf) ? remaining : sizeof(buf));
        if (r <= 0) break;
        remaining -= (size_t)r;
        if (req->method == HTTP_POST) break;   // leave the rest for httpd_req_delete to purge
    }
    httpd_resp_set_type(req, HTTPD_TYPE_JSON);
    httpd_resp_set_hdr(req, "X-Fuzz", "1");
    httpd_resp_send_chunk(req, "{\"ok\":", 6);
    httpd_resp_send_chunk(req, "1}", 2);
    return httpd_resp_send_chunk(req, NULL, 0);
}

static const char *const g_uris[] = {"/", "/index.html", "/api", "/upload", "/prov-config"};
static const int g_methods[] = {HTTP_GET, HTTP_POST, HTTP_PUT};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct httpd_data hd;
    static struct sock_db sd;
    memset(&hd, 0, sizeof(hd));
    memset(&sd, 0, sizeof(sd));
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 16;
    hd.config = cfg;
    hd.hd_sd = &sd;
    // as httpd_create() (httpd_main.c) allocates them
    hd.hd_calls = calloc(cfg.max_uri_handlers, sizeof(httpd_uri_t *));
    hd.hd_req_aux.resp_hdrs = calloc(cfg.max_resp_headers, sizeof(struct resp_hdr));
    for (size_t i = 0; i < sizeof(g_uris) / sizeof(g_uris[0]); i++)
        for (size_t m = 0; m < sizeof(g_methods) / sizeof(g_methods[0]); m++) {
            httpd_uri_t u = {.uri = g_uris[i], .method = g_methods[m], .handler = handler};
            httpd_register_uri_handler(&hd, &u);
        }

    sd.fd = 3;
    sd.handle = &hd;
    sd.send_fn = fuzz_send;
    sd.recv_fn = fuzz_recv;
    g_in = data; g_len = size; g_pos = 0;

    if (httpd_req_new(&hd, &sd) == ESP_OK)
        httpd_req_delete(&hd);

    httpd_unregister_all_uri_handlers(&hd);
    free(hd.hd_req_aux.resp_hdrs);
    free(hd.hd_calls);
    return 0;
}
