// fuzz_ws: the websocket client transport (components/tcp_transport/transport_ws.c), which
// esp_websocket_client and esp_http_client use for ws:// URLs. Everything it reads comes from
// the server: the HTTP/1.1 101 upgrade response (header scan, Sec-WebSocket-Accept check) and
// then frames (opcode, 7/16/64-bit length, mask, payload). The fuzz input is that byte stream:
// the ws transport is layered on a fake parent transport whose read serves it (in the chunk
// sizes asked for) and whose write discards. esp_transport_connect() runs the handshake; on
// success the harness reads frames with esp_transport_read() into a small buffer (so long
// payloads take the "bytes_remaining" continuation path) until the input runs out.
//
// The client key comes from getrandom(); the harness provides getrandom() returning a fixed
// key (all zero bytes) so the expected Sec-WebSocket-Accept is a constant the seeds can carry
// (base64(SHA1(base64(16 zero bytes) + GUID)) = "ICX+Yqv66kxgM0FcWaLWlFLwTAI=").
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "esp_transport.h"
#include "esp_transport_ws.h"

static const uint8_t *g_in;
static size_t g_len, g_pos;
static int g_handshake;   // 1 while esp_transport_connect() is reading the upgrade response

ssize_t getrandom(void *buf, size_t len, unsigned int flags)
{
    (void)flags;
    memset(buf, 0, len);
    return (ssize_t)len;
}

static int p_connect(esp_transport_handle_t t, const char *host, int port, int tmo)
{
    (void)t; (void)host; (void)port; (void)tmo;
    return 0;
}

static int p_read(esp_transport_handle_t t, char *buf, int len, int tmo)
{
    (void)t; (void)tmo;
    size_t n = g_len - g_pos;
    if (n == 0 || len <= 0) return -1;     // no more data: read timeout/closed
    if (n > (size_t)len) n = (size_t)len;
    if (g_handshake) {
        // The server sends the 101 response before any frame, so a socket read during the
        // handshake ends at the header terminator (ws_connect() drops anything read past it).
        const uint8_t *e = memmem(g_in + g_pos, n, "\r\n\r\n", 4);
        if (e) n = (size_t)(e - (g_in + g_pos)) + 4;
    }
    memcpy(buf, g_in + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int p_write(esp_transport_handle_t t, const char *buf, int len, int tmo)
{
    (void)t; (void)buf; (void)tmo;
    return len;
}

static int p_poll_read(esp_transport_handle_t t, int tmo)
{
    (void)t; (void)tmo;
    return g_pos < g_len ? 1 : 0;
}

static int p_poll_write(esp_transport_handle_t t, int tmo)
{
    (void)t; (void)tmo;
    return 1;
}

static int p_close(esp_transport_handle_t t)
{
    (void)t;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    g_in = data; g_len = size; g_pos = 0;
    esp_transport_handle_t parent = esp_transport_init();
    esp_transport_set_func(parent, p_connect, p_read, p_write, p_close, p_poll_read, p_poll_write, NULL);
    esp_transport_handle_t ws = esp_transport_ws_init(parent);
    esp_transport_ws_set_path(ws, "/ws");
    g_handshake = 1;
    int rc = esp_transport_connect(ws, "example.com", 80, 1000);
    g_handshake = 0;
    if (rc == 0) {
        char buf[64];
        for (int i = 0; i < 4096 && g_pos < g_len; i++) {
            if (esp_transport_read(ws, buf, sizeof(buf), 1000) < 0) break;
        }
    }
    esp_transport_close(ws);
    esp_transport_destroy(ws);
    esp_transport_destroy(parent);
    return 0;
}
