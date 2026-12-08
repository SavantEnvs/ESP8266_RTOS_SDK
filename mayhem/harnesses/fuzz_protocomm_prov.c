// fuzz_protocomm_prov: the Wi-Fi provisioning request path a phone app (or anyone in range of
// the softAP / on the HTTP transport) talks to: protocomm dispatch (protocomm.c), the security0
// session endpoint (security0.c, protobuf SessionData) and the wifi_config endpoint
// (wifi_config.c, protobuf WiFiConfigPayload: get-status / set-config / apply-config), all
// over protobuf-c's unpacker. Endpoints are registered as wifi_provisioning's manager does.
// The input is a sequence of requests on one session, each [endpoint byte][len lo][len hi]
// [payload]: endpoint byte % 3 picks "prov-session", "prov-config" or "proto-ver" (the
// version endpoint). The protocomm instance is created and deleted per input.
//
// Built with -DPROV_SEC1 this is fuzz_protocomm_sec1: the same requests, with the session
// endpoint secured by security1 (security1.c: Curve25519 ECDH + proof-of-possession SHA-256 +
// AES-256-CTR, over the SDK's real mbedtls) as wifi_provisioning does with
// WIFI_PROV_SECURITY_1, and PoP "abcd1234". Its randomness (esp_fill_random, which mbedtls'
// hardware entropy poll reads) is a fixed byte stream restarted per input, so a run depends only
// on its input.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <protocomm.h>
#ifdef PROV_SEC1
#include <protocomm_security1.h>
#define PROV_SEC protocomm_security1
static const protocomm_security_pop_t g_pop = {(const uint8_t *)"abcd1234", 8};
#define PROV_POP (&g_pop)
#define PROV_VER "{\"prov\":{\"ver\":\"v1.1\",\"cap\":[]}}"
static uint32_t g_rng;
void esp_fill_random(void *buf, size_t len)
{
    uint8_t *b = buf;
    for (size_t i = 0; i < len; i++) {
        g_rng = g_rng * 1103515245u + 12345u;
        b[i] = (uint8_t)(g_rng >> 16);
    }
}
uint32_t esp_random(void)
{
    uint32_t r;
    esp_fill_random(&r, sizeof(r));
    return r;
}
#else
#include <protocomm_security0.h>
#define PROV_SEC protocomm_security0
#define PROV_POP NULL
#define PROV_VER "{\"prov\":{\"ver\":\"v1.1\",\"cap\":[\"no_sec\"]}}"
#endif
#include <wifi_provisioning/wifi_config.h>

static wifi_prov_config_set_data_t g_set;

static esp_err_t get_status(wifi_prov_config_get_data_t *resp, wifi_prov_ctx_t **ctx)
{
    (void)ctx;
    memset(resp, 0, sizeof(*resp));
    resp->wifi_state = WIFI_PROV_STA_CONNECTED;
    strcpy(resp->conn_info.ip_addr, "192.168.4.2");
    memcpy(resp->conn_info.bssid, "\x01\x02\x03\x04\x05\x06", 6);
    memcpy(resp->conn_info.ssid, g_set.ssid, sizeof(g_set.ssid));
    resp->conn_info.ssid[32] = 0;
    resp->conn_info.channel = g_set.channel;
    return ESP_OK;
}

static esp_err_t set_config(const wifi_prov_config_set_data_t *req, wifi_prov_ctx_t **ctx)
{
    (void)ctx;
    memcpy(&g_set, req, sizeof(g_set));
    return ESP_OK;
}

static esp_err_t apply_config(wifi_prov_ctx_t **ctx)
{
    (void)ctx;
    return ESP_OK;
}

static const char *const g_eps[] = {"prov-session", "prov-config", "proto-ver"};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    memset(&g_set, 0, sizeof(g_set));
#ifdef PROV_SEC1
    g_rng = 1;
#endif
    protocomm_t *pc = protocomm_new();
    if (!pc) return 0;
    wifi_prov_config_handlers_t handlers = {get_status, set_config, apply_config, NULL};
    protocomm_set_version(pc, "proto-ver", PROV_VER);
    protocomm_set_security(pc, "prov-session", &PROV_SEC, PROV_POP);
    protocomm_add_endpoint(pc, "prov-config", wifi_prov_config_data_handler, &handlers);

    const uint32_t session = 1;
    if (PROV_SEC.new_transport_session)
        PROV_SEC.new_transport_session(session);

    size_t pos = 0;
    while (pos + 3 <= size) {
        const char *ep = g_eps[data[pos] % 3];
        size_t len = (size_t)data[pos + 1] | (size_t)data[pos + 2] << 8;
        pos += 3;
        if (len > size - pos) len = size - pos;
        // the transports hand protocomm a heap copy of exactly the received bytes
        uint8_t *in = malloc(len ? len : 1);
        memcpy(in, data + pos, len);
        pos += len;
        uint8_t *out = NULL;
        ssize_t outlen = 0;
        protocomm_req_handle(pc, ep, session, in, (ssize_t)len, &out, &outlen);
        free(out);
        free(in);
    }
    if (PROV_SEC.close_transport_session)
        PROV_SEC.close_transport_session(session);
    protocomm_delete(pc);
    return 0;
}
