/* Link-only stand-ins for the key-derivation/MIC primitives wpa_common.c references from
 * wpa_eapol_key_mic()/wpa_pmk_to_ptk()/rsn_pmkid() (never called by the IE-parsing harness).
 * They fail closed. */
#include "utils/includes.h"
#include "utils/common.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/md5.h"

int hmac_sha1_vector(const uint8_t *k, size_t kl, size_t n, const uint8_t *a[], const size_t *l, uint8_t *m) {
    (void)k; (void)kl; (void)n; (void)a; (void)l; (void)m; return -1; }
int hmac_sha1(const uint8_t *k, size_t kl, const uint8_t *d, size_t dl, uint8_t *m) {
    (void)k; (void)kl; (void)d; (void)dl; (void)m; return -1; }
int hmac_md5(const uint8_t *k, size_t kl, const uint8_t *d, size_t dl, uint8_t *m) {
    (void)k; (void)kl; (void)d; (void)dl; (void)m; return -1; }
int sha1_prf(const uint8_t *k, size_t kl, const char *lb, const uint8_t *d, size_t dl, uint8_t *b, size_t bl) {
    (void)k; (void)kl; (void)lb; (void)d; (void)dl; memset(b, 0, bl); return -1; }
int sha256_prf(const u8 *k, size_t kl, const char *lb, const u8 *d, size_t dl, u8 *b, size_t bl) {
    (void)k; (void)kl; (void)lb; (void)d; (void)dl; memset(b, 0, bl); return -1; }
