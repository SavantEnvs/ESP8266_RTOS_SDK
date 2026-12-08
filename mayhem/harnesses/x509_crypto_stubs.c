/* Link-only stand-ins for the crypto backend x509v3.c references from
 * x509_certificate_check_signature() (chain validation, which the parse harness never calls).
 * They fail closed: no key, no digest. */
#include "utils/includes.h"
#include "utils/common.h"
#include "crypto/crypto.h"

int md5_vector(size_t n, const u8 *a[], const size_t *l, u8 *m) { (void)n; (void)a; (void)l; (void)m; return -1; }
int sha1_vector(size_t n, const u8 *a[], const size_t *l, u8 *m) { (void)n; (void)a; (void)l; (void)m; return -1; }
int sha256_vector(size_t n, const u8 *a[], const size_t *l, u8 *m) { (void)n; (void)a; (void)l; (void)m; return -1; }
struct crypto_public_key *crypto_public_key_import(const u8 *k, size_t len) { (void)k; (void)len; return NULL; }
void crypto_public_key_free(struct crypto_public_key *k) { (void)k; }
int crypto_public_key_decrypt_pkcs1(struct crypto_public_key *k, const u8 *c, size_t cl, u8 *p, size_t *pl) {
    (void)k; (void)c; (void)cl; (void)p; (void)pl; return -1;
}
