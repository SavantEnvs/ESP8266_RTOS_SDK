/* wpa_supplicant/src/tls/x509v3.c + asn1.c: DER X.509 parsing used by the internal TLS client
 * (WPA2-Enterprise server certificates). Parse, render subject/issuer, free.
 *
 * AFL file-input target (argv[1] = the certificate), built with afl-clang-fast: asn1_get_next()
 * reads the length octet past a 0/1-byte buffer, which stops libFuzzer on its first (empty) input;
 * AFL keeps fuzzing past that crash. */
#include "utils/includes.h"
#include "utils/common.h"
#include "tls/x509v3.h"

static void parse_one(const u8 *data, size_t size) {
    struct x509_certificate *cert = x509_certificate_parse(data, size);
    if (cert) {
        char buf[256];
        x509_name_string(&cert->subject, buf, sizeof(buf));
        x509_name_string(&cert->issuer, buf, sizeof(buf));
        x509_certificate_free(cert);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <der-file>\n", argv[0]); return 2; }
    static u8 buf[1 << 16];
#ifdef __AFL_LOOP
    /* AFL++ persistent mode: afl-fuzz rewrites the @@ file between iterations, so each pass
     * re-reads it; nothing else is kept across passes (parse_one frees what it parses). Run
     * outside afl-fuzz, the loop body executes once. */
    while (__AFL_LOOP(10000))
#endif
    {
        FILE *f = fopen(argv[1], "rb");
        if (!f) { perror(argv[1]); return 2; }
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        /* exact-size heap copy (malloc(0) for an empty file) so ASan reports the first read
         * past the certificate, including the identifier octet of an empty one */
        u8 *copy = malloc(n);
        if (!copy && n) return 2;
        if (n) memcpy(copy, buf, n);
        parse_one(copy, n);
        free(copy);
    }
    return 0;
}
