// SPDX-License-Identifier: Apache-2.0
#include <assert.h>
#include <string.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#ifndef MBEDTLS_HAVE_TIME_DATE
#error Test requires mbedTLS certificate date enforcement
#endif

static void check(mbedtls_x509_crt *ca, const char *file, const char *name, uint32_t expected)
{
    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    assert(mbedtls_x509_crt_parse_file(&chain, file) == 0);
    uint32_t flags = 0;
    int rc = mbedtls_x509_crt_verify(&chain, ca, NULL, name, &flags, NULL, NULL);
    assert(rc == (expected ? MBEDTLS_ERR_X509_CERT_VERIFY_FAILED : 0));
    assert(flags == expected);
    mbedtls_x509_crt_free(&chain);
}

int main(void)
{
    assert(psa_crypto_init() == PSA_SUCCESS);
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    assert(mbedtls_x509_crt_parse_file(&ca, "ca.der") == 0);
    check(&ca, "valid.der", "coord.test", 0);
    check(&ca, "valid.der", "relay.test", 0);
    check(&ca, "expired.der", "coord.test", MBEDTLS_X509_BADCERT_EXPIRED);
    check(&ca, "future.der", "relay.test", MBEDTLS_X509_BADCERT_FUTURE);
    check(&ca, "valid.der", "other.test", MBEDTLS_X509_BADCERT_CN_MISMATCH);
    check(&ca, "foreign.der", "coord.test", MBEDTLS_X509_BADCERT_NOT_TRUSTED);
    mbedtls_x509_crt_free(&ca);
}
