// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "vpn_clock.h"
#include <mbedtls/ssl.h>

// BIO guards stop socket I/O. Also guard TLS itself: a buffered record may
// not invoke the BIO at all, and a blocking operation can outlive the lease.
static inline int vpn_tls_handshake(mbedtls_ssl_context *ssl)
{
    if (!vpn_clock_ready()) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    int rc = mbedtls_ssl_handshake(ssl);
    if (!vpn_clock_ready()) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    if (!rc && mbedtls_ssl_get_verify_result(ssl)) return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    return rc;
}

static inline int vpn_tls_read(mbedtls_ssl_context *ssl, unsigned char *data, size_t len)
{
    if (!vpn_clock_ready()) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    int rc = mbedtls_ssl_read(ssl, data, len);
    return vpn_clock_ready() ? rc : MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
}

static inline int vpn_tls_write(mbedtls_ssl_context *ssl, const unsigned char *data, size_t len)
{
    if (!vpn_clock_ready()) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    return mbedtls_ssl_write(ssl, data, len);
}
