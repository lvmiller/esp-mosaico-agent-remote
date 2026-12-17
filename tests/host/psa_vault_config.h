// SPDX-License-Identifier: Apache-2.0
#pragma once

// Limit the IDF fork to portable crypto. Its unrelated RSA/ECC ports need SoC headers.
#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define PSA_WANT_ALG_GCM 1
#define PSA_WANT_ALG_SHA_1 1 // WebSocket upgrade proof (RFC 6455), never key verification
#define PSA_WANT_ALG_SHA_256 1
#define PSA_WANT_ALG_HMAC 1
#define PSA_WANT_ALG_PBKDF2_HMAC 1
#define PSA_WANT_KEY_TYPE_AES 1
#define PSA_WANT_KEY_TYPE_HMAC 1
#define PSA_WANT_KEY_TYPE_PASSWORD 1
