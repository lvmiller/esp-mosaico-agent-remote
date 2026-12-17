// SPDX-License-Identifier: Apache-2.0
#pragma once

// Host tests use the pinned TF-PSA software compressor in place of the S31
// peripheral. The caller supplies complete blocks, including final padding.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <mbedtls/private/sha256.h>
#include <arpa/inet.h>
#include <stdlib.h>

static void compress_block(uint32_t out[8], uint32_t *state, const uint32_t block[16])
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    if (mbedtls_sha256_starts(&ctx, 0)) abort();
    if (state) {
        for (unsigned i = 0; i < 8; ++i) ctx.state[i] = ntohl(state[i]);
    }
    if (mbedtls_sha256_update(&ctx, (const uint8_t *)block, 64)) abort();
    for (unsigned i = 0; i < 8; ++i) out[i] = htonl(ctx.state[i]);
    mbedtls_sha256_free(&ctx);
}
