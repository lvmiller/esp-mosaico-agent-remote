// SPDX-License-Identifier: Apache-2.0
#include "vault_kdf.h"

#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#include "sha/sha_core.h"
#if !CONFIG_IDF_TARGET_ESP32S31 || !CONFIG_MBEDTLS_HARDWARE_SHA || !SOC_SHA_SUPPORT_RESUME
#error Vault v1 acceleration requires the S31 resumable SHA engine
#endif

// IDF transfers aligned words in digest byte order. Reading the state also
// waits for completion, so the result may overwrite the input block.
static void compress_block(uint32_t out[8], uint32_t *state, const uint32_t block[16])
{
    if (state) esp_sha_write_digest_state(SHA2_256, state);
    esp_sha_block(SHA2_256, block, state == NULL);
    esp_sha_read_digest_state(SHA2_256, out);
}
#else
#include "vault_sha_host.h"
#endif

#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include <string.h>

// PBKDF2-HMAC-SHA256, one 32-byte output block. Cost and salt size are
// fixed by the existing v1 format, never by a stored value or a USB request.
enum { ROUNDS = 600000, BATCH = 128 };

typedef struct {
    uint32_t inner[8], outer[8];
    uint32_t block[16];
    uint32_t result[8];
} derivation_t;

// SHA-256 has already consumed the 64-byte HMAC pad. The only remaining
// message lengths are 20 (salt || BE32(1)) and 32 (a SHA-256 digest).
static void pad_tail(uint8_t *block, unsigned used)
{
    unsigned bits = (64 + used) * 8;
    block[used] = 0x80;
    memset(block + used + 1, 0, 61 - used);
    block[62] = (uint8_t)(bits >> 8);
    block[63] = (uint8_t)bits;
}

static void first_round(derivation_t *d, const uint8_t salt[16])
{
    // RFC 2104: the two keyed prefix states are secrets, local to this call.
    for (unsigned i = 0; i < 16; ++i) d->block[i] ^= 0x36363636U;
    compress_block(d->inner, NULL, d->block);
    for (unsigned i = 0; i < 16; ++i) d->block[i] ^= 0x36363636U ^ 0x5c5c5c5cU;
    compress_block(d->outer, NULL, d->block);

    uint8_t *bytes = (uint8_t *)d->block;
    memcpy(bytes, salt, 16);
    memcpy(bytes + 16, "\0\0\0\1", 4);
    pad_tail(bytes, 20);
    compress_block(d->block, d->inner, d->block);
    pad_tail(bytes, 32);
    compress_block(d->block, d->outer, d->block);
    memcpy(d->result, d->block, sizeof(d->result));
}

bool vault_derive_v1(const uint8_t *pass, size_t length, const uint8_t salt[16], uint8_t key[32])
{
    derivation_t d = {0};
    // Normalize a long HMAC key through PSA before acquiring the shared lock.
    if (length > sizeof(d.block)) {
        // With PSA exclusive buffers the S31 driver reads full input blocks
        // as uint32_t words, but the vault accepts arbitrary byte alignment.
        uint32_t aligned[32];
        if (length > sizeof(aligned)) return false;
        const bool copy = (uintptr_t)pass % _Alignof(uint32_t) != 0;
        if (copy) memcpy(aligned, pass, length);
        size_t n;
        psa_status_t rc = psa_hash_compute(PSA_ALG_SHA_256, copy ? (const uint8_t *)aligned : pass,
                                           length, (uint8_t *)d.block, 32, &n);
        if (copy) mbedtls_platform_zeroize(aligned, sizeof(aligned));
        if (rc != PSA_SUCCESS || n != 32) {
            mbedtls_platform_zeroize(&d, sizeof(d));
            return false;
        }
    } else {
        memcpy(d.block, pass, length);
    }

    for (unsigned done = 0; done < ROUNDS;) {
        unsigned end = done + BATCH < ROUNDS ? done + BATCH : ROUNDS;
#ifdef ESP_PLATFORM
        // SHA and AES share this lock. Never hold it across the full derivation.
        esp_sha_acquire_hardware();
        esp_sha_set_mode(SHA2_256);
#endif
        if (!done) {
            first_round(&d, salt);
            ++done;
        }
        // RFC 8018: U_i = HMAC(P, U_{i-1}). Only the first 32 bytes change;
        // the same padded tail serves both the inner and outer hashes.
        for (; done < end; ++done) {
            compress_block(d.block, d.inner, d.block);
            compress_block(d.block, d.outer, d.block);
            for (unsigned j = 0; j < 8; ++j) d.result[j] ^= d.block[j];
        }
#ifdef ESP_PLATFORM
        // Replace both the message and digest registers with nonsecret data.
        static const uint32_t zeros[16] = {0};
        uint32_t discard[8];
        compress_block(discard, NULL, zeros);
        esp_sha_release_hardware();
#endif
    }
    memcpy(key, d.result, sizeof(d.result));
    mbedtls_platform_zeroize(&d, sizeof(d));
    return true;
}
