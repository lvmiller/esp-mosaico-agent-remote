// SPDX-License-Identifier: Apache-2.0
#include "ram_test.h"
#include "app_ssh.h"
#include "app_vault.h"
#include "vault_kdf.h"

#include <psa/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// Python hashlib.pbkdf2_hmac("sha256", password[:n], salt, 600000, 32).
// A round-trip alone would accept a different KDF that breaks existing vaults.
static bool compatible_kdf(void)
{
    static const struct {
        size_t length;
        uint8_t expected[32];
    } vectors[] = {
        {12,  {0xe1, 0x73, 0x13, 0x39, 0xa9, 0xc4, 0x54, 0x92, 0x0f, 0x7b, 0xe4, 0x75, 0xbf, 0x2b, 0xcc, 0x9d,
               0x69, 0x6f, 0xa2, 0x2d, 0x94, 0xf5, 0xd9, 0xfe, 0x5e, 0x6f, 0x66, 0x48, 0x14, 0xb2, 0xe2, 0xb3}},
        {64,  {0x7d, 0x10, 0x5a, 0x84, 0xc6, 0xae, 0xd3, 0xf1, 0x4a, 0x69, 0x2c, 0x40, 0x9f, 0x3d, 0xa5, 0x88,
               0xe2, 0xf7, 0x84, 0x34, 0xaf, 0xcb, 0x0d, 0xdd, 0xef, 0x9a, 0x47, 0x80, 0x53, 0x81, 0x71, 0x4d}},
        {65,  {0x01, 0xd0, 0x9c, 0xce, 0x14, 0xad, 0x2a, 0xe8, 0xa2, 0x92, 0x1f, 0xaf, 0x26, 0xef, 0x30, 0x8d,
               0xa5, 0x12, 0xa7, 0x0a, 0x85, 0x98, 0x90, 0x59, 0xbc, 0x99, 0x21, 0x9a, 0x01, 0xf4, 0x14, 0x7f}},
        {128, {0x24, 0x8d, 0x24, 0x77, 0x00, 0xae, 0xb6, 0xa2, 0x46, 0xa2, 0x0f, 0xcb, 0x6b, 0xe9, 0x9a, 0x2d,
               0x12, 0x9d, 0x4e, 0x37, 0xb9, 0x54, 0x6e, 0xde, 0x95, 0x3a, 0x80, 0xa2, 0x73, 0x73, 0x7d, 0x1b}},
    };
    _Alignas(uint32_t) uint8_t input[129];
    uint8_t salt[16], actual[32];
    for (unsigned i = 0; i < sizeof(salt); ++i) salt[i] = 0xf0 + i;
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        // Exercise both direct and unaligned long-password normalization.
        uint8_t *password = input + (vectors[i].length == 128);
        for (unsigned j = 0; j < vectors[i].length; ++j) password[j] = j ^ 0xa5;
        password[3] = 0;
        if (!vault_derive_v1(password, vectors[i].length, salt, actual) ||
                memcmp(actual, vectors[i].expected, sizeof(actual))) return false;
    }
    return true;
}

// app_vault_store_t has no context argument. Only the test worker accesses this store.
static struct {
    void *data;
    size_t size;
} blocks[APP_VAULT_CURRENT + 1];

static app_vault_result_t load(app_vault_block_t id, void *out, size_t size)
{
    if (!blocks[id].data) return APP_VAULT_MISSING;
    if (blocks[id].size != size) return APP_VAULT_AUTH;
    memcpy(out, blocks[id].data, size);
    return APP_VAULT_OK;
}

static app_vault_result_t save(app_vault_block_t id, const void *data, size_t size)
{
    if (!blocks[id].data) {
        blocks[id].data = malloc(size);
        if (!blocks[id].data) return APP_VAULT_FULL;
        blocks[id].size = size;
    }
    if (blocks[id].size != size) return APP_VAULT_IO;
    memcpy(blocks[id].data, data, size);
    return APP_VAULT_OK;
}

static uint32_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)ts.tv_sec * 1000000U + (uint32_t)ts.tv_nsec / 1000U;
}

typedef struct {
    app_vault_host_t host;
    uint8_t digest[32];
    bool imported;
} identity_t;

static void reimport(void *context, const app_vault_host_t *host, const char *key)
{
    identity_t *expected = context;
    if (memcmp(host, &expected->host, sizeof(*host)) ||
            psa_hash_compare(PSA_ALG_SHA_256, (const uint8_t *)key, strlen(key),
                             expected->digest, sizeof(expected->digest)) != PSA_SUCCESS) return;
    // This imports the private key. Only app_ssh_connect_step would open a socket.
    app_ssh_client_t *client = app_ssh_start(host->address, host->port, host->user, host->pin, key, 5000);
    expected->imported = client != NULL;
    app_ssh_free(client);
}

const char *ram_test_run(ram_result_t *result)
{
    *result = (ram_result_t){0};
    const app_vault_store_t store = {.load = load, .save = save};
    app_vault_t *vault = NULL;
    app_ssh_keypair_t pair = {0};
    identity_t identities[2] = {
        {.host = {.address = "127.0.0.1", .port = 1, .user = "test_a", .pin = {1}}},
        {.host = {.address = "127.0.0.1", .port = 2, .user = "test_b", .pin = {2}}},
    };
    char secret[32], scratch[sizeof(secret)];
    const char *failure = "crypto_init";
    if (psa_crypto_init() != PSA_SUCCESS) goto done;
    failure = "v1_compatibility";
    if (!compatible_kdf()) goto done;
    failure = "random";
    if (psa_generate_random((uint8_t *)secret, sizeof(secret)) != PSA_SUCCESS) goto done;

    // app_vault_open consumes and wipes its password, including on failure.
    failure = "create";
    memcpy(scratch, secret, sizeof(secret));
    uint32_t start = now_us();
    app_vault_result_t rc = app_vault_open(&vault, store, true, scratch, sizeof(scratch));
    result->create_us = now_us() - start;
    if (rc != APP_VAULT_OK) goto done;
    for (unsigned i = 0; i < 2; ++i) {
        identity_t *id = &identities[i];
        failure = "generate";
        start = now_us();
        if (!app_ssh_generate(&pair)) goto done;
        result->generate_us += now_us() - start;
        if (i && !strcmp(pair.public_key, identities[0].host.public_key)) goto done;
        memcpy(id->host.public_key, pair.public_key, sizeof(id->host.public_key));
        size_t n;
        failure = "fingerprint";
        if (psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)pair.private_key, strlen(pair.private_key),
                             id->digest, sizeof(id->digest), &n) != PSA_SUCCESS || n != sizeof(id->digest) ||
                (i && !memcmp(id->digest, identities[0].digest, n))) goto done;
        failure = "store";
        if (app_vault_put(vault, i, &id->host, pair.private_key) != APP_VAULT_OK) goto done;
        app_ssh_clear_keypair(&pair);
    }
    app_vault_close(&vault);

    failure = "wrong_password";
    memcpy(scratch, secret, sizeof(secret));
    scratch[0] ^= 1;
    start = now_us();
    rc = app_vault_open(&vault, store, false, scratch, sizeof(scratch));
    result->reject_us = now_us() - start;
    result->wrong_rejected = rc == APP_VAULT_AUTH && !vault;
    if (!result->wrong_rejected) goto done;

    failure = "unlock";
    start = now_us();
    rc = app_vault_open(&vault, store, false, secret, sizeof(secret));
    result->unlock_us = now_us() - start;
    if (rc != APP_VAULT_OK) goto done;
    failure = "reimport";
    start = now_us();
    for (unsigned i = 0; i < 2; ++i) {
        if (app_vault_read(vault, i, reimport, &identities[i]) != APP_VAULT_OK || !identities[i].imported) goto done;
        result->imported++;
    }
    result->import_us = now_us() - start;
    failure = NULL;
done:
    for (size_t i = 0; i < sizeof(secret); ++i) ((volatile char *)secret)[i] = 0;
    app_ssh_clear_keypair(&pair);
    app_vault_close(&vault);
    for (unsigned i = 0; i <= APP_VAULT_CURRENT; ++i) free(blocks[i].data);
    memset(blocks, 0, sizeof(blocks));
    return failure;
}
