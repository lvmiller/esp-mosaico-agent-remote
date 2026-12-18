// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_vault.h"
#include <string.h>

// Only the physical flash boundary is substituted. Each test runs in a new process.
static struct {
    uint8_t bytes[APP_VAULT_BLOCKS][8192];
    size_t len[APP_VAULT_BLOCKS];
    enum { NONE, TORN, CORRUPT, INTERRUPT, FULL } fault;
} storage;

static app_vault_result_t load(app_vault_block_t id, void *out, size_t size)
{
    if (!storage.len[id]) return APP_VAULT_MISSING;
    if (storage.len[id] != size) return APP_VAULT_AUTH;
    memcpy(out, storage.bytes[id], size);
    return APP_VAULT_OK;
}

static app_vault_result_t save(app_vault_block_t id, const void *data, size_t size)
{
    if (size > sizeof(storage.bytes[id]) || storage.fault == FULL) return APP_VAULT_FULL;
    if (storage.fault == INTERRUPT && id == APP_VAULT_CURRENT &&
        (storage.len[APP_VAULT_A] || storage.len[APP_VAULT_B])) return APP_VAULT_IO;
    storage.len[id] = storage.fault == TORN ? size / 2 : size;
    memcpy(storage.bytes[id], data, storage.len[id]);
    if (storage.fault == CORRUPT) storage.bytes[id][size - 1] ^= 1;
    return storage.fault == TORN ? APP_VAULT_IO : APP_VAULT_OK;
}

static inline app_vault_store_t test_store(void)
{
    return (app_vault_store_t){.load = load, .save = save};
}

static inline bool storage_contains(const char *secret)
{
    size_t n = strlen(secret);
    for (int b = 0; b < APP_VAULT_BLOCKS; ++b) {
        for (size_t i = 0; i + n <= storage.len[b]; ++i) {
            if (!memcmp(storage.bytes[b] + i, secret, n)) return true;
        }
    }
    return false;
}
