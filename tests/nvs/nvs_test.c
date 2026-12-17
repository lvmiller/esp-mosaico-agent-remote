// SPDX-License-Identifier: Apache-2.0
#include "nvs_test.h"
#include <psa/crypto.h>
#include <stdio.h>
#include <string.h>

#ifndef ESP_PLATFORM
#define AGENT_REMOTE_NVS_TEST_ID "host"
#endif

// Never use a real account, key, or password. Bind this fixture to one build.
static const char password[] = "fixture-only:" AGENT_REMOTE_NVS_TEST_ID;
_Static_assert(APP_VAULT_CAPACITY == 8, "Review the persistence fixture for this vault format");

typedef struct {
    app_vault_host_t host;
    char key[32];
    bool matched;
} fixture_t;

static fixture_t fixture(unsigned id)
{
    fixture_t f = {.host = {.address = "192.0.2.1", .port = 2200 + id}};
    memset(f.host.pin, id + 1, sizeof(f.host.pin));
    snprintf(f.host.user, sizeof(f.host.user), "account-fixture-%u", id);
    snprintf(f.host.public_key, sizeof(f.host.public_key), "public-fixture-%u", id);
    snprintf(f.key, sizeof(f.key), "private-fixture-%u", id);
    return f;
}

static void match(void *ctx, const app_vault_host_t *host, const char *key)
{
    fixture_t *f = ctx;
    f->matched = !memcmp(&f->host, host, sizeof(*host)) && !strcmp(f->key, key);
}

static bool records_match(app_vault_t *v, bool updated)
{
    for (unsigned i = 0; i < APP_VAULT_CAPACITY; ++i) {
        fixture_t f = fixture(updated && i == 0 ? 8 : i);
        app_vault_result_t rc = app_vault_read(v, i, match, &f);
        if (updated && i == 1) {
            if (rc != APP_VAULT_MISSING || f.matched) return false;
        } else if (rc != APP_VAULT_OK || !f.matched) return false;
    }
    return true;
}

static app_vault_result_t unlock(app_vault_t **v, app_vault_store_t store, bool create, bool wrong)
{
    char input[sizeof(password) - 1];
    memcpy(input, password, sizeof(input));
    if (wrong) input[0] ^= 1;
    return app_vault_open(v, store, create, input, sizeof(input));
}

// app_vault_store_t callbacks have no context. This diagnostic has one writer.
static app_vault_store_t backing;
static bool interrupt_commit, bank_written, withheld;

static app_vault_result_t stage_save(app_vault_block_t block, const void *data, size_t size)
{
    if (!interrupt_commit) return backing.save(block, data, size);
    if (block == APP_VAULT_CURRENT) {
        // A selector-first regression must not look like a staged update.
        withheld = bank_written;
        return APP_VAULT_IO;
    }
    app_vault_result_t rc = backing.save(block, data, size);
    bank_written = rc == APP_VAULT_OK;
    return rc;
}

static bool plaintext(const uint8_t *bytes, size_t size)
{
    static const char *const markers[] = {password, "private-fixture", "public-fixture", "account-fixture", "192.0.2.1"};
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); ++i) {
        size_t n = strlen(markers[i]);
        for (size_t j = 0; j + n <= size; ++j) {
            if (!memcmp(bytes + j, markers[i], n)) return true;
        }
    }
    return false;
}

// Bind the inactive bank too. The receipt checks accidental changes, not
// authenticity: the correct-password reopen and record comparisons do that.
static bool measure(app_vault_store_t store, uint8_t digest[32])
{
    uint8_t bytes[6125]; // Exact v1 snapshot size; selector is 13 bytes.
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    bool ok = psa_hash_setup(&op, PSA_ALG_SHA_256) == PSA_SUCCESS;
    for (unsigned id = APP_VAULT_A; ok && id <= APP_VAULT_CURRENT; ++id) {
        size_t size = id == APP_VAULT_CURRENT ? 13 : sizeof(bytes);
        ok = store.load(id, bytes, size) == APP_VAULT_OK && !plaintext(bytes, size) &&
             psa_hash_update(&op, bytes, size) == PSA_SUCCESS;
    }
    size_t n;
    ok = ok && psa_hash_finish(&op, digest, 32, &n) == PSA_SUCCESS && n == 32;
    psa_hash_abort(&op);
    return ok;
}

const char *nvs_test_stage(app_vault_store_t store, uint8_t receipt[32])
{
    app_vault_t *v = NULL;
    backing = store;
    interrupt_commit = bank_written = withheld = false;
    app_vault_store_t staged = {.load = store.load, .save = stage_save};
    app_vault_result_t rc = unlock(&v, staged, true, false);
    if (rc != APP_VAULT_OK) return rc == APP_VAULT_EXISTS ? "exists" : "create";
    const char *failure = "fill";
    for (unsigned i = 0; i < APP_VAULT_CAPACITY; ++i) {
        fixture_t f = fixture(i);
        if (app_vault_put(v, i, &f.host, f.key) != APP_VAULT_OK) goto done;
    }
    if (!records_match(v, false)) goto done;
    failure = "rotate";
    fixture_t next = fixture(8);
    if (app_vault_put(v, 0, &next.host, next.key) != APP_VAULT_OK) goto done;
    failure = "forget";
    if (app_vault_forget(v, 1) != APP_VAULT_OK) goto done;
    failure = "interrupt";
    fixture_t abandoned = fixture(9);
    interrupt_commit = true;
    if (app_vault_put(v, 0, &abandoned.host, abandoned.key) != APP_VAULT_IO || !withheld) goto done;
    if (!records_match(v, true)) goto done;
    failure = measure(store, receipt) ? NULL : "snapshot";
done:
    app_vault_close(&v);
    return failure;
}

const char *nvs_test_verify(app_vault_store_t store, const uint8_t receipt[32])
{
    app_vault_t *v = NULL;
    const char *failure = "wrong_password";
    if (unlock(&v, store, false, true) != APP_VAULT_AUTH || v) goto done;
    failure = "unlock";
    if (unlock(&v, store, false, false) != APP_VAULT_OK) goto done;
    failure = "records";
    if (!records_match(v, true)) goto done;
    uint8_t digest[32];
    failure = "receipt";
    if (!measure(store, digest) || memcmp(digest, receipt, sizeof(digest))) goto done;
    failure = NULL;
done:
    app_vault_close(&v);
    return failure;
}
