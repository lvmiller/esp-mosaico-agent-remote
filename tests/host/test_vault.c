// SPDX-License-Identifier: Apache-2.0
#include "app_vault.h"
#include "vault_storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static const char pass[] = "synthetic vault test passphrase";
static const char first[] = "synthetic private identity one";
static const char second[] = "synthetic private identity two";
static app_vault_host_t host = {
    .address = "127.0.0.1", .user = "test_account", .port = 2222,
    .pin = {0x32, 0x64}, .public_key = "ssh-ed25519 first-synthetic-public-identity"
};

static app_vault_result_t open_vault(app_vault_t **v, bool create, const char *password)
{
    char scratch[129];
    size_t len = strlen(password);
    memcpy(scratch, password, len);
    app_vault_result_t rc = app_vault_open(v, test_store(), create, scratch, len);
    for (size_t i = 0; i < len; ++i) CHECK(scratch[i] == 0);
    return rc;
}

static void verify(void *ctx, const app_vault_host_t *actual, const char *key)
{
    const char **expected = ctx;
    CHECK(*expected && !strcmp(*expected, key));
    *expected = NULL;
    CHECK(!strcmp(host.address, actual->address) && !strcmp(host.user, actual->user));
    CHECK(host.port == actual->port && !memcmp(host.pin, actual->pin, 32));
    CHECK(!strcmp(actual->public_key, host.public_key));
}

static void expect_record(app_vault_t *v, unsigned slot, const char *key)
{
    CHECK(app_vault_read(v, slot, verify, &key) == APP_VAULT_OK);
    CHECK(!key);
}

static void never(void *ctx, const app_vault_host_t *actual, const char *key)
{
    (void)ctx;
    (void)actual;
    (void)key;
    CHECK(false);
}

static void addresses(void)
{
    const char *valid[] = {
        "Studio", "Studio-Mac.LOCAL", "pc-1.home.arpa", "127.0.0.1", "223.255.255.254",
        "012345678901234567890123456789012345678.local",
    };
    const char *invalid[] = {
        NULL, "", "bad..name", "host.", ".host", "host.-local", "host-.local", "host_name",
        "pc.local\n", "pc.local:22", "pc.lóc", "127.1", "127.0.0.01", "127.0.0.256",
        "2130706433", "0x7f000001", "0x7f.0x0.0x0.0x1", "0x.0x7f", "host.123",
        "0.1.2.3", "224.1.2.3", "255.255.255.255", "2001:db8::1",
        "0123456789012345678901234567890123456789.local",
    };
    for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); ++i) CHECK(app_vault_address_valid(valid[i]));
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) CHECK(!app_vault_address_valid(invalid[i]));
}

int main(void)
{
    addresses();
    app_vault_t *v = NULL;
    CHECK(open_vault(&v, false, pass) == APP_VAULT_MISSING && !v);
    CHECK(open_vault(&v, true, "") == APP_VAULT_INVALID && !v);
    CHECK(open_vault(&v, true, "12345678901") == APP_VAULT_INVALID && !v);
    char too_long[130];
    memset(too_long, 'x', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = 0;
    CHECK(open_vault(&v, true, too_long) == APP_VAULT_INVALID && !v);
    // The first bank reached flash, but power failed before the selector commit.
    storage.fault = INTERRUPT;
    CHECK(open_vault(&v, true, pass) == APP_VAULT_IO && !v);
    storage.fault = NONE;
    CHECK(storage.len[APP_VAULT_A] || storage.len[APP_VAULT_B]);
    CHECK(open_vault(&v, false, pass) == APP_VAULT_MISSING && !v);
    CHECK(open_vault(&v, true, pass) == APP_VAULT_OK);
    CHECK(app_vault_read(v, 0, never, NULL) == APP_VAULT_MISSING);
    CHECK(app_vault_put(v, 0, &host, first) == APP_VAULT_OK);
    expect_record(v, 0, first);
    app_vault_close(&v);
    CHECK(!v && app_vault_read(v, 0, never, NULL) != APP_VAULT_OK);
    CHECK(open_vault(&v, true, "new account passphrase") == APP_VAULT_EXISTS && !v);
    CHECK(open_vault(&v, false, "invalid passphrase") == APP_VAULT_AUTH && !v);
    CHECK(open_vault(&v, false, pass) == APP_VAULT_OK);
    expect_record(v, 0, first);
    CHECK(app_vault_put(v, APP_VAULT_CAPACITY, &host, first) == APP_VAULT_INVALID);
    CHECK(app_vault_put(v, 1, &host, "") == APP_VAULT_INVALID);
    char oversized[1025];
    memset(oversized, 'a', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = 0;
    CHECK(app_vault_put(v, 1, &host, oversized) == APP_VAULT_INVALID);
    host.port = 0;
    CHECK(app_vault_put(v, 0, &host, second) == APP_VAULT_INVALID);
    host.port = 2222;
    expect_record(v, 0, first);
    strcpy(host.address, "2001:db8::1");
    CHECK(app_vault_put(v, 1, &host, first) == APP_VAULT_OK);
    expect_record(v, 1, first);
    strcpy(host.address, "0x7f000001");
    CHECK(app_vault_put(v, 0, &host, second) == APP_VAULT_INVALID);
    strcpy(host.address, "127.0.0.1");
    expect_record(v, 0, first);

    // Power fails while staging, after staging, or an NVS page is full.
    for (int fault = TORN; fault <= FULL; ++fault) {
        storage.fault = fault;
        CHECK(app_vault_put(v, 0, &host, second) != APP_VAULT_OK);
        storage.fault = NONE;
        expect_record(v, 0, first);
    }
    app_vault_close(&v);
    CHECK(open_vault(&v, false, pass) == APP_VAULT_OK);
    expect_record(v, 0, first);
    strcpy(host.address, "Studio-Mac.LOCAL");
    strcpy(host.user, "rotated_identity");
    strcpy(host.public_key, "ssh-ed25519 second-synthetic-public-identity");
    host.pin[0] ^= 1;
    host.port = 2323;
    CHECK(app_vault_put(v, 0, &host, second) == APP_VAULT_OK);
    expect_record(v, 0, second);
    CHECK(app_vault_put(v, APP_VAULT_CAPACITY - 1, &host, first) == APP_VAULT_OK);
    app_vault_close(&v);
    CHECK(open_vault(&v, false, pass) == APP_VAULT_OK);
    expect_record(v, 0, second);
    CHECK(app_vault_forget(v, 0) == APP_VAULT_OK);
    CHECK(app_vault_read(v, 0, never, NULL) == APP_VAULT_MISSING);
    expect_record(v, APP_VAULT_CAPACITY - 1, first);
    const char *sensitive[] = {pass, first, second, host.address, host.user, host.public_key};
    for (size_t i = 0; i < sizeof(sensitive) / sizeof(*sensitive); ++i) {
        CHECK(!storage_contains(sensitive[i]));
    }
    // Single-bit changes in the selector, version, salt, wrapping data,
    // ciphertext (including host metadata), and tag must never reach a reader.
    size_t selected = storage.bytes[APP_VAULT_CURRENT][0];
    CHECK(selected == APP_VAULT_A || selected == APP_VAULT_B);
    size_t len = storage.len[selected];
    // The final v1 record immediately precedes the 16-byte tag.
    size_t row = len - 16 - 512 - sizeof(host);
    size_t offsets[] = {0, 5, 20, 42, 63, 81, 95, len / 2, row + offsetof(app_vault_host_t, address),
                        row + offsetof(app_vault_host_t, user), row + offsetof(app_vault_host_t, port),
                        row + offsetof(app_vault_host_t, pin), row + offsetof(app_vault_host_t, public_key),
                        row + sizeof(host), len - 1};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(*offsets); ++i) {
        storage.bytes[selected][offsets[i]] ^= 1;
        CHECK(app_vault_read(v, APP_VAULT_CAPACITY - 1, never, NULL) != APP_VAULT_OK);
        CHECK(app_vault_put(v, 1, &host, second) != APP_VAULT_OK);
        storage.bytes[selected][offsets[i]] ^= 1;
    }
    storage.bytes[APP_VAULT_CURRENT][0] ^= 1;
    CHECK(app_vault_read(v, APP_VAULT_CAPACITY - 1, never, NULL) != APP_VAULT_OK);
    storage.bytes[APP_VAULT_CURRENT][0] ^= 1;
    storage.len[selected]--;
    CHECK(app_vault_read(v, APP_VAULT_CAPACITY - 1, never, NULL) != APP_VAULT_OK);
    storage.len[selected]++;
    size_t selector_len = storage.len[APP_VAULT_CURRENT];
    storage.len[APP_VAULT_CURRENT] = 0;
    app_vault_t *replacement = NULL;
    CHECK(open_vault(&replacement, true, pass) == APP_VAULT_EXISTS && !replacement);
    storage.len[APP_VAULT_CURRENT] = selector_len;
    expect_record(v, APP_VAULT_CAPACITY - 1, first);
    app_vault_close(&v);
    storage.bytes[selected][len - 1] ^= 1;
    CHECK(open_vault(&v, false, pass) == APP_VAULT_AUTH && !v);
    CHECK(open_vault(&v, true, pass) == APP_VAULT_EXISTS && !v);
    puts("Vault: wrong password, metadata and tag tamper, rotation, capacity, interrupted writes and lock passed");
    return 0;
}
