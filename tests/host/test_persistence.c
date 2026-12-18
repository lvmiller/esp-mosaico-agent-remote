// SPDX-License-Identifier: Apache-2.0
#include "nvs_test.h"
#include "vault_vpn.h"
#include <psa/crypto.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

// CTest supplies a fresh private directory. Persist only the serialized blobs.
static const char *const names[] = {"a", "b", "active", "vpn"};

static app_vault_result_t read_file(const char *name, void *data, size_t size)
{
    FILE *f = fopen(name, "rb");
    if (!f) return errno == ENOENT ? APP_VAULT_MISSING : APP_VAULT_IO;
    bool exact = fread(data, 1, size, f) == size && fgetc(f) == EOF;
    bool error = ferror(f);
    if (fclose(f) != 0 || error) return APP_VAULT_IO;
    return exact ? APP_VAULT_OK : APP_VAULT_AUTH;
}

static app_vault_result_t load(app_vault_block_t id, void *data, size_t size)
{
    return read_file(names[id], data, size);
}

static app_vault_result_t write_file(const char *name, const void *data, size_t size)
{
    FILE *f = fopen("pending", "wbx");
    if (!f) return APP_VAULT_IO;
    bool written = fwrite(data, 1, size, f) == size;
    if (fclose(f) || !written || rename("pending", name)) return APP_VAULT_IO;
    return APP_VAULT_OK;
}

static app_vault_result_t save(app_vault_block_t id, const void *data, size_t size)
{
    return write_file(names[id], data, size);
}

// Run in separate processes. A digest proves all three keys survived a clean
// reboot without putting any plaintext fixture (or real identity) on disk.
static bool vpn_reboot(app_vault_store_t store, const char *mode)
{
    bool create = !strcmp(mode, "vpn-create");
    char pass[] = "synthetic VPN reboot";
    app_vault_t *vault = NULL;
    if (app_vault_open(&vault, store, create, pass, sizeof(pass) - 1) != APP_VAULT_OK) return false;
    vpn_keys_t keys;
    app_vault_result_t rc = app_vault_vpn_take(vault, create, &keys);
    bool ok = false;
    if (!strcmp(mode, "vpn-empty")) {
        ok = rc == APP_VAULT_MISSING;
    } else if (rc == APP_VAULT_OK) {
        uint8_t digest[32], expected[32];
        size_t len = 0;
        ok = psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)&keys, sizeof(keys),
                              digest, sizeof(digest), &len) == PSA_SUCCESS && len == sizeof(digest);
        if (create) {
            ok = ok && app_vault_vpn_save(vault, &keys) == APP_VAULT_OK &&
                 write_file("digest", digest, sizeof(digest)) == APP_VAULT_OK;
        } else {
            // Simulate lost power after checkout: deliberately omit re-seal.
            ok = ok && !strcmp(mode, "vpn-resume") &&
                 read_file("digest", expected, sizeof(expected)) == APP_VAULT_OK &&
                 !memcmp(digest, expected, sizeof(digest));
        }
    }
    app_vault_close(&vault);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    const app_vault_store_t store = {.load = load, .save = save};
    uint8_t receipt[32];
    const char *failure;
    if (!strcmp(argv[1], "stage")) {
        failure = nvs_test_stage(store, receipt);
        if (!failure && write_file("receipt", receipt, sizeof(receipt)) != APP_VAULT_OK) return 2;
        puts(failure ? failure : "staged");
    } else if (!strcmp(argv[1], "verify")) {
        if (read_file("receipt", receipt, sizeof(receipt)) != APP_VAULT_OK) return 2;
        failure = nvs_test_verify(store, receipt);
        puts(failure ? failure : "verified");
    } else if (!strncmp(argv[1], "vpn-", 4)) {
        return vpn_reboot(store, argv[1]) ? 0 : 1;
    } else {
        return 2;
    }
    return failure != NULL;
}
