// SPDX-License-Identifier: Apache-2.0
#include "nvs_test.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

// CTest supplies a fresh private directory. Persist only the serialized blobs.
static const char *const names[] = {"a", "b", "active"};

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
    } else {
        return 2;
    }
    return failure != NULL;
}
