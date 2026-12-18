// SPDX-License-Identifier: Apache-2.0
#include "app_vault.h"
#include "nvs.h"

#ifdef AGENT_REMOTE_NVS_TEST_ID
const char app_vault_nvs_name[] = "arvt_" AGENT_REMOTE_NVS_TEST_ID;
_Static_assert(sizeof(app_vault_nvs_name) == NVS_NS_NAME_MAX_SIZE, "Invalid test namespace");
#define VAULT_NAMESPACE app_vault_nvs_name
#else
#define VAULT_NAMESPACE "remote_vault"
#endif

static const char *const names[] = {
    [APP_VAULT_A] = "snapshot_a", [APP_VAULT_B] = "snapshot_b", [APP_VAULT_CURRENT] = "active",
#ifdef AGENT_REMOTE_MICROLINK
    [APP_VAULT_VPN] = "vpn_identity",
#endif
};

static app_vault_result_t load(app_vault_block_t block, void *data, size_t size)
{
    if ((unsigned)block >= sizeof(names) / sizeof(names[0])) return APP_VAULT_INVALID;
    nvs_handle_t handle;
    esp_err_t err = nvs_open(VAULT_NAMESPACE, NVS_READONLY, &handle);
    size_t actual = size;
    if (err == ESP_OK) {
        err = nvs_get_blob(handle, names[block], data, &actual);
        nvs_close(handle);
    }
    if (err == ESP_ERR_NVS_NOT_FOUND) return APP_VAULT_MISSING;
    if (err == ESP_ERR_NVS_INVALID_LENGTH || err == ESP_ERR_NVS_TYPE_MISMATCH) return APP_VAULT_AUTH;
    if (err != ESP_OK) return APP_VAULT_IO;
    return actual == size ? APP_VAULT_OK : APP_VAULT_AUTH;
}

static app_vault_result_t save(app_vault_block_t block, const void *data, size_t size)
{
    if ((unsigned)block >= sizeof(names) / sizeof(names[0])) return APP_VAULT_INVALID;
    nvs_handle_t handle;
    esp_err_t err = nvs_open(VAULT_NAMESPACE, NVS_READWRITE, &handle);
    if (err == ESP_OK) {
        err = nvs_set_blob(handle, names[block], data, size);
        if (err == ESP_OK) err = nvs_commit(handle);
        nvs_close(handle);
    }
    if (err == ESP_ERR_NVS_NOT_ENOUGH_SPACE || err == ESP_ERR_NVS_NO_FREE_PAGES) return APP_VAULT_FULL;
    return err == ESP_OK ? APP_VAULT_OK : APP_VAULT_IO;
}

app_vault_store_t app_vault_nvs(void)
{
    return (app_vault_store_t){.load = load, .save = save};
}
