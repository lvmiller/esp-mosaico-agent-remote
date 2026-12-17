// SPDX-License-Identifier: Apache-2.0
#include "nvs_test.h"
#include "esp_iris.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "sdkconfig.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#if !defined(AGENT_REMOTE_USB_SCREENSHOTS) || !defined(AGENT_REMOTE_NVS_TEST_ID) || defined(AGENT_REMOTE_RAM_TEST)
#error The NVS diagnostic requires an isolated development build
#endif
#if !CONFIG_IDF_TARGET_ESP32S31 || !CONFIG_SOC_RNG_CLOCK_IS_INDEPENDENT || CONFIG_ESP_BRINGUP_BYPASS_RANDOM_SETTING
#error The NVS diagnostic requires the S31 startup hardware RNG
#endif

// Defined by the actual NVS adapter only in this diagnostic; a mismatched
// build must not link, much less write the normal vault.
extern const char app_vault_nvs_name[];
static const char *const keys[] = {"active", "snapshot_a", "snapshot_b", "receipt"};
typedef struct {
    uint8_t digest[32];
    uint32_t entries;
} receipt_t;

// IDF stores this short blob in one chunk: index, header, two payload entries.
_Static_assert(sizeof(receipt_t) == 36, "Review receipt storage cost");
enum { RECEIPT_ENTRIES = 4 };
static char report[96];
static atomic_bool ready;
_Static_assert(CONFIG_ESP_IRIS_MAX_RPC_HANDLERS >= 4, "Missing diagnostic handler slot");
_Static_assert(CONFIG_ESP_IRIS_RPC_BODY_BYTES >= sizeof(report), "Diagnostic response too large");

// A scope check before opening any records and again before deletion.
// Reject partial state, unrelated keys and unexpected types without repair.
static int contents(nvs_handle_t handle, receipt_t *receipt)
{
    nvs_iterator_t it = NULL;
    unsigned mask = 0;
    esp_err_t err = nvs_entry_find_in_handle(handle, NVS_TYPE_ANY, &it);
    while (err == ESP_OK) {
        nvs_entry_info_t info;
        if (nvs_entry_info(it, &info) != ESP_OK || info.type != NVS_TYPE_BLOB ||
                strcmp(info.namespace_name, app_vault_nvs_name)) break;
        unsigned bit = 0;
        for (unsigned i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
            if (!strcmp(info.key, keys[i])) bit = 1U << i;
        }
        if (!bit || (mask & bit)) break;
        mask |= bit;
        err = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    // Iteration omits legacy blobs and can skip pages invalidated by a
    // read error. Cross-check physical usage and partition health as well.
    size_t used;
    nvs_stats_t stats;
    if (err != ESP_ERR_NVS_NOT_FOUND || nvs_get_used_entry_count(handle, &used) != ESP_OK ||
            nvs_get_stats("nvs", &stats) != ESP_OK) return -1;
    if (!mask && !used) return 0;
    if (!receipt || mask != (1U << (sizeof(keys) / sizeof(keys[0]))) - 1) return -1;
    size_t size = sizeof(*receipt);
    if (nvs_get_blob(handle, "receipt", receipt, &size) != ESP_OK ||
            size != sizeof(*receipt) || receipt->entries != used) return -1;
    return 1;
}

static const char *stage(void)
{
    // Allow room for both snapshots, a full replacement and garbage collection.
    nvs_stats_t stats;
    if (nvs_get_stats("nvs", &stats) != ESP_OK || stats.available_entries < 1024) return "capacity";
    // A newly allocated numeric namespace ID may still have orphaned keys
    // if its old name was damaged. Never write records until it is empty.
    nvs_handle_t h;
    if (nvs_open(app_vault_nvs_name, NVS_READWRITE, &h) != ESP_OK) return "reserve";
    receipt_t receipt, saved;
    const char *failure = "ownership";
    if (contents(h, NULL) == 0) {
        failure = nvs_test_stage(app_vault_nvs(), receipt.digest);
        if (!failure) {
            size_t used;
            failure = "receipt_write";
            if (nvs_get_used_entry_count(h, &used) == ESP_OK) {
                receipt.entries = used + RECEIPT_ENTRIES;
                if (nvs_set_blob(h, "receipt", &receipt, sizeof(receipt)) == ESP_OK &&
                        nvs_commit(h) == ESP_OK && contents(h, &saved) == 1 &&
                        !memcmp(&saved, &receipt, sizeof(saved))) failure = NULL;
            }
        }
    }
    nvs_close(h);
    return failure;
}

static const char *verify_and_remove(const receipt_t *receipt)
{
    const char *failure = nvs_test_verify(app_vault_nvs(), receipt->digest);
    if (failure) return failure;
    nvs_handle_t h;
    if (nvs_open(app_vault_nvs_name, NVS_READWRITE, &h) != ESP_OK) return "cleanup_open";
    receipt_t saved;
    bool ok = contents(h, &saved) == 1 && !memcmp(receipt, &saved, sizeof(saved));
    for (unsigned i = 0; ok && i < sizeof(keys) / sizeof(keys[0]); ++i) {
        ok = nvs_erase_key(h, keys[i]) == ESP_OK;
    }
    ok = ok && nvs_commit(h) == ESP_OK && contents(h, NULL) == 0;
    nvs_close(h);
    return ok ? NULL : "cleanup";
}

static const char *run(const char **phase)
{
    if (strcmp(app_vault_nvs_name, "arvt_" AGENT_REMOTE_NVS_TEST_ID)) return "namespace";
    nvs_handle_t h;
    esp_err_t err = nvs_open(app_vault_nvs_name, NVS_READONLY, &h);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        *phase = "staged";
        return stage();
    }
    if (err != ESP_OK) return "open";
    receipt_t receipt;
    int state = contents(h, &receipt);
    nvs_close(h);
    if (state < 0) return "ownership";
    *phase = state ? "verified" : "clean";
    return state ? verify_and_remove(&receipt) : NULL;
}

static void publish(const char *phase, const char *failure)
{
    int n = failure ? snprintf(report, sizeof(report), "{\"status\":\"failed\",\"step\":\"%s\"}", failure)
                    : snprintf(report, sizeof(report), "{\"status\":\"%s\"}", phase);
    if (n <= 0 || (size_t)n >= sizeof(report)) strcpy(report, "{\"status\":\"failed\",\"step\":\"format\"}");
    atomic_store_explicit(&ready, true, memory_order_release);
}

static void worker(void *arg)
{
    (void)arg;
    const char *phase = NULL;
    const char *failure = run(&phase);
    publish(phase, failure);
    vTaskDelete(NULL);
}

static esp_err_t status(const esp_iris_rpc_request_t *request, uint8_t *out,
                        size_t capacity, size_t *size, void *context)
{
    (void)context;
    if (request->payload_size) return ESP_ERR_INVALID_ARG;
    const char *data = atomic_load_explicit(&ready, memory_order_acquire) ? report : "{\"status\":\"running\"}";
    *size = strlen(data);
    if (*size > capacity) return ESP_ERR_INVALID_SIZE;
    memcpy(out, data, *size);
    return ESP_OK;
}

void nvs_test_start(void)
{
    if (esp_iris_rpc_register(0x4152, 2, status, NULL) != ESP_OK) return;
    if (xTaskCreate(worker, "nvs_test", 24576, NULL, tskIDLE_PRIORITY + 1, NULL) != pdPASS) {
        publish(NULL, "task");
    }
}
