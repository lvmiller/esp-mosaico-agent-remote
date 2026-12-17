// SPDX-License-Identifier: Apache-2.0
#include "net_test.h"
#include "net_target.h"
#include "app_config.h"
#include "app_wifi.h"
#include "esp_heap_caps.h"
#include "esp_iris.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "sdkconfig.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#if !CONFIG_IDF_TARGET_ESP32S31 || !CONFIG_SOC_RNG_CLOCK_IS_INDEPENDENT || CONFIG_ESP_BRINGUP_BYPASS_RANDOM_SETTING
#error Requires the S31 startup hardware RNG
#endif
#if !defined(AGENT_REMOTE_USB_SCREENSHOTS) || CONFIG_ESP_IRIS_TRANSPORT_TCP || CONFIG_ESP_WIFI_NVS_ENABLED || CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE || CONFIG_LWIP_DHCP_RESTORE_LAST_IP
#error Requires the USB development diagnostic with network persistence disabled
#endif

enum { PREPARING, ARMED, RUNNING, FINISHED };
static atomic_int phase;
static int64_t enrollment_end_us;
// Each buffer is published once, never modified after publication.
static char enrollment[256], report[448];
_Static_assert(CONFIG_ESP_IRIS_MAX_RPC_HANDLERS >= 4, "Network diagnostic requires one Iris handler");
_Static_assert(CONFIG_ESP_IRIS_RPC_BODY_BYTES >= sizeof(report) - 1, "Diagnostic exceeds USB capacity");

static esp_err_t control(const esp_iris_rpc_request_t *request, uint8_t *out,
                         size_t capacity, size_t *size, void *context)
{
    (void)context;
    if (request->payload_size) {
        if (request->payload_size != 3 || memcmp(request->payload, "run", 3)) return ESP_ERR_INVALID_ARG;
        int expected = ARMED;
        if (atomic_load(&phase) != ARMED || esp_timer_get_time() >= enrollment_end_us ||
                !atomic_compare_exchange_strong(&phase, &expected, RUNNING)) return ESP_ERR_INVALID_STATE;
    }
    const char *data;
    switch (atomic_load(&phase)) {
    case ARMED: data = enrollment; break;
    case RUNNING: data = "{\"status\":\"running\"}"; break;
    case FINISHED: data = report; break;
    default: data = "{\"status\":\"preparing\"}"; break;
    }
    size_t n = strlen(data);
    if (n > capacity) return ESP_ERR_INVALID_SIZE;
    memcpy(out, data, n);
    *size = n;
    return ESP_OK;
}

static uint32_t clock_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }
static void pause_step(void) { vTaskDelay(1); }

static const char *arm(app_ssh_keypair_t ids[2])
{
    if (!app_ssh_generate(&ids[0]) || !app_ssh_generate(&ids[1]) ||
            !strcmp(ids[0].public_key, ids[1].public_key)) return "generate";
    int n = snprintf(enrollment, sizeof(enrollment), "{\"status\":\"armed\",\"keys\":[\"%s\",\"%s\"]}",
                     ids[0].public_key, ids[1].public_key);
    if (n <= 0 || (size_t)n >= sizeof(enrollment)) return "format";
    enrollment_end_us = esp_timer_get_time() + 600000000;
    atomic_store(&phase, ARMED);
    while (atomic_load(&phase) == ARMED) {
        if (esp_timer_get_time() >= enrollment_end_us) {
            int expected = ARMED;
            if (atomic_compare_exchange_strong(&phase, &expected, PREPARING)) return "expired";
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
    return NULL;
}

static void worker(void *arg)
{
    (void)arg;
    app_ssh_keypair_t ids[2] = {0};
    net_result_t r = {0};
    uint32_t wifi_ms = 0, total_ms = 0;
    esp_err_t err = ESP_OK, stop = ESP_OK;
    const char *failure = arm(ids);
    bool monitor = !failure && heap_caps_monitor_local_minimum_free_size_start() == ESP_OK;
    if (!failure && !monitor) failure = "heap_start";
    if (!failure) {
        uint32_t start = clock_ms();
        app_config_wifi_t saved;
        err = app_config_load_wifi(&saved);
        if (err != ESP_OK) failure = "settings";
        else if (!saved.password[0]) failure = "open_network";
        else if ((err = app_wifi_start(saved.ssid, saved.password)) != ESP_OK) failure = "station";
        mbedtls_platform_zeroize(&saved, sizeof(saved));
        if (!failure && (err = app_wifi_wait_local(target.address, 30000)) != ESP_OK) failure = "lease";
        wifi_ms = clock_ms() - start;
        if (!failure) failure = net_test_run(&target, ids, clock_ms, pause_step, &r);
        stop = app_wifi_stop();
        if (stop != ESP_OK && !failure) failure = "stop";
        total_ms = clock_ms() - start;
    }
    app_ssh_clear_keypair(&ids[0]);
    app_ssh_clear_keypair(&ids[1]);
    size_t low = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    size_t external = heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM);
    if (monitor && heap_caps_monitor_local_minimum_free_size_stop() != ESP_OK) failure = "heap_stop";
    unsigned stack = uxTaskGetStackHighWaterMark(NULL);
    int n = snprintf(report, sizeof(report),
        "{\"status\":\"%s\",\"step\":\"%s\",\"err\":%d,\"stop\":%d,\"peer\":%u,\"ssh_error\":%u,"
        "\"authenticated\":%u,\"rounds\":%u,\"wifi_ms\":%" PRIu32 ",\"login_ms\":[%" PRIu32 ",%" PRIu32 "],"
        "\"overlap_ms\":%" PRIu32 ",\"total_ms\":%" PRIu32 ",\"internal_min\":%zu,\"psram_min\":%zu,\"stack_min\":%u}",
        failure ? "failed" : "passed", failure ? failure : "done", err, stop, r.peer, r.ssh_error,
        r.authenticated, r.rounds, wifi_ms, r.login_ms[0], r.login_ms[1], r.overlap_ms, total_ms, low, external, stack);
    if (n <= 0 || (size_t)n >= sizeof(report)) strcpy(report, "{\"status\":\"failed\",\"step\":\"format\"}");
    atomic_store(&phase, FINISHED);
    vTaskDelete(NULL);
}

void net_test_start(bool ssh_ready)
{
    esp_err_t err = esp_iris_rpc_register(0x4152, 3, control, NULL);
    if (err != ESP_OK) {
        ESP_ERROR_CHECK_WITHOUT_ABORT(err);
        return;
    }
    if (!ssh_ready || xTaskCreate(worker, "net_test", 24576, NULL, tskIDLE_PRIORITY + 1, NULL) != pdPASS) {
        strcpy(report, "{\"status\":\"failed\",\"step\":\"startup\"}");
        atomic_store(&phase, FINISHED);
    }
}
