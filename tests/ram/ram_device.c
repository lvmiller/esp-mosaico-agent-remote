// SPDX-License-Identifier: Apache-2.0
#include "ram_test.h"

#include "esp_heap_caps.h"
#include "esp_iris.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

// On this IDF, S31 init_rng enables the same continuous sampler as bootloader_random_enable.
// Resetting or disabling it here would interfere with Iris's own random reads.
#if !CONFIG_IDF_TARGET_ESP32S31 || !CONFIG_SOC_RNG_CLOCK_IS_INDEPENDENT || CONFIG_ESP_BRINGUP_BYPASS_RANDOM_SETTING
#error The RAM test requires the S31 startup hardware RNG
#endif
#ifndef AGENT_REMOTE_USB_SCREENSHOTS
#error The RAM test is for the development image only
#endif

enum { STACK_BYTES = 24576 };
static char report[448];
static atomic_size_t report_size;

// Recovery already occupies three handlers. Never ship a test with unreadable results.
_Static_assert(CONFIG_ESP_IRIS_MAX_RPC_HANDLERS >= 4, "RAM test requires a fourth Iris RPC handler");
_Static_assert(CONFIG_ESP_IRIS_RPC_BODY_BYTES >= sizeof(report) - 1, "RAM test report exceeds Iris RPC capacity");

static esp_err_t read_status(const esp_iris_rpc_request_t *request, uint8_t *out,
                             size_t capacity, size_t *size, void *context)
{
    (void)context;
    static const char running[] = "{\"status\":\"running\"}";
    if (request->payload_size) return ESP_ERR_INVALID_ARG;
    // A single publication per boot. Never read the worker's buffer before it is final.
    size_t n = atomic_load_explicit(&report_size, memory_order_acquire);
    const char *data = n ? report : running;
    if (!n) n = sizeof(running) - 1;
    if (n > capacity) return ESP_ERR_INVALID_SIZE;
    memcpy(out, data, n);
    *size = n;
    return ESP_OK;
}

static void publish(int n)
{
    if (n <= 0 || (size_t)n >= sizeof(report)) {
        strcpy(report, "{\"status\":\"failed\",\"step\":\"format\"}");
        n = strlen(report);
    }
    atomic_store_explicit(&report_size, (size_t)n, memory_order_release);
}

static void fail(const char *step)
{
    publish(snprintf(report, sizeof(report), "{\"status\":\"failed\",\"step\":\"%s\"}", step));
}

static void worker(void *arg)
{
    (void)arg;
    const uint32_t internal = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
    ram_result_t r;
    if (heap_caps_monitor_local_minimum_free_size_start() != ESP_OK) {
        fail("heap_start");
    } else {
        const size_t before = heap_caps_get_free_size(internal);
        const char *failure = ram_test_run(&r);
        const size_t low = heap_caps_get_minimum_free_size(internal);
        const size_t external = heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM);
        if (heap_caps_monitor_local_minimum_free_size_stop() != ESP_OK) failure = "heap_stop";
        if (failure) {
            fail(failure);
        } else {
            const unsigned stack = uxTaskGetStackHighWaterMark(NULL);
            publish(snprintf(report, sizeof(report),
                "{\"status\":\"passed\",\"imported\":%u,\"wrong_rejected\":%s,"
                "\"create_us\":%" PRIu32 ",\"generate_us\":%" PRIu32 ",\"reject_us\":%" PRIu32 ","
                "\"unlock_us\":%" PRIu32 ",\"import_us\":%" PRIu32 ","
                "\"internal_start\":%zu,\"internal_min\":%zu,\"psram_min\":%zu,"
                "\"stack_size\":%u,\"stack_min\":%u}",
                r.imported, r.wrong_rejected ? "true" : "false", r.create_us, r.generate_us,
                r.reject_us, r.unlock_us, r.import_us, before, low, external, (unsigned)STACK_BYTES, stack));
        }
    }
    vTaskDelete(NULL);
}

void ram_test_start(bool ssh_ready)
{
    const esp_err_t err = esp_iris_rpc_register(0x4152, 1, read_status, NULL);
    if (err != ESP_OK) {
        ESP_ERROR_CHECK_WITHOUT_ABORT(err);
        return;
    }
    if (!ssh_ready) {
        fail("ssh_init");
    } else if (xTaskCreate(worker, "ram_test", STACK_BYTES, NULL, tskIDLE_PRIORITY + 1, NULL) != pdPASS) {
        fail("task");
    }
}
