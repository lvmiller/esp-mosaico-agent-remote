// SPDX-License-Identifier: Apache-2.0
#include "app_display.h"
#include "platform_device.h"
#include "app_ssh.h"
#include "esp_iris.h"
#include "esp_log.h"
#include "iris_ota_support.h"
#include "nvs_flash.h"
#include "ui_bundle.h"

#ifdef AGENT_REMOTE_RAM_TEST
#include "ram_test.h"
#elif defined(AGENT_REMOTE_NVS_TEST_ID)
#include "nvs_test.h"
#elif defined(AGENT_REMOTE_NET_TEST)
#include "net_test.h"
#endif

#ifdef AGENT_REMOTE_USB_SCREENSHOTS
#include "iris_screen_mirror.h"
#endif

static const char *TAG = "agent_remote";

/* The composition root retains owned handles, never controller internals. */
static struct {
    esp_gsp_handle_t ui;
    app_remote_handle_t controller;
} application;

void app_main(void)
{
    ESP_ERROR_CHECK_WITHOUT_ABORT(esp_iris_boot_probe());
    const esp_err_t storage = nvs_flash_init();
    /* Iris recovery uses sysmeta, not the private application partition. */
    iris_ota_support_start();
    if (storage != ESP_OK) {
        ESP_LOGE(TAG, "Application storage unavailable; recovery only");
        return;
    }

    /* Initialize the static client library once. No implicit key or connection. */
    const bool ssh_ready = app_ssh_init();
    if (!ssh_ready) {
        ESP_LOGE(TAG, "SSH unavailable");
#if !defined(AGENT_REMOTE_RAM_TEST) && !defined(AGENT_REMOTE_NVS_TEST_ID) && !defined(AGENT_REMOTE_NET_TEST)
        return;
#endif
    }

    esp_gsp_config_t config;
    const esp_err_t err = ui_bundle_open(&config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "GSP UI unavailable (0x%x); Recovery RPC remains active", err);
        return;
    }
    esp_gsp_esp_lcd_config_t display;
    const esp_err_t display_err = app_display_init(&display);
    if (display_err != ESP_OK) {
        ESP_LOGE(TAG, "Display unavailable (0x%x); Recovery RPC remains active", display_err);
        return;
    }
#ifdef AGENT_REMOTE_USB_SCREENSHOTS
    // Observe the initial repaint; capture failure must not prevent local use.
    const esp_err_t capture = iris_screen_mirror_init();
    ESP_ERROR_CHECK_WITHOUT_ABORT(capture);
#endif
    if (esp_gsp_esp_lcd_start(&config, &display, &application.ui) != ESP_OK) {
        ESP_LOGE(TAG, "Renderer unavailable; USB recovery remains active");
        return;
    }
#ifdef AGENT_REMOTE_USB_SCREENSHOTS
    if (capture == ESP_OK) {
        ESP_ERROR_CHECK_WITHOUT_ABORT(iris_screen_mirror_attach(application.ui));
    }
#endif
    const app_remote_port_t *port = platform_device_start();
    if (!port || app_remote_create(application.ui, port, &application.controller) != ESP_GSP_OK) {
        ESP_LOGE(TAG, "Dashboard unavailable; recovery remains active");
        return;
    }
#ifdef AGENT_REMOTE_RAM_TEST
    ram_test_start(ssh_ready);
#elif defined(AGENT_REMOTE_NVS_TEST_ID)
    nvs_test_start();
#elif defined(AGENT_REMOTE_NET_TEST)
    net_test_start(ssh_ready);
#endif
    /* GSP retains the callback context. Device UI/controller live until reboot;
     * teardown requires quiescing GSP before app_remote_destroy(), then closing UI. */
}
