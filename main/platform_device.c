// SPDX-License-Identifier: Apache-2.0
#include "platform_device.h"
#include "app_vault.h"
#include "bsp/esp_mosaico.h"
#include "esp_iris.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#if !CONFIG_IDF_TARGET_ESP32S31 || !CONFIG_SOC_RNG_CLOCK_IS_INDEPENDENT || CONFIG_ESP_BRINGUP_BYPASS_RANDOM_SETTING
#error Vault creation requires the S31 startup hardware RNG
#endif

#if defined(AGENT_REMOTE_RAM_TEST) || defined(AGENT_REMOTE_NVS_TEST_ID) || defined(AGENT_REMOTE_NET_TEST)
#define DIAGNOSTIC_IMAGE 1
#else
#define DIAGNOSTIC_IMAGE 0
#endif

#if !DIAGNOSTIC_IMAGE
#include "app_config.h"
#include "app_wifi.h"
#include "desk.h"
#include "desk_scan.h"
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "vpn_control.h"
#include "vpn_time.h"
#include "esp_random.h"
#endif
#if CONFIG_ESP_WIFI_NVS_ENABLED || CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE || CONFIG_LWIP_DHCP_RESTORE_LAST_IP
#error Reconfigure in a fresh build directory with RAM-only Wi-Fi settings
#endif
#endif

#ifdef AGENT_REMOTE_USB_SCREENSHOTS
#include "public_capture.h"
static atomic_bool panel_off;

// Public startup diagnostics only. This never accepts commands or wakes the panel.
static esp_err_t remote_panel_status(const esp_iris_rpc_request_t *request, uint8_t *out,
                                     size_t capacity, size_t *size, void *context)
{
    (void)context;
    if (request->payload_size) return ESP_ERR_INVALID_ARG;
    bool off = atomic_load(&panel_off);
    if (public_capture_closed()) return ESP_ERR_INVALID_STATE;
    const char *data = off ? "{\"panel_off\":true}" : "{\"panel_off\":false}";
    *size = strlen(data);
    if (*size > capacity) return ESP_ERR_INVALID_SIZE;
    memcpy(out, data, *size);
    return ESP_OK;
}

#endif

static bool private_display(void)
{
#ifdef AGENT_REMOTE_USB_SCREENSHOTS
    if (!public_capture_close()) return false;
#endif
    return !DIAGNOSTIC_IMAGE;
}

static atomic_int battery = -1, button;
static atomic_bool pulse;
static TaskHandle_t task;
static uint64_t time_ms(void) { return (uint64_t)esp_timer_get_time() / 1000; }
static int battery_read(void) { return atomic_load(&battery); }
static remote_button_t take_button(void) { return atomic_exchange(&button, INPUT_NONE); }
static void press(void *handle, void *ctx)
{
    (void)handle;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    // Veto a pending clock or VPN request without waiting for a UI tick.
    vpn_control_cancel();
#endif
    atomic_store(&button, (int)(intptr_t)ctx);
}

// One worker owns all vault, network and protocol state. GSP never waits for
// storage, SSH or radio shutdown. A lock supersedes even a pending unlock.
enum { FREE, QUEUED, BUSY, DONE, ACTIVE, IDLE_LOCK, HARD_LOCK };
static atomic_int state;
static struct {
    char password[REMOTE_TEXT + 1];
    bool create;
    uint64_t epoch;
    remote_auth_t result;
} mail;

#if !DIAGNOSTIC_IMAGE
static desk_t *desk;
static app_vault_t *vault;
static atomic_bool has_input, has_panel;
static atomic_int gesture = MIC_CANCEL;
static void mic_signal(mic_signal_t signal)
{
    atomic_store(&gesture, signal);
    if (task) xTaskNotifyGive(task);
}

static mic_signal_t current_signal(void)
{
    return atomic_load(&state) == ACTIVE ? (mic_signal_t)atomic_load(&gesture) : MIC_CANCEL;
}
static panel_input_t command;
static panel_t frame;
static uint64_t published, counts_sequence;
static atomic_uint counters;
static unsigned previous_counts;
static unsigned published_counts;
static atomic_bool shutdown_failed;
#ifdef AGENT_REMOTE_MICROLINK
#include "vpn_session.h"
extern const vpn_driver_t vpn_device;
static vpn_session_t vpn;
static atomic_int vpn_shutdown;
#endif
#ifdef AGENT_REMOTE_MICROLINK_LIVE
static bool attached;
static unsigned radio_users;
#endif

static bool start_wifi(void)
{
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    // The worker owns two independent leases: one shared by the LAN desk
    // and one for either a UTC query or the VPN until its last task stops.
    if (radio_users) {
        ++radio_users;
        return true;
    }
    if (atomic_load(&shutdown_failed)) return false;
#endif
    app_config_wifi_t wifi;
    bool ok = app_config_load_wifi(&wifi) == ESP_OK && app_wifi_start(wifi.ssid, wifi.password) == ESP_OK;
    remote_clear(&wifi, sizeof(wifi));
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (ok) ++radio_users;
#endif
    return ok;
}

static desk_net_t local(const char *address)
{
    esp_err_t rc = app_wifi_wait_local(address, 0);
    return rc == ESP_OK ? DESK_LOCAL : rc == ESP_ERR_TIMEOUT ? DESK_WAIT : DESK_DENIED;
}

static desk_net_t resolve(const char *name, uint32_t *ticket, char peer[16])
{
    esp_err_t rc = app_wifi_resolve(name, ticket, peer);
    return rc == ESP_OK ? DESK_LOCAL : rc == ESP_ERR_TIMEOUT ? DESK_WAIT : DESK_DENIED;
}

static bool stop_wifi(void)
{
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (radio_users && --radio_users) return true;
#endif
    bool ok = app_wifi_stop() == ESP_OK;
    atomic_store(&shutdown_failed, !ok);
    return ok;
}

#ifdef AGENT_REMOTE_MICROLINK_LIVE
static bool acquire_radio(void)
{
    if (start_wifi()) return true;
    stop_wifi();
    return false;
}

static void release_radio(void) { stop_wifi(); }
static desk_net_t ready_radio(void)
{
    esp_err_t rc = app_wifi_ready();
    // A Manual command queued while readiness was checked must win over a send.
    if (atomic_load(&has_input)) return DESK_WAIT;
    return rc == ESP_OK ? DESK_LOCAL : rc == ESP_ERR_TIMEOUT ? DESK_WAIT : DESK_DENIED;
}

static void detach_vpn(const char *reason)
{
    if (desk) desk_drop_vpn(desk, reason);
}

static bool query_time(void)
{
    uint64_t nonce;
    esp_fill_random(&nonce, sizeof nonce);
    return vpn_time_send("162.159.200.1", 123, nonce); // Cloudflare public NTP
}

static const vpn_io_t vpn_io = {acquire_radio, release_radio, ready_radio, app_wifi_generation, detach_vpn, query_time};
#endif

static const char *shutdown_fault(void)
{
#ifdef AGENT_REMOTE_MICROLINK
    int status = atomic_load(&vpn_shutdown);
    if (status == VPN_DRAINING) return "VPN shutdown incomplete";
    if (status == VPN_STORAGE) return "VPN storage uncertain";
#endif
    if (app_scan_fault()) return "Camera stop failed";
    return atomic_load(&shutdown_failed) ? "Wi-Fi shutdown failed" : NULL;
}
static bool permitted(void)
{
    int mode = atomic_load(&state);
    return mode == ACTIVE || mode == FREE;
}
static const desk_network_t network = {
    .start = start_wifi, .local = local, .stop = stop_wifi, .permitted = permitted,
    .resolve = resolve, .cancel_resolve = app_wifi_cancel_resolve, .generation = app_wifi_generation,
};

static remote_auth_t unlock(void)
{
    app_vault_result_t rc = app_vault_open(&vault, app_vault_nvs(), mail.create,
                                           mail.password, strlen(mail.password));
    if (rc == APP_VAULT_AUTH) return AUTH_REJECTED;
    if (rc == APP_VAULT_MISSING) return AUTH_MISSING;
    if (rc == APP_VAULT_EXISTS) return AUTH_EXISTS;
    if (rc != APP_VAULT_OK || atomic_load(&state) != BUSY) return AUTH_ERROR;
    if (!desk) {
        desk = desk_new(vault, &network, mail.epoch + 1, time_ms());
        if (desk) {
            static const desk_scanner_t camera = {app_scan_begin, app_scan_poll, app_scan_cancel};
            desk_set_mic(desk, app_voice_mic(), current_signal);
            desk_set_scanner(desk, &camera);
        }
    } else if (!desk_resume(desk, vault, mail.epoch + 1, time_ms())) return AUTH_ERROR;
#ifdef AGENT_REMOTE_MICROLINK
    // Unlock attaches the owner only. No key access, login or resume here.
    if (desk && !vpn_unlock(&vpn, vault, mail.epoch + 1, &vpn_device)) return AUTH_ERROR;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (desk) {
        desk_set_vpn(desk, vpn_control_attach(&vpn, &vpn_io));
        attached = true;
    }
#endif
#endif
    return desk ? AUTH_OK : AUTH_ERROR;
}

static bool post(const panel_input_t *in)
{
    if (atomic_load(&state) != ACTIVE || atomic_load(&has_input)) return false;
    command = *in;
    atomic_store(&has_input, true);
    xTaskNotifyGive(task);
    return true;
}

static bool panel(panel_t *out)
{
    if (atomic_load(&state) != ACTIVE || !atomic_load(&has_panel)) return false;
    *out = frame;
    remote_clear(&frame, sizeof(frame));
    atomic_store(&has_panel, false);
    return true;
}

static bool counts(remote_event_t *e)
{
    if (atomic_load(&state) != FREE) return false;
    unsigned current = atomic_load(&counters);
    if (current == previous_counts) return false;
    previous_counts = current;
    e->sequence = ++counts_sequence;
    e->online = current >> 16;
    e->attention = current & 65535;
    return true;
}

static void pump(void)
{
    int mode = atomic_load(&state);
    if (mode == HARD_LOCK || mode == IDLE_LOCK) {
#ifdef AGENT_REMOTE_MICROLINK
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        vpn_status_t status = attached ? vpn_control_lock() : vpn_lock(&vpn);
        if (status != VPN_DRAINING) attached = false;
#else
        vpn_status_t status = vpn_lock(&vpn);
#endif
        atomic_store(&vpn_shutdown, status);
#endif
        if (desk && mode == IDLE_LOCK) desk_idle(desk);
        else { desk_free(desk); desk = NULL; }
        app_vault_close(&vault);
        remote_clear(&command, sizeof(command));
        remote_clear(&frame, sizeof(frame));
        remote_clear(&mail, sizeof(mail));
        atomic_store(&has_input, false);
        atomic_store(&has_panel, false);
        published = 0;
        unsigned online = 0, attention = 0;
        if (desk) desk_counts(desk, &online, &attention);
        atomic_store(&counters, (online << 16) | attention);
#ifdef AGENT_REMOTE_MICROLINK
        if (status == VPN_DRAINING) return;
#endif
        atomic_compare_exchange_strong(&state, &mode, FREE);
    } else if (mode == QUEUED && atomic_compare_exchange_strong(&state, &mode, BUSY)) {
        mail.result = unlock();
        int expected = BUSY;
        atomic_compare_exchange_strong(&state, &expected, DONE);
    } else if (desk && mode == FREE) {
        desk_step(desk, time_ms(), NULL);
        unsigned online, attention;
        desk_counts(desk, &online, &attention);
        atomic_store(&counters, (online << 16) | attention);
    } else if (mode == ACTIVE) {
        bool consume = atomic_load(&has_input);
        if (atomic_load(&state) != ACTIVE) return;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        vpn_control_poll();
        if (atomic_load(&state) != ACTIVE) return;
#endif
        desk_step(desk, time_ms(), consume ? &command : NULL);
        if (consume) {
            remote_clear(&command, sizeof(command));
            atomic_store(&has_input, false);
        }
        const panel_t *p = desk_panel(desk);
        unsigned totals = (p->online << 16) | p->attention;
        if ((p->token != published || totals != published_counts) &&
            !atomic_load(&has_panel) && atomic_load(&state) == ACTIVE) {
            published_counts = totals;
            frame = *p;
            published = p->token;
            atomic_store(&has_panel, true);
        }
    }
}
#endif

static void worker(void *ctx)
{
    (void)ctx;
    bool gauge = bsp_battery_init() == ESP_OK;
    uint64_t next_read = 0;
    for (;;) {
        uint32_t interval = 30000;
#if !DIAGNOSTIC_IMAGE
        pump();
        if (desk) interval = atomic_load(&state) == ACTIVE ? 20 : 150;
#ifdef AGENT_REMOTE_MICROLINK
        if (atomic_load(&vpn_shutdown) == VPN_DRAINING) interval = 150;
#endif
#endif
        if (atomic_exchange(&pulse, false) && bsp_motor_set(true) == ESP_OK) {
            vTaskDelay(pdMS_TO_TICKS(65));
            bsp_motor_set(false);
        }
        if (gauge && time_ms() >= next_read) {
            bsp_battery_status_t status;
            bool ok = bsp_battery_read(&status) == ESP_OK && status.state_of_charge <= 100;
            atomic_store(&battery, ok ? status.state_of_charge : -1);
            next_read = time_ms() + 30000;
        }
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(interval));
    }
}

static bool begin(bool create, const char *text, uint64_t epoch)
{
    if (DIAGNOSTIC_IMAGE || !task || atomic_load(&state) != FREE) return false;
    mail.epoch = epoch;
    mail.create = create;
    memcpy(mail.password, text, strlen(text) + 1);
    atomic_store(&state, QUEUED);
    xTaskNotifyGive(task);
    return true;
}

static remote_auth_t poll_auth(uint64_t epoch, remote_snapshot_t *snapshot)
{
    (void)snapshot;
    if (atomic_load(&state) != DONE) return AUTH_WAIT;
    remote_auth_t result = epoch == mail.epoch ? mail.result : AUTH_ERROR;
    remote_clear(&mail, sizeof(mail));
    if (result == AUTH_OK) {
        atomic_store(&state, ACTIVE);
        xTaskNotifyGive(task);
    }
    return result;
}

static void lock_device(bool hard)
{
#ifdef AGENT_REMOTE_MICROLINK
    vpn_block(&vpn);
#endif
    atomic_store(&button, INPUT_NONE);
    atomic_store(&pulse, false);
    if (!task) return;
#if !DIAGNOSTIC_IMAGE
    previous_counts = UINT32_MAX;
    atomic_store(&gesture, MIC_CANCEL);
    app_scan_cancel();
#endif
    int mode = atomic_load(&state);
    if (hard || (mode != ACTIVE && mode != FREE && mode != IDLE_LOCK)) atomic_store(&state, HARD_LOCK);
    else atomic_store(&state, IDLE_LOCK);
    xTaskNotifyGive(task);
}

static bool quiescent(void)
{
#if !DIAGNOSTIC_IMAGE
    if (shutdown_fault() || !app_scan_idle()) return false;
#endif
    return atomic_load(&state) == FREE;
}

static void blank(bool hide)
{
    // Emergency path only. GSP did not establish a safe replacement frame.
    // Do not wake a panel forced into sleep; USB recovery remains available.
    if (bsp_display_brightness_set(hide ? 0 : 50) != ESP_OK && hide) bsp_display_off();
}

static bool display_power(bool on)
{
    // Display Off keeps RAM and touch live. BSP standby resets the panel,
    // but the retained splash handoff init table omits Sleep Out.
    esp_err_t rc = esp_lcd_panel_disp_on_off(bsp_display_get_panel(), on);
#ifdef AGENT_REMOTE_USB_SCREENSHOTS
    if (rc == ESP_OK) atomic_store(&panel_off, !on);
#endif
    return rc == ESP_OK;
}

static void alert(void)
{
    if (task) {
        atomic_store(&pulse, true);
        xTaskNotifyGive(task);
    }
}

const app_remote_port_t *platform_device_start(void)
{
    static const app_remote_port_t port = {.diagnostic = DIAGNOSTIC_IMAGE, .time_ms = time_ms,
        .battery = battery_read, .button = take_button, .private_display = private_display,
        .begin = begin, .poll = poll_auth, .lock = lock_device, .quiescent = quiescent,
#if !DIAGNOSTIC_IMAGE
        .panel = panel, .post = post, .counts = counts, .shutdown_fault = shutdown_fault,
        .mic_signal = mic_signal, .take_preview = app_scan_take_preview,
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        .login_code = vpn_control_code,
        .login_presented = vpn_control_presented,
        .network_arm = vpn_control_arm, .network_cancel = vpn_control_cancel,
#endif
#endif
        .blank = blank, .display_power = display_power, .alert = alert};
#ifdef AGENT_REMOTE_USB_SCREENSHOTS
    ESP_ERROR_CHECK_WITHOUT_ABORT(esp_iris_rpc_register(0x4152, 4, remote_panel_status, NULL));
#endif
    if (DIAGNOSTIC_IMAGE) return &port;
    if (xTaskCreate(worker, "remote_io", 32768, NULL, tskIDLE_PRIORITY + 1, &task) != pdPASS) return NULL;
    button_handle_t buttons[BSP_BUTTON_NUM];
    if (bsp_iot_button_create(buttons, NULL, BSP_BUTTON_NUM) == ESP_OK) {
        iot_button_register_cb(buttons[BSP_BUTTON_AI], BUTTON_SINGLE_CLICK, NULL, press, (void *)INPUT_BACK);
        iot_button_register_cb(buttons[BSP_BUTTON_AI], BUTTON_LONG_PRESS_START, NULL, press, (void *)INPUT_HOME);
    }
    return &port;
}
