// SPDX-License-Identifier: Apache-2.0
// Native UI acceptance only. No client, account, persistent data or network.
#include "app_remote.h"
#include "desk_vpn.h"
#include "gsp_sim_bridge.h"
#include "vault_storage.h"
#include <time.h>

static app_remote_handle_t controller;
static app_vault_t *vault;
static desk_t *desk;
static desk_vpn_status_t status;
static uint64_t published, serial;
static uint64_t lookup_ms;

static uint64_t time_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static desk_vpn_status_t snapshot(void)
{
    uint64_t age = time_ms() - lookup_ms;
    if (status.clock == DT_FETCHING && age >= 500) status.clock = DT_REVIEW;
    if (status.clock == DT_REVIEW) {
        if (age >= 60500) {
            status.clock = DT_FAILED;
            status.notice = "Suggestion expired";
        } else status.suggestion = 1835481599 + age / 1000;
    }
    if (status.qr_id && time_ms() >= status.qr_deadline)
        status = (desk_vpn_status_t){.trusted = true, .notice = "Simulation expired"};
    return status;
}

static void action(desk_vpn_action_t act, int64_t utc)
{
    (void)utc;
    if (act == DV_FETCH_TIME) {
        lookup_ms = time_ms();
        status.clock = DT_FETCHING;
        return;
    }
    status = (desk_vpn_status_t){.trusted = status.trusted || act == DV_CONFIRM_TIME || act == DV_SET_TIME};
    if (act == DV_ENROLL) {
        status.state = DV_LOGIN;
        status.qr_id = ++serial;
        status.qr_deadline = time_ms() + 120000;
    } else if (act == DV_RESUME) status.state = DV_REAUTH;
}

static bool login_code(uint64_t id, char out[256])
{
    if (!id || id != snapshot().qr_id) return false;
    if (out) strcpy(out, "SIMULATED LOGIN - nonfunctional offline QR for display tests only");
    return true;
}

static void lock(bool hard)
{
    (void)hard;
    desk_free(desk);
    desk = NULL;
    app_vault_close(&vault);
    remote_clear(&storage, sizeof storage);
    status = (desk_vpn_status_t){0};
    published = 0;
}

static bool offline(void) { return false; }
static bool stopped(void) { return true; }
static int battery(void) { return 82; }
static bool begin(bool create, const char *text, uint64_t epoch)
{
    (void)epoch;
    return !create && !strcmp(text, "demo");
}

static remote_auth_t unlock(uint64_t epoch, remote_snapshot_t *out)
{
    (void)out;
    static const desk_network_t network = {.start = offline, .stop = stopped};
    static const desk_vpn_port_t vpn = {.status = snapshot, .action = action};
    char pass[] = "native UI test fixture";
    if (app_vault_open(&vault, test_store(), true, pass, sizeof pass - 1) != APP_VAULT_OK) return AUTH_ERROR;
    desk = desk_new(vault, &network, epoch + 1, time_ms());
    if (!desk) return AUTH_ERROR;
    desk_set_vpn(desk, &vpn);
    return AUTH_OK;
}

static bool panel(panel_t *out)
{
    desk_step(desk, time_ms(), NULL);
    const panel_t *p = desk_panel(desk);
    if (p->token == published) return false;
    *out = *p;
    published = p->token;
    return true;
}

static bool post(const panel_input_t *in)
{
    desk_step(desk, time_ms(), in);
    return true;
}

esp_gsp_err_t gsp_bridge_app_init(esp_gsp_handle_t ui)
{
    static const app_remote_port_t port = {.simulation = true, .time_ms = time_ms, .battery = battery,
        .begin = begin, .poll = unlock, .lock = lock, .panel = panel, .post = post, .login_code = login_code};
    return app_remote_create(ui, &port, &controller);
}

void gsp_bridge_app_deinit(esp_gsp_handle_t ui)
{
    (void)ui;
    app_remote_destroy(&controller);
}
