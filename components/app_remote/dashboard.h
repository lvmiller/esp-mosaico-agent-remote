// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_remote.h"
#include "esp_gsp_updates.h"

#define GSP_BUNDLE_ENABLE_RAW_IDS
#include "bundle_gsp.h"

typedef enum { GATE, UNLOCK, CREATE, REPEAT, VERIFYING, BROWSE, DETAIL, EDIT, REVIEW, RECEIPT } view_t;

enum { REVEAL_SECONDS = 15 };

typedef struct {
    view_t view;
    remote_tab_t tab;
    unsigned list_page, page, pages;
    remote_action_t action;
    char first[REMOTE_TEXT + 1];
    const char *message;
    bool can_act;
    uint64_t ready_at, reveal_until;
} navigation_t;

typedef struct app_remote {
    esp_gsp_handle_t ui;
    const app_remote_port_t *port;
    remote_state_t state;
    union { remote_snapshot_t next; panel_t incoming; };
    navigation_t nav;
    panel_t panel;
    bool posted, arm_review;
    bool pointer_down, talking;
    int32_t press_y;
    uint64_t press_ms;
    void *timer;
    esp_gsp_update_receipt_t *receipt;
    esp_gsp_err_t error;
    int battery;
    uint64_t painted_ms, retry_off_ms;
    uint64_t qr_token;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    uint8_t qr[530];
    unsigned qr_scale, qr_inset;
#else
    uint8_t qr[173];
#endif
    bool retry, blanked, locking, dirty, wake_required, preview_active, viewfinder_active;
} dashboard_t;

// Render on the GSP dispatcher only. The initial scene contains no private pixels.
esp_gsp_err_t dashboard_render(dashboard_t *d);
esp_gsp_err_t unlock_preview(dashboard_t *d, bool visible);
esp_gsp_err_t dashboard_qr(dashboard_t *d, bool visible);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
bool login_visible(const dashboard_t *d);
#endif
esp_gsp_err_t viewfinder_stop(dashboard_t *d);
