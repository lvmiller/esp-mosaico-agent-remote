// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "esp_gsp.h"
#include "panel.h"
#include "app_voice.h"
#include "app_scan.h"

typedef struct app_remote *app_remote_handle_t;

typedef enum { INPUT_NONE, INPUT_BACK, INPUT_HOME } remote_button_t;
typedef enum { AUTH_WAIT, AUTH_OK, AUTH_REJECTED, AUTH_MISSING, AUTH_EXISTS, AUTH_ERROR } remote_auth_t;

// Implemented once per platform. No GSP calls on the worker. One pending unlock.
typedef struct {
    bool simulation, diagnostic;
    uint64_t (*time_ms)(void);
    int (*battery)(void); // -1 if unknown
    remote_button_t (*button)(void);
    bool (*private_display)(void);
    bool (*begin)(bool create, const char *text, uint64_t epoch);
    remote_auth_t (*poll)(uint64_t epoch, remote_snapshot_t *snapshot);
    void (*lock)(bool hard);
    bool (*quiescent)(void);
    const char *(*shutdown_fault)(void); // Static power-off warning title, or NULL.
    void (*blank)(bool hide); // Emergency cover on a failed display transfer.
    bool (*display_power)(bool on); // Idle off after a clean frame; retain touch and frame memory.
    bool (*counts)(remote_event_t *event);
    void (*alert)(void);
    // Both nonblocking. Commands address the exact displayed worker snapshot.
    bool (*panel)(panel_t *out);
    bool (*post)(const panel_input_t *input);
    bool (*take_preview)(app_scan_preview_t *out);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    // Only the local private canvas may copy a login URL. NULL checks validity.
    bool (*login_code)(uint64_t id, char out[256]);
    void (*login_presented)(uint64_t id);
    // Arm before posting a time or VPN request. Cancellation cannot wait on the mailbox.
    void (*network_arm)(void);
    void (*network_cancel)(void);
#endif
    // Immediate release/cancel path, independent of the command mailbox.
    void (*mic_signal)(mic_signal_t signal);
    // Optional simulator only. Never used by the live panel port.
    remote_outcome_t (*simulate)(const remote_request_t *request, remote_snapshot_t *next);
} app_remote_port_t;

// UI and port outlive the controller. Destroy only after dispatch has stopped.
esp_gsp_err_t app_remote_create(esp_gsp_handle_t ui, const app_remote_port_t *port, app_remote_handle_t *out);
esp_gsp_err_t app_remote_destroy(app_remote_handle_t *handle);
