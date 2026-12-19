// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "desk.h"
#include "app_ssh.h"

typedef enum {
    DV_OFF, DV_WIFI, DV_CONNECTING, DV_LOGIN, DV_RECONNECTING, DV_CONNECTED,
    DV_REAUTH, DV_DRAIN, DV_STORAGE
} desk_vpn_state_t;
typedef enum { DT_IDLE, DT_FETCHING, DT_REVIEW, DT_FAILED } desk_time_state_t;
typedef enum {
    DV_FETCH_TIME, DV_CONFIRM_TIME, DV_SET_TIME, DV_ENROLL, DV_RESUME, DV_CANCEL, DV_DISCONNECT, DV_FORGET
} desk_vpn_action_t;
typedef struct {
    desk_vpn_state_t state;
    desk_time_state_t clock;
    int64_t suggestion; // Untrusted Unix seconds. Only valid during DT_REVIEW.
    bool trusted;
    unsigned ticket;
    uint64_t qr_id, qr_deadline; // Monotonic ms; URL never enters panel text.
    const char *notice; // Static operator guidance, NULL if none.
} desk_vpn_status_t;
typedef struct {
    unsigned ticket;
    uint32_t ip; // Host order
    uint8_t key[32];
} desk_vpn_peer_t;

typedef struct {
    desk_vpn_status_t (*status)(void);
    void (*action)(desk_vpn_action_t action, int64_t utc); // Only SET_TIME supplies UTC seconds.
    bool (*peer)(uint32_t ip, desk_vpn_peer_t *out); // Unique, online, fresh only.
    bool (*open)(const desk_vpn_peer_t *peer, unsigned slot, const app_vault_host_t *host);
    app_ssh_result_t (*step)(app_ssh_client_t **ssh); // Borrowed until close.
    void (*close)(void); // After releasing all service channels. Exactly once per successful open.
} desk_vpn_port_t;

void desk_set_vpn(desk_t *d, const desk_vpn_port_t *port);
// Detach VPN service only. Worker calls before stopping the VPN, even on lock.
void desk_drop_vpn(desk_t *d, const char *reason);
