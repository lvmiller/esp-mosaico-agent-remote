// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "desk.h"
#include "desk_scan.h"
#include "desk_source.h"
#include "gateway.h"
#include "herdr_ssh.h"
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "desk_vpn.h"
typedef struct {
    desk_vpn_peer_t peer;
    uint64_t version;
} desk_vpn_binding_t;
#endif

typedef enum { CORE, HERMES, CODEX, SERVICE_COUNT } service_t;
typedef struct {
    char core[128], path[129], app[48], name[48], command[129], profile[65];
    bool allow_start;
} policy_t;
typedef struct link {
    service_t service;
    unsigned slot, attention;
    uint64_t deadline, codex_instance;
    uint32_t resolve_ticket, net_generation;
    char peer[16];
    bool authenticated, recovering, retained;
    app_ssh_client_t *ssh;
    policy_t policy;
    remote_state_t owner;
    herdr_config_t core_config;
    herdr_preset_t core_preset;
    herdr_t *core;
    herdr_ssh_t *pipes;
    hm_config_t hm_config;
    hm_preset_t hm_preset;
    gateway_t *gateway;
    desk_source_t *source;
} desk_link_t;
typedef struct {
    app_vault_host_t meta;
    char label[REMOTE_HOST_LABEL];
    char scanned_core[33]; // This unlock only. Never a saved service policy.
    desk_link_t *links[SERVICE_COUNT];
    const char *status[SERVICE_COUNT];
    hm_checkpoint_t *checkpoint;
} station_t;
typedef enum { LIST, HOST, SERVICES, KEY, MANAGE, FORGET, ROTATE, ADDRESS, USERNAME, PORT, PIN,
    ENROLL, CORE_ID, EXECUTABLE, AGENT, TEMPLATE, COMMAND, PROFILE, WORKSPACE, CONNECT, DISCONNECT,
    SCANNING, KEY_QR, CORE_RESCAN, SOURCE, ASK, NOTICE,
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    VPN_STATUS, VPN_SETTINGS, VPN_IDENTITY, VPN_DATE, VPN_TIME, VPN_CLOCK_REVIEW, VPN_ENROLL_REVIEW,
    VPN_RESUME_REVIEW, VPN_FORGET_REVIEW, VPN_PEER, VPN_SERVICES,
#endif
} route_t;
typedef struct {
    route_t route;
    unsigned slot;
    service_t service;
    app_vault_host_t host;
    policy_t policy;
    const char *error;
    desk_link_t *selected;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    desk_vpn_binding_t vpn;
    unsigned utc_year, utc_month, utc_day;
    int64_t utc;
#endif
} selection_t;
typedef struct {
    enum { NO_VOICE, CHOOSE_MIC, ARMED, RECORDING, RECORDED, UPLOADING, DRAFT } phase;
    unsigned slot, index;
    bool multiple;
    uint64_t connection, authority, started, deadline;
    desk_link_t *link;
    char name[65], identity[513], draft[REMOTE_TEXT+1];
    const char *message;
    const uint8_t *wav; // borrowed only until mic->reset()
    size_t bytes;
} dictation_t;

struct desk {
    const desk_network_t *net;
    app_vault_t *vault;
    uint64_t now, epoch, instance, next_refresh, next_check;
    bool radio, radio_fault, storage_fault;
    station_t hosts[APP_VAULT_CAPACITY];
    selection_t view;
    const desk_scanner_t *scanner;
    uint64_t scan_deadline;
    const mic_port_t *mic;
    mic_signal_t (*signal)(void);
    dictation_t voice;
    remote_tab_t tab;
    unsigned page;
    panel_t shown, next;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    const desk_vpn_port_t *vpn;
    desk_link_t *vpn_link;
    desk_vpn_binding_t vpn_route;
    unsigned vpn_frame_ticket;
    uint64_t utc_first_token;
#endif
};

void desk_scan_start(desk_t *d);
void desk_scan_step(desk_t *d);
void desk_scan_stop(desk_t *d);

static inline bool desk_permitted(const desk_t *d)
{
    return !d->net->permitted || d->net->permitted();
}

static inline bool desk_connected(const station_t *s)
{
    for (unsigned j=0;j<SERVICE_COUNT;++j) if (s->links[j]) return true;
    return false;
}

desk_source_t *desk_codex_open(app_ssh_client_t *client, remote_state_t *owner, uint64_t host,
                               uint64_t instance, const char *label, const char *workspace);
const char *desk_codex_step(desk_source_t *source, uint64_t now, bool *retained);
bool desk_codex_pending(const desk_source_t *source);
void desk_notice(desk_t *d, const char *message);
bool desk_inventory(desk_t *d);
void desk_host_input(desk_t *d, const panel_input_t *input);
void desk_host_panel(desk_t *d, panel_t *out);
void desk_connect(desk_t *d);
void desk_disconnect(desk_t *d, unsigned slot, service_t service, const char *reason);
void desk_pump(desk_t *d);
void desk_suspend_links(desk_t *d);
void desk_clear_checkpoint(station_t *host);
void desk_voice_clear(desk_t *d);
void desk_voice_disconnected(desk_t *d,const desk_link_t *link);
void desk_voice_panel(desk_t *d,panel_t *out);
bool desk_voice_input(desk_t *d,const panel_input_t *in);
bool desk_voice_step(desk_t *d);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
bool desk_vpn_address(const char *address);
void desk_vpn_status(desk_t *d);
void desk_vpn_leave(desk_t *d);
void desk_vpn_row(desk_t *d,panel_row_t *row);
void desk_vpn_panel(desk_t *d,panel_t *out);
bool desk_vpn_input(desk_t *d,const panel_input_t *in);
bool desk_vpn_valid(desk_t *d,unsigned slot,const desk_vpn_binding_t *bound);
bool desk_vpn_open_route(desk_t *d,desk_link_t *link);
#endif
