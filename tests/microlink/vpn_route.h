// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "vpn_session.h"
#include "vpn_request.h"
#include "app_ssh.h"

// Host-order, short-lived local permission. The corresponding vault entry
// must independently match the exact peer, SSH port and SHA-256 server pin.
typedef struct {
    unsigned ticket, slot;
    uint32_t peer;
    uint16_t port;
    uint8_t pin[32];
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    uint8_t node_key[32];
#endif
} vpn_permit_t;

typedef struct vpn_network {
    uint32_t (*source)(void *client, bool *carrier); // an idle interface can still initiate WG
    bool (*peer_up)(void *client, uint32_t peer);
    vpn_request_t *(*request)(void *client, uint32_t peer);
    bool (*bind_device)(int fd);
    bool (*bind_source)(int fd, uint32_t source);
    int (*dial)(int fd, uint32_t peer, uint16_t port);
} vpn_network_t;

// Vault worker only. Release streams before closing the route. The borrowed
// SSH handle becomes unusable on owner stop but remains allocated until close.
vpn_route_t *vpn_route_begin(vpn_session_t *s, const vpn_permit_t *permit);
app_ssh_result_t vpn_route_step(vpn_route_t *route, app_ssh_client_t **ready);
void vpn_route_stop(vpn_session_t *s);
void vpn_route_close(vpn_route_t *route);
