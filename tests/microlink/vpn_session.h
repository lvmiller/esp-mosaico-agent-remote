// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "vault_vpn.h"
#include <stdatomic.h>

typedef struct {
    // Synchronously import the borrowed keys. Never retain a vault pointer.
    void *(*open)(const vpn_keys_t *keys);
    // Cancel reconnects and close sessions. False retains exclusive ownership
    // for another stop attempt. Never destroy until all workers have exited.
    bool (*stop)(void *client);
    void (*destroy)(void *client, vpn_keys_t *save);
    const struct vpn_network *network;
} vpn_driver_t;

typedef enum { VPN_ENROLL, VPN_RESUME } vpn_action_t;
typedef enum { VPN_APPROVE, VPN_REJECT, VPN_REMOTE_REVOKED } vpn_event_t;
typedef enum {
    VPN_CLOSED, VPN_PENDING, VPN_AUTHORIZED, VPN_DENIED, VPN_REVOKED, VPN_FORGOTTEN,
    VPN_DRAINING, VPN_STORAGE, VPN_BLOCKED, VPN_MISSING, VPN_EXISTS, VPN_FAILED, VPN_TIME_REQUIRED
} vpn_status_t;

typedef struct vpn_route vpn_route_t;

// Zero-initialize once. Only vpn_block, vpn_invalidate and vpn_allowed may
// cross tasks; all client and vault operations belong to the sole owner.
typedef struct {
    atomic_uint admission, eligible;
    unsigned generation;
    uint64_t epoch;
    app_vault_t *vault;
    const vpn_driver_t *driver;
    vpn_route_t *route;
    void *client;
    bool authorized, draining, uncertain;
} vpn_session_t;

bool vpn_unlock(vpn_session_t *s, app_vault_t *vault, uint64_t epoch, const vpn_driver_t *driver);
// Explicit local confirmation against a trusted UTC reference, not an RTC hint.
bool vpn_confirm_time(vpn_session_t *s, uint64_t epoch, int64_t utc);
// Explicit user action only. Deliver authenticated control results on the owner
// queue with the original ticket. Never infer authorization from CONNECTED.
vpn_status_t vpn_begin(vpn_session_t *s, uint64_t epoch, vpn_action_t action, unsigned *ticket);
// A producer MUST invalidate before queueing any denial or revocation. Stop
// joins producers, but their queued events can arrive after a new login.
void vpn_invalidate(vpn_session_t *s, unsigned ticket);
vpn_status_t vpn_result(vpn_session_t *s, unsigned ticket, vpn_event_t event);
bool vpn_allowed(const vpn_session_t *s, unsigned ticket);
vpn_status_t vpn_logout(vpn_session_t *s, uint64_t epoch);
vpn_status_t vpn_forget(vpn_session_t *s, uint64_t epoch);
// Deny immediately on either lock. Worker calls vpn_lock before closing the
// vault, and again without it while the result is VPN_DRAINING.
void vpn_block(vpn_session_t *s);
vpn_status_t vpn_lock(vpn_session_t *s);
