// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "desk_vpn.h"
#include "vpn_session.h"

typedef struct {
    bool (*acquire)(void);
    void (*release)(void);
    desk_net_t (*ready)(void);
    uint32_t (*generation)(void);
    void (*detach)(const char *reason);
    bool (*query_time)(void);
} vpn_io_t;

// One board, one vault worker. Both arguments have application lifetime.
const desk_vpn_port_t *vpn_control_attach(vpn_session_t *session, const vpn_io_t *io);
void vpn_control_poll(void);
vpn_status_t vpn_control_lock(void);

// Dispatcher only. A NULL destination checks validity without copying.
bool vpn_control_code(uint64_t id, char out[256]);
void vpn_control_presented(uint64_t id);
void vpn_control_arm(void);
void vpn_control_cancel(void);
