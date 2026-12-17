// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "app_ssh.h"

typedef struct {
    const char *address;
    uint16_t ports[2];
    uint8_t pins[2][32];
} net_target_t;

typedef struct {
    unsigned authenticated, rounds, peer, ssh_error;
    uint32_t login_ms[2], overlap_ms;
} net_result_t;

// Consume two fresh identities. The first failure aborts both sessions.
const char *net_test_run(const net_target_t *target, app_ssh_keypair_t identities[2],
                         uint32_t (*clock_ms)(void), void (*pause_step)(void), net_result_t *result);
void net_test_start(bool ssh_ready);
