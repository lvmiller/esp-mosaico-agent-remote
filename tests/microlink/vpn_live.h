// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "vpn_session.h"

typedef struct {
    bool approved, connected, reconnecting, denied;
    unsigned challenge; // Never reused, including across attempts.
    char url[256];
} vpn_live_state_t;

// Sole vault owner. Start only the client already prepared by vpn_begin.
bool vpn_live_start(vpn_session_t *s, unsigned ticket, bool enroll);
bool vpn_live_read(vpn_session_t *s, unsigned ticket, vpn_live_state_t *out);
bool vpn_live_current_code(unsigned id);
bool vpn_live_peer(vpn_session_t *s, unsigned ticket, uint32_t ip, uint8_t key[32]);
bool vpn_live_match(vpn_session_t *s, unsigned ticket, uint32_t ip, const uint8_t key[32]);

// Nonzero for a matching, installed peer. Changes after loss of this binding,
// even if the same key and address reappear before the owner next polls.
uint64_t vpn_live_binding(vpn_session_t *s, unsigned ticket, uint32_t source, uint32_t ip, const uint8_t key[32]);
#endif
