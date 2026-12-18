// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "vpn_live.h"
#include "vpn_live_control.h"

bool vpn_login_url(const char *url);
bool vpn_live_prepare(vpn_session_t *s, unsigned ticket, bool enroll);
vpn_control_reg_t vpn_live_register(void *owner, unsigned ticket, const char *body, size_t len, char url[256]);
void vpn_live_control_ready(void *owner, unsigned ticket);
void vpn_live_control_closing(void *owner, unsigned ticket);
void vpn_live_control_lost(void *owner, unsigned ticket);

#ifndef ESP_PLATFORM
bool vpn_live_map(void *owner, unsigned ticket, const char *body, size_t len, bool initial, bool delivered);
#endif
#endif
