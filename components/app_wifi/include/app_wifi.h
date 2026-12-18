// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "esp_err.h"
#include <stdint.h>

// One task owns the station from start through stop. Borrow validated, NUL-terminated
// WPA2/3 personal settings only until start returns. Always stop, even after failure.
esp_err_t app_wifi_start(const char *ssid, const char *password);
// Wait for an authenticated connection with a usable DHCP lease on the peer's subnet.
// A zero timeout checks the current lease once without sleeping.
esp_err_t app_wifi_wait_local(const char *peer_ipv4, uint32_t timeout_ms);
// Start/poll a fresh station-bound query for a validated computer name.
// Start with ticket 0. ESP_ERR_TIMEOUT means pending; otherwise the ticket
// is cleared and only ESP_OK sets peer to a canonical, on-subnet IPv4.
esp_err_t app_wifi_resolve(const char *name, uint32_t *ticket, char peer[16]);
void app_wifi_cancel_resolve(uint32_t ticket);
// Changes on association, lease replacement, or radio teardown.
uint32_t app_wifi_generation(void);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
// Poll the protected station and DHCP lease without assuming a local peer.
esp_err_t app_wifi_ready(void);
#endif
esp_err_t app_wifi_stop(void);
