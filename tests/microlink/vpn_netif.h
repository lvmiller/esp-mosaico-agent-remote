// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <lwip/netif.h>
#include <stdbool.h>
#include <stdint.h>

#define VPN_IFNAME "wg254"
// Called on tcpip_thread immediately before linking and unlinking, respectively.
bool vpn_netif_claim(struct netif *n, void *owner);
void vpn_netif_release(struct netif *n);
uint32_t vpn_netif_source(void *owner, bool *carrier);
