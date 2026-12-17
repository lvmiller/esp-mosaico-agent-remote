// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { WIFI_DNS_PACKET = 512 };
typedef enum { WIFI_DNS_IGNORE, WIFI_DNS_MATCH, WIFI_DNS_REJECT } wifi_dns_reply_t;

// Host-order addresses. Same rule for literal IPs, resolved peers and the DNS server.
bool wifi_peer_allowed(uint32_t station, uint32_t mask, uint32_t peer);
size_t wifi_dns_query(uint8_t packet[WIFI_DNS_PACKET], uint16_t id, const char *name, bool recurse);
// A fresh transaction's candidate starts at zero. Keep it across replies to
// reject ambiguity regardless of packet ordering. Addresses are in network order.
wifi_dns_reply_t wifi_dns_reply(const uint8_t *packet, size_t size, uint16_t id,
                                const char *name, uint32_t min_ttl, uint32_t *peer);
