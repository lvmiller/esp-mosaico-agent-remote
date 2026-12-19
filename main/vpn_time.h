// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Single worker, one connected UDP socket. No background synchronization.
bool vpn_time_send(const char *ipv4, uint16_t port, uint64_t nonce);
// Unix milliseconds (untrusted), 0 while pending, -1 on invalid reply or error.
int64_t vpn_time_read(void);
void vpn_time_close(void);
