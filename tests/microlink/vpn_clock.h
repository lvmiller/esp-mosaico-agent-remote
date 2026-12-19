// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Range only, never evidence of trust. The local calendar supports 2025–2099.
static inline bool vpn_clock_sane(int64_t utc)
{
    return utc >= 1735689600 && utc < 4102444800LL;
}

// The sole vault owner sets UTC only with no client or workers present.
// Concurrent control, relay and SSH readers may only revoke trust.
bool vpn_clock_set(int64_t utc);
bool vpn_clock_ready(void);
int64_t vpn_uptime_ms(void);
int64_t vpn_wall_utc(void);
bool vpn_set_wall(int64_t utc);
