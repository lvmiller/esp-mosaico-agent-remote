// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <limits.h>
#include <stdatomic.h>
#include <stdbool.h>

// One outstanding route per client. Queue entries hold a number, never a
// pointer into a route that might be closed before the WG task consumes it.
typedef struct {
    unsigned next; // vault owner only
    atomic_uint reply;
} vpn_request_t;

enum { VPN_WAITING, VPN_ACCEPTED, VPN_REFUSED };

static inline unsigned vpn_request_begin(vpn_request_t *q)
{
    if (q->next > UINT_MAX - 4) return 0;
    q->next += 4;
    atomic_store(&q->reply, q->next);
    return q->next;
}

static inline void vpn_request_complete(vpn_request_t *q, unsigned id, bool ok)
{
    unsigned result = id | (ok ? VPN_ACCEPTED : VPN_REFUSED);
    atomic_compare_exchange_strong(&q->reply, &id, result);
}

static inline void vpn_request_cancel(vpn_request_t *q)
{
    atomic_store(&q->reply, 0);
}
