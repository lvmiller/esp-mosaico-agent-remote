// SPDX-License-Identifier: Apache-2.0
#include "vpn_session.h"
#include "vpn_clock.h"
#include "vpn_route.h"
#include <limits.h>

// Admission: 0 = unlocked/no grant, ticket = admitted, UINT_MAX = locked.
// A late worker cannot race a lock back to an authorized state.
void vpn_block(vpn_session_t *s)
{
    atomic_store(&s->admission, UINT_MAX);
}

void vpn_invalidate(vpn_session_t *s, unsigned ticket)
{
    atomic_compare_exchange_strong(&s->eligible, &ticket, 0);
}

bool vpn_allowed(const vpn_session_t *s, unsigned ticket)
{
    return ticket && ticket != UINT_MAX && atomic_load(&s->admission) == ticket &&
           atomic_load(&s->eligible) == ticket && vpn_clock_ready();
}

bool vpn_unlock(vpn_session_t *s, app_vault_t *vault, uint64_t epoch, const vpn_driver_t *driver)
{
    if (!vault || s->vault || s->client || epoch <= s->epoch) return false;
    s->vault = vault;
    s->epoch = epoch;
    s->driver = driver;
    atomic_store(&s->admission, 0);
    return true;
}

static bool unlocked(const vpn_session_t *s, uint64_t epoch)
{
    return s->vault && s->epoch == epoch && atomic_load(&s->admission) != UINT_MAX;
}

bool vpn_confirm_time(vpn_session_t *s, uint64_t epoch, int64_t utc)
{
    return unlocked(s, epoch) && !s->client && !s->uncertain && vpn_clock_set(utc);
}

static void erase(vpn_keys_t *keys)
{
    volatile uint8_t *p = (volatile uint8_t *)keys;
    for (size_t i = 0; i < sizeof(*keys); ++i) p[i] = 0;
}

static vpn_status_t finish(vpn_session_t *s, bool retain)
{
    if (!s->client) return VPN_CLOSED;
    unsigned expected = s->generation;
    atomic_compare_exchange_strong(&s->admission, &expected, 0);
    bool authorized = s->authorized;
    s->authorized = false;
    s->draining = true;
    vpn_route_stop(s);
    if (!s->driver->stop(s->client)) return VPN_DRAINING;

    // Producers have now exited. A terminal event signalled during stop
    // vetoes saving even if the owner hasn't consumed its notification yet.
    unsigned eligible = atomic_exchange(&s->eligible, 0);
    bool save = retain && authorized && eligible == s->generation;
    vpn_keys_t keys;
    s->driver->destroy(s->client, save ? &keys : NULL);
    s->client = NULL;
    s->draining = false;
    if (save) {
        s->uncertain = app_vault_vpn_save(s->vault, &keys) != APP_VAULT_OK;
        erase(&keys);
        if (s->uncertain) return VPN_STORAGE;
    }
    return VPN_CLOSED;
}

vpn_status_t vpn_begin(vpn_session_t *s, uint64_t epoch, vpn_action_t action, unsigned *ticket)
{
    if (!unlocked(s, epoch) || s->client || s->uncertain || !ticket || s->generation == UINT_MAX - 1 ||
        (action != VPN_ENROLL && action != VPN_RESUME)) return VPN_BLOCKED;
    if (!vpn_clock_ready()) return VPN_TIME_REQUIRED;
    vpn_keys_t keys;
    app_vault_result_t rc = app_vault_vpn_take(s->vault, action == VPN_ENROLL, &keys);
    if (rc == APP_VAULT_MISSING) return VPN_MISSING;
    if (rc == APP_VAULT_EXISTS) return VPN_EXISTS;
    if (rc != APP_VAULT_OK) {
        s->uncertain = true;
        return VPN_STORAGE;
    }
    if (unlocked(s, epoch)) s->client = s->driver->open(&keys);
    erase(&keys);
    if (!unlocked(s, epoch)) {
        vpn_status_t rc_stop = finish(s, false);
        return rc_stop == VPN_CLOSED ? VPN_BLOCKED : rc_stop;
    }
    if (!s->client) return VPN_FAILED;
    *ticket = ++s->generation;
    atomic_store(&s->eligible, *ticket);
    return VPN_PENDING;
}

vpn_status_t vpn_result(vpn_session_t *s, unsigned ticket, vpn_event_t event)
{
    if (!ticket || !s->client || s->draining || ticket != s->generation) return VPN_BLOCKED;
    if (event == VPN_APPROVE) {
        unsigned expected = 0;
        if (atomic_load(&s->eligible) != ticket ||
            !atomic_compare_exchange_strong(&s->admission, &expected, ticket) ||
            !vpn_allowed(s, ticket)) return VPN_BLOCKED;
        s->authorized = true;
        return VPN_AUTHORIZED;
    }
    // Even a denial racing the lock must prevent the identity being re-sealed.
    vpn_status_t rc = finish(s, false);
    if (rc != VPN_CLOSED) return rc;
    return event == VPN_REMOTE_REVOKED ? VPN_REVOKED : VPN_DENIED;
}

vpn_status_t vpn_logout(vpn_session_t *s, uint64_t epoch)
{
    if (!unlocked(s, epoch)) return VPN_BLOCKED;
    return finish(s, true);
}

vpn_status_t vpn_forget(vpn_session_t *s, uint64_t epoch)
{
    if (!unlocked(s, epoch)) return VPN_BLOCKED;
    vpn_status_t rc = finish(s, false);
    if (rc != VPN_CLOSED) return rc;
    s->uncertain = app_vault_vpn_save(s->vault, NULL) != APP_VAULT_OK;
    return s->uncertain ? VPN_STORAGE : VPN_FORGOTTEN;
}

vpn_status_t vpn_lock(vpn_session_t *s)
{
    vpn_block(s);
    vpn_status_t rc = finish(s, true);
    s->vault = NULL;
    return s->uncertain && rc == VPN_CLOSED ? VPN_STORAGE : rc;
}
