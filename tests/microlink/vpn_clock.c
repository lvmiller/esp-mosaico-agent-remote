// SPDX-License-Identifier: Apache-2.0
#include "vpn_clock.h"
#include <stdatomic.h>
#ifdef ESP_PLATFORM
#include <esp_timer.h>
#include <sys/time.h>
#include <time.h>

int64_t vpn_uptime_ms(void) { return esp_timer_get_time() / 1000; }
int64_t vpn_wall_utc(void) { return time(NULL); }
bool vpn_set_wall(int64_t utc)
{
    struct timeval value = {.tv_sec = utc};
    return value.tv_sec == utc && settimeofday(&value, NULL) == 0;
}
#endif

// Immutable during a client lifetime. Sessions cannot be started until
// the owner has confirmed UTC on this boot; neither RTC nor SNTP grants it.
static int64_t confirmed_utc, confirmed_ms;
static atomic_bool trusted;
static atomic_uint elapsed_ms;

static bool sane(int64_t utc)
{
    return utc >= 1735689600 && utc < 4102444800LL; // 2025 through 2099
}

bool vpn_clock_set(int64_t utc)
{
    atomic_store(&trusted, false);
    if (!sane(utc) || !vpn_set_wall(utc)) return false;
    confirmed_ms = vpn_uptime_ms();
    confirmed_utc = utc;
    if (confirmed_ms < 0) return false;
    atomic_store(&elapsed_ms, 0);
    atomic_store(&trusted, true);
    return vpn_clock_ready();
}

bool vpn_clock_ready(void)
{
    if (!atomic_load(&trusted)) return false;
    // Sample after loading the high-water mark. A concurrent later reader
    // wins the CAS; resample rather than treating scheduling as a rollback.
    unsigned previous = atomic_load(&elapsed_ms);
    for (;;) {
        int64_t now = vpn_uptime_ms();
        if (now < confirmed_ms || now - confirmed_ms >= 86400000) break;
        unsigned elapsed = (unsigned)(now - confirmed_ms);
        if (elapsed < previous) break;
        if (elapsed != previous && !atomic_compare_exchange_strong(&elapsed_ms, &previous, elapsed)) continue;
        int64_t wall = vpn_wall_utc();
        if (!sane(wall)) break;
        int64_t skew = wall - confirmed_utc - elapsed / 1000;
        if (skew >= -2 && skew <= 2) return atomic_load(&trusted);
        break;
    }
    atomic_store(&trusted, false);
    return false;
}
