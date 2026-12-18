// SPDX-License-Identifier: Apache-2.0
#include "vpn_clock.h"
#include <assert.h>

static int64_t wall = 1800000000, ticks = 10000;
static bool fail;
int64_t vpn_uptime_ms(void) { return ticks; }
int64_t vpn_wall_utc(void) { return wall; }
bool vpn_set_wall(int64_t utc) { if (fail) return false; wall = utc; return true; }

int main(void)
{
    assert(!vpn_clock_ready()); // plausible RTC on a cold boot is not proof
    assert(!vpn_clock_set(1735689599) && !vpn_clock_set(4102444800LL));
    assert(vpn_clock_set(1735689600));
    ++wall;
    ticks += 1000;
    assert(vpn_clock_ready());
    wall += 2;
    assert(vpn_clock_ready());
    ++wall;
    assert(!vpn_clock_ready());
    wall -= 3;
    assert(!vpn_clock_ready()); // an excursion is latched
    assert(vpn_clock_set(1800000000));
    wall -= 3;
    assert(!vpn_clock_ready());
    assert(vpn_clock_set(1800000000));
    --ticks;
    assert(!vpn_clock_ready());
    assert(vpn_clock_set(1800000000));
    ticks += 60000;
    wall += 60;
    assert(vpn_clock_ready());
    ticks -= 1000; // still above confirmation, within permitted wall skew
    assert(!vpn_clock_ready());
    assert(vpn_clock_set(1800000000));
    ticks += 86399999;
    wall += 86399;
    assert(vpn_clock_ready());
    ++ticks;
    ++wall;
    assert(!vpn_clock_ready());
    assert(vpn_clock_set(4102444799LL));
    fail = true;
    assert(!vpn_clock_set(1800000000) && !vpn_clock_ready());
}
