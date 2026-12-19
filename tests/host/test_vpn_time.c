// SPDX-License-Identifier: Apache-2.0
#include "time_peer.h"

static void check(size_t length, int64_t expected)
{
    assert(vpn_time_read() == 0);
    answer(length);
    int64_t result = 0;
    for (int i = 0; i < 100 && !result; ++i) {
        if (i) poll(NULL, 0, 2);
        result = vpn_time_read();
    }
    assert(result == expected);
    vpn_time_close();
}

int main(void)
{
    query_time(); stamp(3944678400u); check(48, 1735689600500LL); // 2025-01-01
    query_time(); stamp(UINT32_MAX); check(48, 2085978495500LL);
    query_time(); stamp(0); check(48, 2085978496500LL); // February 2036, fractional second
    query_time(); stamp(2016466303u); check(48, 4102444799500LL);
    query_time(); stamp(2016466304u); check(48, -1);
    query_time(); stamp(3944678399u); check(48, -1);
    query_time(); check(48, -1); // unspecified timestamp
    query_time(); stamp(UINT32_MAX); check(47, -1);
    query_time(); stamp(UINT32_MAX); check(49, -1);
    query_time(); stamp(UINT32_MAX); reply[24] ^= 1; check(48, -1);
    query_time(); stamp(UINT32_MAX); reply[0] = 0xe4; check(48, -1);
    query_time(); stamp(UINT32_MAX); reply[0] = 0x23; check(48, -1);
    query_time(); stamp(UINT32_MAX); reply[0] = 0x0c; check(48, -1);
    query_time(); stamp(UINT32_MAX); reply[1] = 0; check(48, -1);
    query_time(); stamp(UINT32_MAX); reply[1] = 16; check(48, -1);
    query_time(); stamp(UINT32_MAX); memset(reply + 32, 0, 8); check(48, -1);
    query_time(); stamp(UINT32_MAX); memset(reply + 40, 0, 8); check(48, -1);
    query_time(); vpn_time_close(); answer(48);
    query_time(); stamp(3944678400u); check(48, 1735689600500LL);
}
