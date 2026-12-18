// SPDX-License-Identifier: Apache-2.0
#include "vpn_netif.h"
#include "lwip/tcpip.h"

// MicroLink inserts a zeroed interface by hand, bypassing netif_add's unique
// numbering. lwIP binds by name but TCP routes by num+1 on every transmission.
enum { WG_INDEX = 255 };
static struct netif *wireguard;
static void *client;

bool vpn_netif_claim(struct netif *n, void *owner)
{
    if (wireguard || netif_get_by_index(WG_INDEX) || n->name[0] != 'w' || n->name[1] != 'g')
        return false;
    n->num = WG_INDEX - 1;
    wireguard = n;
    client = owner;
    return true;
}

void vpn_netif_release(struct netif *n)
{
    if (wireguard == n) {
        wireguard = NULL;
        client = NULL;
    }
}

// lwIP skips occupied indices. On removal it aborts active and bound TCP
// PCBs for this source before unlinking, under the same core lock.
struct lookup { void *owner; uint32_t address; bool carrier; };
static void lookup_source(void *arg)
{
    struct lookup *q = arg;
    struct netif *n = wireguard;
    if (n && client == q->owner && netif_get_by_index(WG_INDEX) == n &&
        netif_find(VPN_IFNAME) == n && netif_is_up(n)) {
        q->address = lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(n)));
        q->carrier = netif_is_link_up(n);
    }
}

uint32_t vpn_netif_source(void *owner, bool *carrier)
{
    struct lookup q = {.owner = owner};
    if (tcpip_callback_wait(lookup_source, &q) != ERR_OK) return 0;
    *carrier = q.carrier;
    return q.address;
}
