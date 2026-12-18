// SPDX-License-Identifier: Apache-2.0
#include "vpn_route.h"
#include "vpn_netif.h"
#include "lwip/sockets.h"
#include "microlink_internal.h"
#include <string.h>

// Initialize the real client, not the network. No credential string, socket,
// provisioning service or login URL is accepted by this offline profile.
static void *prepare(const vpn_keys_t *keys)
{
    const microlink_config_t config = {.vault_keys = keys->private_key};
    return microlink_init(&config);
}

static bool stop(void *client)
{
    // IDLE is also reported on timeout. Only ESP_OK proves worker drainage.
    return microlink_stop(client) == ESP_OK;
}

static void destroy(void *client, vpn_keys_t *save)
{
    microlink_t *ml = client;
    if (save) {
        memcpy(save->private_key[0], ml->machine_private_key, 32);
        memcpy(save->private_key[1], ml->wg_private_key, 32);
        memcpy(save->private_key[2], ml->disco_private_key, 32);
    }
    microlink_destroy(ml);
}

static uint32_t source(void *client, bool *carrier)
{
    microlink_t *ml = client;
    EventBits_t bits = xEventGroupGetBits(ml->events);
    if (!microlink_is_connected(ml) || !(bits & ML_EVT_WG_READY) ||
        !(bits & ML_EVT_COORD_REGISTERED) || (bits & ML_EVT_SHUTDOWN_REQUEST)) return 0;
    uint32_t ip = vpn_netif_source(client, carrier);
    return ip == ml->vpn_ip && !ml_shutdown_requested(ml) ? ip : 0;
}

static bool peer_up(void *client, uint32_t peer)
{
    return ml_wg_mgr_peer_is_up(client, peer);
}

static vpn_request_t *request(void *client, uint32_t peer)
{
    microlink_t *ml = client;
    vpn_request_t *q = &ml->vpn_handshake;
    unsigned id = vpn_request_begin(q);
    if (!id || vpn_post_request(ml, ML_PEER_REQ_HANDSHAKE, peer, id) != ESP_OK) {
        vpn_request_cancel(q);
        return NULL;
    }
    return q;
}

static bool bind_device(int fd)
{
    struct ifreq iface = {.ifr_name = VPN_IFNAME};
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &iface, sizeof iface) == 0;
}

static bool bind_source(int fd, uint32_t ip)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(ip)};
    return bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0;
}

static int dial(int fd, uint32_t ip, uint16_t port)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(ip), .sin_port = htons(port)};
    return connect(fd, (struct sockaddr *)&addr, sizeof addr);
}

static const vpn_network_t network = {source, peer_up, request, bind_device, bind_source, dial};
const vpn_driver_t vpn_device = {prepare, stop, destroy, &network};
