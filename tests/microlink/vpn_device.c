// SPDX-License-Identifier: Apache-2.0
#include "vpn_session.h"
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

const vpn_driver_t vpn_device = {prepare, stop, destroy};
