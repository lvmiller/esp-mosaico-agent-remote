// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "panel.h"
#include "app_vault.h"
#include "app_voice.h"

typedef struct desk desk_t;
typedef enum { DESK_WAIT, DESK_LOCAL, DESK_DENIED } desk_net_t;
typedef struct {
    bool (*start)(void);
    desk_net_t (*local)(const char *address);
    bool (*stop)(void);
    bool (*permitted)(void); // Optional revocation check, including inside SSH pumps.
    // Optional async lookup. Start with a zero ticket; return zero on completion.
    // DESK_LOCAL returns one canonical IPv4, which must still pass local().
    desk_net_t (*resolve)(const char *name, uint32_t *ticket, char peer[16]);
    void (*cancel_resolve)(uint32_t ticket);
    uint32_t (*generation)(void); // Changes when the Wi-Fi association or lease changes.
} desk_network_t;

// Single worker only. Vault borrowed until idle or free. No credential reads on idle.
desk_t *desk_new(app_vault_t *vault, const desk_network_t *net, uint64_t epoch, uint64_t now);
// Optional. Install once before accepting input. Signal is also read on the
// microphone worker and must immediately return MIC_CANCEL when locked.
void desk_set_mic(desk_t *d, const mic_port_t *mic, mic_signal_t (*signal)(void));
void desk_step(desk_t *d, uint64_t now, const panel_input_t *input);
const panel_t *desk_panel(const desk_t *d);
void desk_idle(desk_t *d);
bool desk_resume(desk_t *d, app_vault_t *vault, uint64_t epoch, uint64_t now);
void desk_counts(const desk_t *d, unsigned *online, unsigned *attention);
void desk_free(desk_t *d);
