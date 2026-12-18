// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_vault.h"

// In order: machine, WireGuard, DISCO. Private to the sole vault worker.
typedef struct {
    uint8_t private_key[3][32];
} vpn_keys_t;

// Enrollment requires absence. Resume consumes a saved identity durably before
// returning it. The caller must erase the result immediately after client init.
app_vault_result_t app_vault_vpn_take(app_vault_t *vault, bool enroll, vpn_keys_t *out);
// NULL writes a verified, authenticated tombstone. Never retry an uncertain save.
app_vault_result_t app_vault_vpn_save(app_vault_t *vault, const vpn_keys_t *keys);
