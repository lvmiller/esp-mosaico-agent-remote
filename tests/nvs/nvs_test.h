// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "app_vault.h"

// Single worker. The receipt binds both encrypted banks and their selector.
// NULL means success; failures are fixed labels, never stored values.
const char *nvs_test_stage(app_vault_store_t store, uint8_t receipt[32]);
const char *nvs_test_verify(app_vault_store_t store, const uint8_t receipt[32]);

#ifdef ESP_PLATFORM
void nvs_test_start(void);
#endif
