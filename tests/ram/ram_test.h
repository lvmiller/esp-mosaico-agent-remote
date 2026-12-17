// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t create_us, generate_us, reject_us, unlock_us, import_us;
    unsigned imported;
    bool wrong_rejected;
} ram_result_t;

// Single caller after app_ssh_init. Returns a fixed failure label, or NULL on success.
const char *ram_test_run(ram_result_t *result);

#ifdef ESP_PLATFORM
// Start once after UI and recovery startup. USB reads never start or restart work.
void ram_test_start(bool ssh_ready);
#endif
