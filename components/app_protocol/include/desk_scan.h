// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_scan.h"
#include "desk.h"

// Single worker, like desk_set_mic. A canceled scan cannot supply a later result.
typedef struct {
    bool (*begin)(void);
    app_scan_result_t (*poll)(char out[APP_SCAN_MAX+1]);
    void (*cancel)(void);
} desk_scanner_t;

void desk_set_scanner(desk_t *d, const desk_scanner_t *scanner);
