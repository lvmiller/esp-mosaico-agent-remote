// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stdint.h>

enum { APP_SCAN_MAX = 192 };
typedef enum { APP_SCAN_WAIT, APP_SCAN_FOUND, APP_SCAN_UNAVAILABLE, APP_SCAN_INVALID } app_scan_result_t;

// One immutable local-display frame. Release exactly once, even on queue rejection.
enum { APP_SCAN_WIDTH = 216, APP_SCAN_HEIGHT = 384 };
typedef struct {
    const uint16_t *pixels;
    void (*release)(void *ctx);
    void *ctx;
} app_scan_preview_t;

bool app_scan_take_preview(app_scan_preview_t *out);
// Admit one scan. Returns false while a previous scan still owns resources.
bool app_scan_begin(void);
// Consume a terminal result once, after teardown. Only FOUND writes out.
app_scan_result_t app_scan_poll(char out[APP_SCAN_MAX + 1]);
// Suppress any pending result and request teardown, without waiting for it.
void app_scan_cancel(void);
// No camera/DMA/decoder resources remain. GSP releases its own display leases.
bool app_scan_idle(void);
// Latched after repeated release errors; power off before further use.
bool app_scan_fault(void);
