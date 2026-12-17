// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "app_scan.h"

// The worker holds one reference; a submitted frame holds a second until
// GSP replaces or stops it. No camera or decoder pointer leaves the worker.
typedef struct {
    unsigned owners;
    uint16_t pixels[APP_SCAN_HEIGHT][APP_SCAN_WIDTH];
} scan_buffer_t;

// All state operations are serialized by the caller. Only the worker may
// finish an admitted scan, and only after its camera and buffers are released.
typedef struct {
    enum { SCAN_IDLE, SCAN_ACTIVE, SCAN_STOPPING, SCAN_READY } phase;
    app_scan_result_t result;
    bool fault;
    scan_buffer_t *pending;
    size_t length;
    char payload[APP_SCAN_MAX + 1];
} scan_state_t;

static inline bool scan_writable(const scan_state_t *scan, const scan_buffer_t *buf)
{
    return scan->phase == SCAN_ACTIVE && !scan->pending && buf->owners == 1;
}

static inline scan_buffer_t *scan_take(scan_state_t *scan)
{
    scan_buffer_t *buf = scan->pending;
    if (!buf || scan->phase != SCAN_ACTIVE) return NULL;
    scan->pending = NULL;
    ++buf->owners;
    return buf;
}

static inline bool scan_drop(scan_buffer_t *buf)
{
    return --buf->owners == 0;
}

static inline bool scan_state_idle(const scan_state_t *scan)
{
    return scan->phase == SCAN_IDLE || scan->phase == SCAN_READY;
}

static inline void scan_state_clear(scan_state_t *scan)
{
    memset(scan->payload, 0, scan->length);
    scan->length = 0;
    scan->pending = NULL;
    scan->phase = SCAN_IDLE;
}

static inline bool scan_state_begin(scan_state_t *scan)
{
    if (scan->fault || !scan_state_idle(scan)) return false;
    scan_state_clear(scan);
    scan->phase = SCAN_ACTIVE;
    return true;
}

static inline void scan_state_cancel(scan_state_t *scan)
{
    scan->pending = NULL;
    if (scan->phase == SCAN_ACTIVE) scan->phase = SCAN_STOPPING;
    else if (scan->phase == SCAN_READY) scan_state_clear(scan);
}

static inline void scan_state_fault(scan_state_t *scan)
{
    scan_state_cancel(scan);
    scan->fault = true;
}

static inline void scan_state_finish(scan_state_t *scan, app_scan_result_t result,
                                     const char *payload, size_t length)
{
    if (scan->phase == SCAN_STOPPING) {
        scan->phase = SCAN_IDLE;
        return;
    }
    if (result == APP_SCAN_FOUND) {
        memcpy(scan->payload, payload, length);
        scan->length = length;
    }
    scan->result = result;
    scan->phase = SCAN_READY;
}

static inline app_scan_result_t scan_state_poll(scan_state_t *scan, char out[APP_SCAN_MAX + 1])
{
    if (scan->phase != SCAN_READY) return APP_SCAN_WAIT;
    const app_scan_result_t result = scan->result;
    if (result == APP_SCAN_FOUND) {
        memcpy(out, scan->payload, scan->length);
        out[scan->length] = '\0';
    }
    scan_state_clear(scan);
    return result;
}

static inline bool scan_payload_valid(const uint8_t *payload, int length)
{
    if (length < 1 || length > APP_SCAN_MAX) return false;
    for (int i = 0; i < length; ++i) {
        if (payload[i] < 0x20 || payload[i] > 0x7e) return false;
    }
    return true;
}

// The left camera is mounted clockwise. Rotate the preview back 90 degrees
// while sampling pixel centers; leave the 640x360 decoder plane untouched.
static inline void scan_scale_preview(scan_buffer_t *buf, const uint8_t *gray)
{
    enum { W = 640, H = 360, GUIDE = 202 };
    _Static_assert(APP_SCAN_HEIGHT * H == APP_SCAN_WIDTH * W, "Upright camera aspect ratio");
    for (unsigned y = 0; y < APP_SCAN_HEIGHT; ++y) {
        const unsigned sx = W - 1 - (2 * y + 1) * W / (2 * APP_SCAN_HEIGHT);
        for (unsigned x = 0; x < APP_SCAN_WIDTH; ++x) {
            const unsigned sy = (2 * x + 1) * H / (2 * APP_SCAN_WIDTH);
            const uint16_t v = gray[sy * W + sx];
            buf->pixels[y][x] = ((v >> 3) << 11) | ((v >> 2) << 5) | (v >> 3);
        }
    }
    // A dark outline keeps the mint brackets legible against white paper.
    for (unsigned dy = 0; dy < 25; ++dy) {
        for (unsigned dx = 0; dx < 25; ++dx) {
            if (dx >= 5 && dy >= 5) continue;
            const uint16_t color = dx && dy && dx < 24 && dy < 24 &&
                                   (dx < 4 || dy < 4) ? 0x877a : 0x10c3;
            unsigned x = (APP_SCAN_WIDTH - GUIDE) / 2 + dx;
            unsigned y = (APP_SCAN_HEIGHT - GUIDE) / 2 + dy;
            unsigned right = APP_SCAN_WIDTH - 1 - x, bottom = APP_SCAN_HEIGHT - 1 - y;
            buf->pixels[y][x] = buf->pixels[y][right] = color;
            buf->pixels[bottom][x] = buf->pixels[bottom][right] = color;
        }
    }
}

// Cover the full field of view, downsampling by two in both axes. Each
// UYVY quartet is U/Y0/V/Y1; only read Y0 from each pair of pixels.
static inline bool scan_copy_luma(uint8_t *gray, const uint8_t *uyvy, size_t bytes,
                                  size_t width, size_t height, size_t stride)
{
    if (width == 0 || height == 0 || ((width | height) & 1) || width > SIZE_MAX / 2) return false;
    const size_t row_bytes = 2 * width;
    if (!stride) stride = row_bytes;
    if (stride < row_bytes || bytes < row_bytes || (bytes - row_bytes) / stride < height - 1) return false;
    for (size_t y = 0; y < height; y += 2) {
        const uint8_t *row = uyvy + y * stride;
        for (size_t x = 1; x < row_bytes; x += 4) *gray++ = row[x];
    }
    return true;
}
