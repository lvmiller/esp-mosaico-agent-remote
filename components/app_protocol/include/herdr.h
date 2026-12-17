// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "remote.h"

typedef struct herdr herdr_t;
typedef enum { HERDR_RPC, HERDR_EVENTS } herdr_lane_t;
typedef struct { const char *name, *command; } herdr_preset_t;
typedef struct {
    uint64_t host, instance; // new nonzero instance on every connection, even to the same Core
    const char *label, *core_id;
    // Optional, explicitly trusted direct agent (single executable, no shell or recovery).
    // These are operator policy, never strings taken from Core advertisements.
    const char *agent_path, *agent_app;
    const herdr_preset_t *presets;
    unsigned preset_count;
} herdr_config_t;

typedef struct {
    remote_event_t event;
    bool started_without_message;
} herdr_receipt_t;

// One worker. Immutable config and strings outlive the adapter. Monotonic milliseconds.
herdr_t *herdr_create(const herdr_config_t *config, uint64_t now);
bool herdr_tick(herdr_t *h, uint64_t now);
// A false I/O result is terminal. Close both channels and use a new instance.
const char *herdr_output(const herdr_t *h, herdr_lane_t lane);
bool herdr_written(herdr_t *h, herdr_lane_t lane, size_t bytes);
bool herdr_feed(herdr_t *h, herdr_lane_t lane, const uint8_t *data, size_t size);
// Borrowed until the next step; NULL invalidates any previously presented review.
const remote_snapshot_t *herdr_view(const herdr_t *h);
// On a dedicated idle monitor, consume the fresh inventory as an anonymous count.
void herdr_idle_counts(herdr_t *h, unsigned *attention);
bool herdr_read(herdr_t *h, remote_id_t target);
// Only after touch confirmation. On success, consumes REMOTE_SUBMIT and borrows
// the same-worker controller through the receipt or disconnect. Lock must close
// the link. Apply the result once; never replay an uncertain request.
bool herdr_submit(herdr_t *h, remote_state_t *owner, const remote_request_t *confirmed);
bool herdr_take_receipt(herdr_t *h, herdr_receipt_t *out);
void herdr_disconnect(herdr_t *h);
void herdr_destroy(herdr_t *h);
