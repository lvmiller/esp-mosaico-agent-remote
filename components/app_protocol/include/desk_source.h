// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "panel.h"
#include "hermes.h"
#include "herdr.h"

// Worker-only. Borrow the current adapter, its config and a controller until destruction.
// owner->lock is REMOTE_OPEN; the worker keeps its monotonic now current and
// invalidates the owner on lock. Each source has its own owner. No GSP calls.
typedef struct desk_source desk_source_t;
typedef void (*desk_emit_t)(void *ctx, const panel_row_t *row);
struct desk_source {
    // Poll after stepping transport and before input. May process receipts or initiate requested reads.
    void (*poll)(desk_source_t *self);
    // Visit HOME/SESSIONS (session rows only), PRESETS or MODELS. No network side effects.
    void (*rows)(desk_source_t *self, remote_tab_t tab, desk_emit_t emit, void *ctx);
    // Open a row by exact stable ID and revision, never by title. Do not send a mutation here.
    bool (*open)(desk_source_t *self, const panel_row_t *row);
    // Called only for the active detail. Return false to return to the parent list.
    bool (*input)(desk_source_t *self, panel_key_t key, const char *text);
    // Render active detail into a zeroed panel, called repeatedly. No network or review creation here.
    void (*render)(desk_source_t *self, panel_t *out);
    // Drop drafts/reviews; detach on leaving an attached session. Pump remains active.
    void (*leave)(desk_source_t *self);
    void (*destroy)(desk_source_t *self);
    // Deferred communication status, distinct from connection state.
    bool sending;
    unsigned attention;
    const char *status; // short constant e.g. "Ready", "Scanning"; no private data
};

desk_source_t *desk_herdr(herdr_t *adapter, const herdr_config_t *config, remote_state_t *owner);
desk_source_t *desk_hermes(hermes_t *adapter, const hm_config_t *config, remote_state_t *owner);
