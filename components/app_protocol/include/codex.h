// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "remote.h"

typedef struct codex codex_t;
typedef enum { CX_DISCOVERING, CX_SIGN_IN, CX_READY, CX_STARTING, CX_RUNNING,
               CX_STOPPING, CX_COMPLETE, CX_INTERRUPTED, CX_FAILED, CX_UNKNOWN } cx_state_t;
typedef enum { CX_NO_AUTH, CX_CHATGPT, CX_API_KEY } cx_auth_t;

// Single owner. The remote state outlives this link. False from tick/feed/written
// requires disconnect (do not reopen or replay this link's work).
codex_t *cx_new(const remote_state_t *owner, const char *workspace, uint64_t now);
void cx_free(codex_t *cx);
bool cx_tick(codex_t *cx, uint64_t now);
bool cx_feed(codex_t *cx, const uint8_t *bytes, size_t size);
// Borrowed NUL-terminated suffix of one NDJSON frame, including the newline.
// Report exactly the number of bytes sent before asking for the next suffix.
const char *cx_output(const codex_t *cx);
bool cx_written(codex_t *cx, size_t n);
cx_state_t cx_state(const codex_t *cx);
cx_auth_t cx_auth(const codex_t *cx);
unsigned cx_count(const codex_t *cx);
const char *cx_model(const codex_t *cx, unsigned index);
const char *cx_text(const codex_t *cx);
const char *cx_status(const codex_t *cx);
// Explicit choice starts one ephemeral run; a new run needs a new connection.
bool cx_start(codex_t *cx, unsigned index, const char *text);
bool cx_interrupt(codex_t *cx);
