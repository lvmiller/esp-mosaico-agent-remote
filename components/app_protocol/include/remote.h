// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { REMOTE_CAPACITY = 16, REMOTE_TEXT = 128, REMOTE_IDLE_MS = 300000, REMOTE_STALE_MS = 60000 };
// 20-byte login, '@', 45-byte host, ':', decimal port and NUL.
enum { REMOTE_HOST_LABEL = 73 };
typedef enum { REMOTE_HARD, REMOTE_IDLE, REMOTE_OPEN } remote_lock_t;
typedef enum { REMOTE_HOME, REMOTE_SESSIONS, REMOTE_PRESETS, REMOTE_MODELS, REMOTE_HOSTS } remote_tab_t;
typedef enum { REMOTE_REVIEW, REMOTE_WORKING, REMOTE_READY, REMOTE_DONE, REMOTE_DENIED,
               REMOTE_OFFLINE, REMOTE_AVAILABLE, REMOTE_UNAVAILABLE } remote_status_t;
typedef enum { REMOTE_VIEW, REMOTE_REPLY, REMOTE_START, REMOTE_STOP } remote_operation_t;
typedef enum { REMOTE_NONE, REMOTE_SENDING, REMOTE_ACCEPTED, REMOTE_INTERRUPTED,
               REMOTE_FAILED, REMOTE_UNKNOWN } remote_outcome_t;

// Opaque, nonzero handles assigned by an adapter, never labels, rows or PIDs.
// instance identifies a connection; birth distinguishes reused session IDs.
typedef struct { uint64_t host, instance, profile, session, birth; } remote_id_t;
typedef struct {
    remote_id_t id;
    uint64_t revision, updated_ms;
    remote_tab_t tab; // HOME and SESSIONS both mean a session, not two copies
    remote_status_t status;
    remote_operation_t capability;
    bool partial;
    char host[REMOTE_HOST_LABEL], source[24], title[56], body[512];
} remote_item_t;

typedef struct {
    unsigned count, online;
    remote_item_t items[REMOTE_CAPACITY];
} remote_snapshot_t;

typedef struct {
    remote_operation_t kind;
    remote_id_t target;
    uint64_t epoch, revision;
    char text[REMOTE_TEXT + 1];
} remote_action_t;
typedef struct { remote_action_t action; uint64_t serial; } remote_request_t;

typedef struct {
    remote_lock_t lock;
    bool awake, usb, fresh, alert;
    unsigned online, attention;
    uint64_t now, input_ms, epoch, sequence, serial;
    remote_outcome_t outcome;
    struct { remote_id_t id; uint64_t revision; } attempts[REMOTE_CAPACITY];
    remote_snapshot_t data;
    uint8_t order[REMOTE_CAPACITY];
} remote_state_t;

typedef struct {
    enum { REMOTE_TICK, REMOTE_POWER, REMOTE_TOUCH, REMOTE_UNLOCK, REMOTE_LOCK,
           REMOTE_COUNTS, REMOTE_SNAPSHOT, REMOTE_SUBMIT, REMOTE_RESULT } kind;
    uint64_t now, epoch, sequence;
    bool usb;
    unsigned online, attention;
    remote_outcome_t outcome;
    const remote_snapshot_t *snapshot;
    const remote_request_t *request;
} remote_event_t;

// One owner. Initial zero state is hard-locked. Feed monotonic ticks before input.
// A consumed wake tap returns false. Events and snapshot pointers are borrowed.
bool remote_apply(remote_state_t *state, const remote_event_t *event);
bool remote_prepare(const remote_state_t *state, const remote_action_t *action, remote_request_t *out);
const remote_item_t *remote_find(const remote_state_t *state, remote_id_t id);
const remote_item_t *remote_row(const remote_state_t *state, remote_tab_t tab, unsigned row);
void remote_clear(void *buffer, size_t size);
