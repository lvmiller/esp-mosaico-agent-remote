// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "remote.h"
#include "hermes_sessions.h"
#include "models.h"

typedef struct hermes hermes_t;
typedef struct { char instance[129], primary[513]; uint64_t epoch; bool interactive; } hm_scope_t;
typedef struct { const char *name, *profile, *source; } hm_preset_t;
typedef struct {
    uint64_t host, connection; // opaque host handle, unique connection epoch
    const char *label;
    const remote_state_t *owner;
    const hm_preset_t *presets;
    unsigned preset_count;
} hm_config_t;
typedef enum { HM_SCANNING, HM_AVAILABLE, HM_SEPARATE, HM_DENIED, HM_INCOMPLETE, HM_READ_ONLY } hm_status_t;
typedef struct {
    char name[65], id[513];
    uint64_t epoch;
    hm_status_t status;
    bool metadata_partial, can_create, can_submit, transcript, replay, models;
} hm_profile_t;
typedef struct {
    char role[24], text[512];
    bool partial, compaction;
} hm_message_t;
typedef struct {
    unsigned profile, count;
    char session[257];
    hm_message_t rows[8+64]; // Hermes keeps tool results with the last call.
    bool more, reset;
} hm_page_t;
typedef struct {
    char session[257];
    unsigned profile;
    uint64_t generation;
    bool running, queued, computer_only, once, deny;
} hm_session_t;
typedef enum { HM_SEND, HM_STOP, HM_ONCE, HM_DENY, HM_START_MODEL } hm_action_t;
typedef struct {
    uint64_t host, connection, epoch, revision, generation, expires;
    hm_action_t action;
    char label[REMOTE_HOST_LABEL], profile[65], session[257], prompt[257], instance[129];
    char text[REMOTE_TEXT+1], command[1024], consequence[512];
    hm_model_t model;
} hm_review_t;
typedef enum { HM_NONE, HM_SENDING, HM_ACCEPTED, HM_SETTLED, HM_FAILED, HM_UNKNOWN, HM_VIEW_ONLY } hm_outcome_t;
// Volatile only. Retain across a transport loss while unlocked, wipe on lock.
typedef struct {
    uint64_t host, epoch, sequence, owner_epoch;
    char instance[129];
    hm_action_t action;
    char profile[65], identity[513], session[257], replay[129];
    char submission[33], admission[257];
    hm_outcome_t outcome;
} hm_checkpoint_t;

// One owner; immutable config and controller outlive the link. Call tick before
// input. Receive borrows a writable, NUL-terminated WebSocket message. Mark
// the first partial write and the final write; no retransmission on failure.
hermes_t *hm_new(const hm_config_t *cfg, const hm_scope_t *scope, uint64_t now);
bool hm_tick(hermes_t *h, uint64_t now);
bool hm_receive(hermes_t *h, char *text, size_t size);
const char *hm_output(const hermes_t *h);
bool hm_written(hermes_t *h, bool complete);
void hm_disconnect(hermes_t *h);
void hm_free(hermes_t *h);

// Rows and pages are borrowed through the next adapter operation. Address by
// profile and public session ID, never a title or a mutable UI row number.
bool hm_idle(const hermes_t *h);
unsigned hm_profile_count(const hermes_t *h);
const hm_profile_t *hm_profile(const hermes_t *h, unsigned index);
const hermes_catalog_t *hm_catalog(const hermes_t *h, unsigned index);
bool hm_search(hermes_t *h, unsigned profile, const char *query);
bool hm_visibility(hermes_t *h, unsigned profile);
bool hm_history(hermes_t *h, unsigned profile, const char *session, bool older);
const hm_page_t *hm_page(const hermes_t *h);
bool hm_resume(hermes_t *h, unsigned profile, const char *session);
const hm_session_t *hm_current(const hermes_t *h);
bool hm_detach(hermes_t *h);
// Explicit inventory read, not a model call. Only one profile catalog is cached.
bool hm_model_options(hermes_t *h, unsigned profile);
const hm_models_t *hm_models(const hermes_t *h, unsigned profile);
void hm_clear_models(hermes_t *h);
bool hm_can_start_model(const hermes_t *h, unsigned profile);
// Bind the displayed choice to the profile and exact catalog revision.
// Confirmation rechecks authority and eligibility before a single create.
bool hm_prepare_model(hermes_t *h, unsigned profile, uint64_t revision, unsigned index, hm_review_t *out);
// Prepare the exact display, then confirm that unchanged display by touch only.
// Text is only for HM_SEND. All creation goes through hm_prepare_model.
bool hm_prepare(hermes_t *h, hm_action_t action, const char *text, hm_review_t *out);
bool hm_review_current(const hermes_t *h, const hm_review_t *shown);
void hm_cancel_review(hermes_t *h);
void hm_clear_history(hermes_t *h);
bool hm_confirm(hermes_t *h, const hm_review_t *shown);
hm_outcome_t hm_outcome(const hermes_t *h);
// Loss during a read-only model preflight cannot imply a delivered create.
bool hm_delivery_uncertain(const hermes_t *h);
bool hm_pending_receipt(const hermes_t *h);
bool hm_receipt(hermes_t *h);
bool hm_checkpoint(const hermes_t *h, hm_checkpoint_t *out);
bool hm_recover(hermes_t *h, const hm_checkpoint_t *saved);
