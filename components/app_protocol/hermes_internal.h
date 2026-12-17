// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "hermes.h"
#include "hermes_catalog.h"
#include <string.h>

enum { HM_PROFILES=16, HM_TOKENS=12288, HM_REVIEW_MS=30000, HM_CURSOR=1025, HM_MODELS_MS=60000 };
typedef enum {
    WAIT_READY, IDLE, PING, CAPABILITIES, ROSTER, DESCRIBE, LIVE, STORED, VISIBLE, INFO, HISTORY,
    MODEL_OPTIONS, MODEL_VERIFY_PROFILE, MODEL_VERIFY_OPTIONS,
    RESUME, REPLAY, RECOVER, REATTACH, DETACH, RECEIPT, SUBMIT, INTERRUPT, CREATE, APPROVE, ANSWER
} hm_call_t;
typedef struct {
    hm_profile_t info;
    hermes_catalog_t *catalog;
    char query[201];
    bool visible_scanned;
} hm_source_t;
typedef struct {
    char id[257], wire[257], command[1024], consequence[512];
    uint64_t expires;
} hm_prompt_t;
struct hermes {
    const hm_config_t *cfg;
    hm_scope_t scope;
    uint64_t now, owner_epoch, deadline, activity, revision, reviewed_until;
    unsigned next_id, count, selected, metadata;
    uint64_t observed, finished_generation;
    bool finished, failed;
    // A closed prompt cannot be resurrected by retransmission. Fail closed
    // when the bounded per-attachment record fills, never evict a live ID.
    struct { char id[257], wire[257]; uint64_t deadline; } decisions[16];
    unsigned decision_count;
    bool scanning, sent, started, reviewing, attached, page_valid, syncing, server_approval;
    hm_call_t call;
    hm_outcome_t outcome;
    hm_source_t sources[HM_PROFILES];
    hm_models_t *models;
    unsigned model_profile;
    hm_model_t model_pick; // Preflight choice, then creation metadata for the current attachment.
    hm_page_t page;
    char cursor[HM_CURSOR];
    hm_session_t session;
    hm_checkpoint_t checkpoint;
    char subscription[257], action_id[257];
    hm_review_t review;
    hm_prompt_t prompt;
    char output[4097];
    json_t tokens[HM_TOKENS];
};
static inline bool same_text(const char *a,const char *b) { return a && b && !strcmp(a,b); }
static inline const char *str(const json_t *v,const char *key) { return string(field(v,key)); }
static inline bool present(const json_t *v) { return v && !is(v,'n'); }
static inline bool boolean(const json_t *v) { return is(v,'t') || is(v,'f'); }
static inline bool has(const json_t *list,const char *value)
{
    if (is(list,'[')) EACH_VALUE(v,list) if (same_text(string(v),value)) return true;
    return false;
}
bool hm_open(const hermes_t *h);
bool hm_plain(const char *s,size_t capacity,bool lines);
bool hm_token(const char *s,size_t capacity);
bool hm_copy(char *dst,size_t capacity,const char *src);
bool hm_quote(char *dst,size_t capacity,const char *src);
bool hm_queue(hermes_t *h,hm_call_t call,const char *method,const char *format,...)
    __attribute__((format(printf,4,5)));
bool hm_control_result(hermes_t *h,hm_call_t call,const json_t *r,const char *error);
bool hm_parse_models(hm_models_t *out,const json_t *result);
bool hm_same_model(const hm_model_t *a,const hm_model_t *b);
bool hm_event(hermes_t *h,const json_t *event);
bool hm_request(hermes_t *h,const json_t *frame);
void hm_invalidate(hermes_t *h);
void hm_clear_prompt(hermes_t *h);
