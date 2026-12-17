// SPDX-License-Identifier: Apache-2.0
#include "desk_source.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum { READ_NEEDED, READ_PENDING, READ_CURRENT, READ_FAILED } read_state_t;
typedef enum { NO_NOTICE, TARGET_CHANGED, INVALID_TEXT, NOT_SUBMITTED } notice_t;

typedef struct {
    remote_id_t target;
    char title[sizeof(((remote_item_t *)0)->title)];
    panel_kind_t kind;
    read_state_t read;
    uint64_t read_revision;
    remote_action_t action;
    remote_operation_t submitted;
    remote_outcome_t outcome;
    notice_t notice;
    bool no_first_message;
} detail_t;

typedef struct {
    desk_source_t api;
    herdr_t *core;
    const herdr_config_t *config;
    remote_state_t *owner;
    uint64_t view_revision;
    bool view_present, ready;
    detail_t detail;
} desk_herdr_t;

static bool same_id(remote_id_t a, remote_id_t b)
{
    return a.host == b.host && a.instance == b.instance && a.profile == b.profile &&
           a.session == b.session && a.birth == b.birth;
}

static const remote_item_t *current(const desk_herdr_t *d, remote_id_t id)
{
    if (!d->ready) return NULL;
    const remote_item_t *item = remote_find(d->owner, id);
    return item && d->owner->now - item->updated_ms < REMOTE_STALE_MS ? item : NULL;
}

static void snapshot(desk_herdr_t *d, const remote_snapshot_t *view)
{
    // Inventory may disappear during an event gap or while collecting a write
    // receipt. The adapter still borrows the reviewed reducer row until it settles.
    if (d->owner->outcome == REMOTE_SENDING) return;
    uint64_t revision = 0;
    if (view) {
        for (unsigned i = 0; i < view->count; ++i) {
            if (view->items[i].revision > revision) revision = view->items[i].revision;
        }
    }
    if (d->view_present == (view != NULL) && d->view_revision == revision) return;
    d->view_present = view != NULL;
    d->view_revision = revision;
    static const remote_snapshot_t empty;
    (void)remote_apply(d->owner, &(remote_event_t){.kind=REMOTE_SNAPSHOT,
        .epoch=d->owner->epoch, .sequence=d->owner->sequence+1, .snapshot=view ? view : &empty});
}

static void drop_action(detail_t *detail, notice_t notice)
{
    remote_clear(&detail->action, sizeof(detail->action));
    detail->kind = PANEL_DETAIL;
    detail->notice = notice;
}

static const herdr_preset_t *preset_for(const desk_herdr_t *d, const remote_item_t *row)
{
    if (row->tab != REMOTE_PRESETS || row->id.session > d->config->preset_count) return NULL;
    const herdr_preset_t *preset = &d->config->presets[row->id.session-1];
    return strcmp(preset->name, row->title) ? NULL : preset;
}

static bool has_output(const detail_t *detail, const remote_item_t *row)
{
    return detail->read == READ_CURRENT && detail->read_revision == row->revision;
}

static bool actionable(const desk_herdr_t *d, const remote_item_t *row)
{
    if (!row || row->partial || d->api.sending) return false;
    switch (row->capability) {
    case REMOTE_START: return row->status == REMOTE_AVAILABLE && preset_for(d, row);
    case REMOTE_REPLY:
    case REMOTE_STOP:
        return d->config->agent_path && row->tab <= REMOTE_SESSIONS && has_output(&d->detail, row) &&
               row->status == (row->capability == REMOTE_REPLY ? REMOTE_READY : REMOTE_WORKING);
    default: return false;
    }
}

static bool action_current(const desk_herdr_t *d, const remote_item_t *row)
{
    const remote_action_t *a = &d->detail.action;
    return actionable(d, row) && a->epoch == d->owner->epoch && a->revision == row->revision &&
           a->kind == row->capability && same_id(a->target, row->id);
}

static void advance_read(desk_herdr_t *d, const remote_item_t *row)
{
    detail_t *detail = &d->detail;
    if (!row) {
        if (detail->read == READ_PENDING) detail->read = READ_FAILED;
        else if (detail->read == READ_CURRENT) detail->read = READ_NEEDED;
        return;
    }
    if (row->tab == REMOTE_PRESETS || row->status == REMOTE_REVIEW) {
        detail->read = READ_NEEDED;
        return;
    }
    if (detail->read == READ_PENDING) {
        // On success, the adapter publishes the read by bumping this row's
        // revision. Failed/canceled reads invalidate the view before re-listing.
        if (row->revision != detail->read_revision) {
            detail->read = READ_CURRENT;
            detail->read_revision = row->revision;
        }
        return;
    }
    if (detail->read == READ_CURRENT && !has_output(detail, row)) detail->read = READ_NEEDED;
    if (detail->read == READ_NEEDED && herdr_read(d->core, row->id)) {
        detail->read = READ_PENDING;
        detail->read_revision = row->revision;
    }
}

static void poll(desk_source_t *self)
{
    desk_herdr_t *d = (desk_herdr_t *)self;
    detail_t *detail = &d->detail;
    herdr_receipt_t receipt;
    if (herdr_take_receipt(d->core, &receipt) && remote_apply(d->owner, &receipt.event) &&
        detail->kind == PANEL_WAIT) {
        detail->kind = PANEL_RESULT;
        detail->outcome = receipt.event.outcome;
        detail->no_first_message = receipt.started_without_message;
    }
    self->sending = d->owner->outcome == REMOTE_SENDING;
    if (d->owner->lock != REMOTE_OPEN) {
        remote_clear(detail, sizeof(*detail));
        d->ready = d->view_present = false;
        d->view_revision = 0;
        self->attention = 0;
        self->status = "Locked";
        return;
    }
    const remote_snapshot_t *view = herdr_view(d->core);
    snapshot(d, view);
    d->ready = view && d->owner->fresh && d->owner->online;
    self->attention = d->ready ? d->owner->attention : 0;
    self->status = self->sending ? "Sending" : d->ready ? "Ready" : "Scanning";
    if (!detail->target.host || detail->kind == PANEL_WAIT || detail->kind == PANEL_RESULT) return;
    const remote_item_t *row = current(d, detail->target);
    if (row && strcmp(detail->title, row->title)) strcpy(detail->title, row->title);
    if ((detail->kind == PANEL_INPUT || detail->kind == PANEL_REVIEW) && !action_current(d, row))
        drop_action(detail, TARGET_CHANGED);
    advance_read(d, row);
}

static void rows(desk_source_t *self, remote_tab_t tab, desk_emit_t emit, void *ctx)
{
    desk_herdr_t *d = (desk_herdr_t *)self;
    if (!d->ready || (tab != REMOTE_HOME && tab != REMOTE_SESSIONS && tab != REMOTE_PRESETS)) return;
    const remote_item_t *item;
    for (unsigned i = 0; (item = remote_row(d->owner, tab, i)); ++i) {
        panel_row_t row = {.id=item->id, .revision=item->revision, .updated_ms=item->updated_ms, .status=item->status};
        strcpy(row.title, item->title);
        snprintf(row.origin, sizeof(row.origin), "%s / %s", item->source, item->host);
        emit(ctx, &row);
    }
}

static bool open_row(desk_source_t *self, const panel_row_t *selection)
{
    desk_herdr_t *d = (desk_herdr_t *)self;
    const remote_item_t *row = current(d, selection->id);
    if (!row || row->revision != selection->revision || self->sending) return false;
    detail_t *detail = &d->detail;
    remote_clear(detail, sizeof(*detail));
    detail->target = row->id;
    detail->kind = PANEL_DETAIL;
    strcpy(detail->title, row->title);
    advance_read(d, row);
    return true;
}

static bool valid_draft(const char *text)
{
    if (!text) return false;
    bool nonblank = false;
    for (size_t i = 0; i <= REMOTE_TEXT; ++i) {
        unsigned char c = text[i];
        if (!c) return nonblank;
        if (c < ' ' || c > '~') return false;
        if (c != ' ') nonblank = true;
    }
    return false;
}

static bool review_body(const desk_herdr_t *d, const remote_item_t *row, char *body, size_t capacity)
{
    const remote_action_t *a = &d->detail.action;
    size_t size = body ? capacity : 0;
    int n = snprintf(body, size, "Host: %s (#%" PRIu64 ")\nHerdr Core: %s\nConnection: %" PRIu64 "\n",
        row->host, row->id.host, d->config->core_id, row->id.instance);
    if (n < 0 || (size_t)n >= capacity) return false;
    if (body) body += n;
    capacity -= (size_t)n;
    size = body ? capacity : 0;
    if (a->kind == REMOTE_START) {
        n = snprintf(body, size, "Start preset: %s\nConfigured command: %s\n\n"
            "Starts a new agent on this computer. The remote sends no first message.",
            row->title, preset_for(d, row)->command);
    } else {
        const char *effect = a->kind == REMOTE_REPLY ?
            "Paste and submit this reply only if the enrolled agent is still idle.\n\nReply:\n" :
            "Ask Herdr to interrupt the current agent turn. This does not kill the terminal.";
        n = snprintf(body, size, "Terminal: %s\nCreated ms: %" PRIu64 "\nEnrolled agent: %s (%s)\n\n%s%s",
            row->title, row->id.birth, d->config->agent_path, d->config->agent_app, effect, a->text);
    }
    return n >= 0 && (size_t)n < capacity;
}

static bool input(desk_source_t *self, panel_key_t key, const char *text)
{
    desk_herdr_t *d = (desk_herdr_t *)self;
    detail_t *detail = &d->detail;
    if (!detail->target.host || d->owner->lock != REMOTE_OPEN) return false;
    if (self->sending) return true;
    const remote_item_t *row = current(d, detail->target);
    if ((detail->kind == PANEL_INPUT || detail->kind == PANEL_REVIEW) && !action_current(d, row)) {
        drop_action(detail, TARGET_CHANGED);
        return true;
    }
    if (key == PANEL_BACK) {
        if (detail->kind == PANEL_REVIEW && detail->action.kind == REMOTE_REPLY) {
            detail->kind = PANEL_INPUT;
            return true;
        }
        if (detail->kind == PANEL_INPUT || detail->kind == PANEL_REVIEW) {
            drop_action(detail, NO_NOTICE);
            return true;
        }
        return false;
    }
    if (detail->kind == PANEL_INPUT && key == PANEL_TEXT) {
        if (!valid_draft(text)) detail->notice = INVALID_TEXT;
        else {
            remote_clear(detail->action.text, sizeof(detail->action.text));
            strcpy(detail->action.text, text);
            detail->notice = NO_NOTICE;
            detail->kind = PANEL_REVIEW;
        }
        return true;
    }
    if (key != PANEL_PRIMARY) return true;
    if (detail->kind == PANEL_DETAIL && row && row->tab <= REMOTE_SESSIONS &&
        row->status != REMOTE_REVIEW && detail->read == READ_FAILED) {
        detail->notice = NO_NOTICE;
        detail->read = READ_NEEDED;
        advance_read(d, row);
    } else if (detail->kind == PANEL_DETAIL && actionable(d, row)) {
        detail->action = (remote_action_t){.kind=row->capability, .target=row->id,
            .revision=row->revision, .epoch=d->owner->epoch};
        detail->kind = row->capability == REMOTE_REPLY ? PANEL_INPUT : PANEL_REVIEW;
        detail->notice = NO_NOTICE;
    } else if (detail->kind == PANEL_REVIEW) {
        remote_request_t request;
        bool submitted = review_body(d, row, NULL, sizeof(((panel_t *)0)->body)) &&
            remote_prepare(d->owner, &detail->action, &request) && herdr_submit(d->core, d->owner, &request);
        remote_clear(&request, sizeof(request));
        if (!submitted) drop_action(detail, NOT_SUBMITTED);
        else {
            detail->submitted = detail->action.kind;
            remote_clear(&detail->action, sizeof(detail->action));
            detail->kind = PANEL_WAIT;
            self->sending = true;
            self->status = "Sending";
        }
    }
    return true;
}

static const char *result_text(const detail_t *detail)
{
    switch (detail->outcome) {
    case REMOTE_ACCEPTED:
        if (detail->submitted == REMOTE_START) return detail->no_first_message ?
            "Preset started. No first message was sent." : "Preset started. Core reports a first message was sent.";
        return "Reply accepted for delivery. This does not mean the agent completed it.";
    case REMOTE_INTERRUPTED: return "Herdr reports the turn stopped or exited.";
    case REMOTE_FAILED: return "Request failed. Check the computer for current state.";
    default: return "Outcome unknown. It may have happened. Check the computer before repeating.";
    }
}

static void render(desk_source_t *self, panel_t *out)
{
    const desk_herdr_t *d = (const desk_herdr_t *)self;
    const detail_t *detail = &d->detail;
    if (!detail->target.host || d->owner->lock != REMOTE_OPEN) return;
    out->kind = detail->kind;
    snprintf(out->destination, sizeof(out->destination), "Herdr / %s", d->config->label);
    strcpy(out->subject, detail->title);
    if (detail->kind == PANEL_WAIT) {
        strcpy(out->heading, "Sending");
        strcpy(out->body, "Waiting for Herdr's acknowledgement. Do not repeat the action.");
        return;
    }
    if (detail->kind == PANEL_RESULT) {
        strcpy(out->heading, "Herdr result");
        strcpy(out->body, result_text(detail));
        return;
    }
    const remote_item_t *row = current(d, detail->target);
    if (detail->kind == PANEL_INPUT && action_current(d, row)) {
        strcpy(out->heading, "Reply");
        strcpy(out->subject, "Write a reply");
        snprintf(out->reply, sizeof(out->reply), "Herdr: %s\nCore: %s\nTerminal: %s\nCreated: %" PRIu64,
                 row->host, d->config->core_id, row->title, row->id.birth);
        strcpy(out->body, detail->action.text);
        strcpy(out->foot, detail->notice == INVALID_TEXT ? "Enter printable, nonblank text." : "Review before sending.");
        return;
    }
    if (detail->kind == PANEL_REVIEW && action_current(d, row)) {
        const char *op = detail->action.kind == REMOTE_START ? "Start" : detail->action.kind == REMOTE_STOP ? "Interrupt" : "Send reply";
        strcpy(out->heading, "Review action");
        if (review_body(d, row, out->body, sizeof(out->body))) {
            strcpy(out->primary, op);
            strcpy(out->foot, "Read all pages before confirming.");
        } else {
            out->kind = PANEL_DETAIL;
            strcpy(out->body, "Action cannot be displayed in full. Review on computer.");
        }
        return;
    }
    out->kind = PANEL_DETAIL;
    strcpy(out->heading, row && row->tab == REMOTE_PRESETS ? "Herdr preset" : "Herdr terminal");
    if (detail->notice == TARGET_CHANGED) strcpy(out->foot, "Target changed. Draft discarded.");
    else if (detail->notice == NOT_SUBMITTED) strcpy(out->foot, "Not sent. Check current target.");
    if (!row) {
        strcpy(out->body, "Target unavailable. Waiting for current Herdr inventory.");
        return;
    }
    if (row->tab == REMOTE_PRESETS || row->status == REMOTE_REVIEW) strcpy(out->body, row->body);
    else if (detail->read == READ_FAILED) {
        strcpy(out->body, "Could not read current output. No action is available until a fresh read.");
        strcpy(out->primary, "Read again");
        return;
    } else if (!has_output(detail, row)) {
        out->kind = PANEL_WAIT;
        strcpy(out->heading, "Reading output");
        strcpy(out->body, "Checking the terminal and loading a bounded output tail.");
        return;
    } else {
        strcpy(out->body, *row->body ? row->body : "No output returned.");
        if (row->partial) strcpy(out->foot, "Partial output. View only.");
        else if (row->capability == REMOTE_VIEW && !out->foot[0]) strcpy(out->foot, "View only.");
    }
    if (actionable(d, row)) {
        strcpy(out->primary, row->capability == REMOTE_START ? "Review start" :
            row->capability == REMOTE_STOP ? "Review stop" : "Reply");
    }
}

static void leave(desk_source_t *self)
{
    desk_herdr_t *d = (desk_herdr_t *)self;
    remote_clear(&d->detail, sizeof(d->detail));
}

static void destroy(desk_source_t *self)
{
    desk_herdr_t *d = (desk_herdr_t *)self;
    remote_clear(d, sizeof(*d));
    free(d);
}

desk_source_t *desk_herdr(herdr_t *adapter, const herdr_config_t *config, remote_state_t *owner)
{
    if (!adapter || !config || !owner) return NULL;
    desk_herdr_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->api = (desk_source_t){.poll=poll, .rows=rows, .open=open_row, .input=input, .render=render,
        .leave=leave, .destroy=destroy, .status="Scanning"};
    d->core = adapter;
    d->config = config;
    d->owner = owner;
    return &d->api;
}
