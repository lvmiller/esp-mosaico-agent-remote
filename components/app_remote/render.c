// SPDX-License-Identifier: Apache-2.0
#include "dashboard.h"
#include <stdio.h>
#include <string.h>

#define B(name) GSP_REMOTE_BIND_##name
#define V(name, flag) (esp_gsp_update_command_t){.kind = ESP_GSP_UPDATE_VISIBLE, .bind = B(name), .visible = (flag)}
#define T(name, value_) (esp_gsp_update_command_t){.kind = ESP_GSP_UPDATE_TEXT, .bind = B(name), .text = (value_)}

static const char *const statuses[] = {"Review", "Working", "Ready", "Done", "Denied", "Offline", "Available", "No route"};
static const char *const headings[] = {"Overview", "Sessions", "New from preset", "Models", "Hosts"};
static const char *const outcomes[] = {"", "Sending...", "Accepted", "Interrupted", "Failed", "Unknown outcome"};
static const char *const empty[] = {"No sessions", "No sessions", "No presets", "No verified routes", "No saved hosts"};
static const char *const offline[] = {
    "This build is offline.\nOpen Hosts to see saved entries.", "No session data is available offline.",
    "A verified preset and a connected host are required.", "No verified provider or billing route. No fallback.",
    "Enrollment is not enabled. Hold AI at power-on for USB recovery."
};

typedef struct {
    char connection[40], power[12], page[24], counts[56];
    char origin[3][112], age[3][12];
    const char *title[3], *status[3];
    const char *heading, *subject, *foot, *verb, *other, *gate_title, *gate_text, *edit_title, *hint;
    char destination[128], body[156], field[50], timer[24];
    bool hot, list;
} frame_t;

// Wrap only at ASCII byte boundaries. Even the widest baked glyph fits 21
// times, and six complete lines fit. Review must not silently clip a suffix.
static unsigned paginate(const char *text, unsigned wanted, char *out)
{
    unsigned page = 0;
    do {
        char *dst = out;
        for (unsigned line = 0; *text && line < 6; ++line) {
            size_t n = 0;
            while (n < 21 && text[n] && text[n] != '\n') ++n;
            if (text[n] && text[n] != '\n' && text[n] != ' ') {
                size_t word = n;
                while (word && text[word - 1] != ' ') --word;
                if (word) n = word;
            }
            if (page == wanted) {
                if (line) *dst++ = '\n';
                memcpy(dst, text, n);
                dst += n;
                *dst = 0;
            }
            text += n;
            if (*text == '\n') ++text;
        }
        ++page;
    } while (*text);
    return page;
}

static void age_text(const remote_state_t *s, const remote_item_t *r, char *out, size_t cap)
{
    uint64_t seconds = (s->now - r->updated_ms) / 1000;
    if (r->status == REMOTE_OFFLINE) snprintf(out, cap, "-");
    else if (!seconds) snprintf(out, cap, "now");
    else if (seconds >= 60) snprintf(out, cap, "stale");
    else snprintf(out, cap, "%us", (unsigned)seconds);
}

static void list_frame(dashboard_t *d, frame_t *f)
{
    navigation_t *n = &d->nav;
    remote_state_t *s = &d->state;
    f->heading = headings[n->tab];
    unsigned count = 0;
    while (remote_row(s, n->tab, count)) ++count;
    n->pages = (count + 2) / 3;
    if (n->list_page >= n->pages) n->list_page = 0;
    if (!count) {
        f->subject = s->fresh ? empty[n->tab] : "Refresh required";
        snprintf(f->destination, sizeof(f->destination), "%s", s->online ? "Connected" : "Offline");
        paginate(s->online ? "This workspace has no sessions to display." : offline[n->tab], 0, f->body);
        f->foot = d->port->simulation ? "Simulator only" : "Local vault / no network";
        return;
    }
    f->list = true;
    for (unsigned i = 0; i < 3; ++i) {
        const remote_item_t *r = remote_row(s, n->tab, n->list_page * 3 + i);
        if (!r) break;
        if (i == 0) f->hot = r->status == REMOTE_REVIEW;
        f->title[i] = r->title;
        f->status[i] = statuses[r->status];
        snprintf(f->origin[i], sizeof(f->origin[i]), "%s / %s", r->host, r->source);
        age_text(s, r, f->age[i], sizeof(f->age[i]));
    }
}

static void detail_frame(dashboard_t *d, frame_t *f)
{
    navigation_t *n = &d->nav;
    remote_state_t *s = &d->state;
    const remote_item_t *r = remote_find(s, n->action.target);
    bool review = n->view == REVIEW;
    f->heading = review ? "Review action" : n->view == RECEIPT ? "Simulation" : "Details";
    f->subject = "Target changed";
    if (!r) return;
    f->subject = r->title;
    snprintf(f->destination, sizeof(f->destination), "%s / %s / #%llu", r->host, r->source,
             (unsigned long long)r->id.session);
    if (n->view == RECEIPT) {
        f->subject = outcomes[s->outcome];
        paginate(s->outcome == REMOTE_UNKNOWN ? "Outcome unknown. Check the target before any new action. No retry." :
                 s->outcome == REMOTE_SENDING ? "Waiting for the simulated response." :
                 "Simulation only. No real host was contacted.", 0, f->body);
        f->foot = "No automatic retry";
        return;
    }
    if (n->action.revision != r->revision) {
        f->foot = "Changed. Go back and reopen.";
        return;
    }
    n->pages = paginate(review && n->action.kind == REMOTE_REPLY ? n->action.text : r->body, n->page, f->body);
    f->foot = r->partial ? "Partial history / view only" : r->status == REMOTE_REVIEW ? "Review on computer" : statuses[r->status];
    if (!d->port->simulate || !d->port->simulation || r->capability == REMOTE_VIEW || r->partial) return;
    if (s->now - r->updated_ms >= REMOTE_STALE_MS) {
        f->foot = "Stale / reopen the workspace";
        return;
    }
    if (!review) {
        f->verb = r->capability == REMOTE_REPLY ? "Reply" : r->capability == REMOTE_START ? "Review start" : "Review stop";
    } else {
        remote_request_t req;
        bool valid = remote_prepare(s, &n->action, &req);
        remote_clear(&req, sizeof(req));
        f->foot = valid ? "Simulation / no live command" : "Action unavailable";
        if (valid && n->page + 1 == n->pages) {
            f->verb = r->capability == REMOTE_REPLY ? "Simulate send" :
                      r->capability == REMOTE_START ? "Simulate start" : "Simulate stop";
        }
    }
}

static void live_frame(dashboard_t *d, frame_t *f)
{
    const panel_t *p = &d->panel;
    navigation_t *n = &d->nav;
    f->heading = p->token ? p->heading : "Opening...";
    if (p->kind == PANEL_QR || p->kind == PANEL_LOGIN_QR) return;
    if (p->kind == PANEL_LIST && *p->rows[0].title) {
        f->list = true;
        n->pages = p->pages;
        f->hot = p->rows[0].status == REMOTE_REVIEW;
        for (unsigned i = 0; i < 3 && *p->rows[i].title; ++i) {
            const panel_row_t *row = &p->rows[i];
            f->title[i] = row->title;
            f->status[i] = statuses[row->status];
            strcpy(f->origin[i], row->origin);
            if (row->updated_ms) {
                uint64_t age = d->state.now > row->updated_ms ? d->state.now - row->updated_ms : 0;
                if (age >= REMOTE_STALE_MS) strcpy(f->age[i], "stale");
                else if (age < 1000) strcpy(f->age[i], "now");
                else snprintf(f->age[i], sizeof(f->age[i]), "%us", (unsigned)(age / 1000));
            }
        }
        return;
    }
    f->subject = p->subject;
    strcpy(f->destination, p->destination);
    n->pages = paginate(p->body, n->page, f->body);
    f->foot = n->message ? n->message : p->foot;
    if (p->recording_since) {
        uint64_t elapsed = d->state.now >= p->recording_since ? d->state.now - p->recording_since : 0;
        unsigned ms = elapsed < VOICE_MAX_MS ? (unsigned)elapsed : VOICE_MAX_MS;
        snprintf(f->timer, sizeof(f->timer), "REC  %u.%u / 15 s", ms / 1000, ms % 1000 / 100);
        f->heading = f->timer;
        if (ms == VOICE_MAX_MS) f->foot = "Limit reached. Lift your finger.";
    }
    if (d->posted) { f->foot = "Working..."; return; }
    if (p->kind == PANEL_REVIEW) {
        if (n->page + 1 != n->pages) { f->foot = "Read all pages before confirming"; return; }
        if (n->ready_at == UINT64_MAX) d->arm_review = true;
    }
    if (*p->primary) f->verb = p->primary;
    if (*p->secondary) f->other = p->secondary;
}

static void gate_frame(dashboard_t *d, frame_t *f)
{
    navigation_t *n = &d->nav;
    bool sim = d->port->simulation;
    const char *fault = d->port->shutdown_fault ? d->port->shutdown_fault() : NULL;
    if (d->port->diagnostic) {
        f->gate_title = "Diagnostic image";
        f->gate_text = "Vault controls disabled.\nUse USB for diagnostic status.";
    } else if (fault) {
        f->gate_title = fault;
        f->gate_text = "Power off the device.";
    } else if (d->locking) {
        f->gate_title = "Locking...";
        f->gate_text = "Clearing vault data.";
    } else if (n->view == VERIFYING) {
        f->gate_title = "Checking vault...";
        f->gate_text = "Lock to dismiss this attempt.";
    } else {
        bool idle = d->state.lock == REMOTE_IDLE;
        if (idle) snprintf(f->counts, sizeof(f->counts), "%u hosts / %u need review",
                           d->state.online, d->state.attention);
        f->gate_title = idle ? "Idle lock" : "Locked";
        f->gate_text = n->message ? n->message : idle ? f->counts :
                       sim ? "Simulator only. Type demo to resume." : "Offline / USB recovery available";
    }
}

static void editor_frame(dashboard_t *d, frame_t *f)
{
    navigation_t *n = &d->nav;
    size_t len = strlen(n->action.text);
    if (n->view == EDIT) {
        f->edit_title = d->port->panel ? d->panel.subject : "Write a reply";
        const char *tail = n->action.text + (len > 40 ? len - 40 : 0);
        snprintf(f->field, sizeof(f->field), "%s", tail);
        f->hint = d->port->panel ? d->panel.foot : "OK reviews the reply. It does not send.";
    } else {
        f->edit_title = n->view == REPEAT ? "Repeat passphrase" : n->view == CREATE ? "New passphrase" : "Unlock";
        if (n->view == UNLOCK && n->reveal_until > d->state.now) {
            snprintf(f->counts, sizeof(f->counts), "%u / %d    Hides after %ds idle    Dot = space",
                     (unsigned)len, REMOTE_TEXT, REVEAL_SECONDS);
            f->hint = f->counts;
        } else {
            snprintf(f->field, sizeof(f->field), "%u characters", (unsigned)len);
            f->hint = d->port->simulation ? "SIM only / type demo, then OK" : "12-128 characters / never shared";
        }
    }
    if (n->message) f->hint = n->message;
}

esp_gsp_err_t dashboard_render(dashboard_t *d)
{
    frame_t f = {0};
    navigation_t *n = &d->nav;
    const remote_state_t *s = &d->state;
    bool awake = s->awake;
    bool editor = awake && (n->view == EDIT || n->view == UNLOCK || n->view == CREATE || n->view == REPEAT);
    bool unlock = editor && n->view == UNLOCK;
    bool reveal = unlock && n->reveal_until > s->now;
    // The previous transfer cannot release a new emergency cover, even
    // when stopping the canvas fails before we submit a replacement.
    esp_gsp_update_release(d->receipt);
    d->receipt = NULL;
    esp_gsp_err_t preview = unlock_preview(d, reveal);
    if (preview != ESP_GSP_OK) return preview;
    bool dashboard = awake && s->lock == REMOTE_OPEN && !editor;
    bool qr = dashboard && d->panel.kind == PANEL_QR;
    bool transfer = s->lock != REMOTE_OPEN;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    qr |= dashboard && login_visible(d);
    // Cover both presentation and removal. The simulator has no physical panel.
    transfer |= d->panel.kind == PANEL_LOGIN_QR || d->qr_token != 0;
#endif
    if (!dashboard || d->panel.kind != PANEL_SCAN || d->posted) {
        esp_gsp_err_t stop = viewfinder_stop(d);
        if (stop != ESP_GSP_OK) return stop;
    }
    esp_gsp_err_t code = dashboard_qr(d, qr);
    if (code != ESP_GSP_OK) return code;
    qr = d->qr_token != 0;
    bool gate = awake && !editor && !dashboard;
    bool controls = dashboard && n->view != BROWSE;
    n->pages = 1;
    d->battery = d->port->battery();
    if (d->battery >= 0 && d->battery <= 100) snprintf(f.power, sizeof(f.power), "%d%%", d->battery);
    else strcpy(f.power, "--%");
    if (s->online) snprintf(f.connection, sizeof(f.connection), "%u hosts", s->online);
    else strcpy(f.connection, "Offline");
    if (d->port->simulation) strcat(f.connection, "   /   SIM");
    if (gate) gate_frame(d, &f);
    else if (editor) editor_frame(d, &f);
    else if (dashboard) {
        if (d->port->panel) live_frame(d, &f);
        else if (controls) detail_frame(d, &f);
        else list_frame(d, &f);
    }
    n->can_act = f.verb != NULL;
    unsigned current = n->view == BROWSE ? n->list_page : n->page;
    if (n->pages > 1) snprintf(f.page, sizeof(f.page), "%u/%u", current + 1, n->pages);
    bool enter = gate && !d->locking && !d->port->diagnostic && n->view == GATE;
    // Hide private layers before clearing text. On entry, reveal them only
    // after all strings have been replaced. Never bind a passphrase to GSP.
#define S(name, ptr) T(name, (ptr) ? (ptr) : "")
#define ROW(i) V(TILE##i, f.title[i] != NULL), S(TITLE##i, f.title[i]), S(STATE##i, f.status[i]), \
               T(ORIGIN##i, f.origin[i]), T(AGE##i, f.age[i])
    esp_gsp_update_command_t commands[] = {
        V(DASHBOARD, false), V(EDITOR, false), V(GATE, false), V(SLEEP, false),
        T(CONNECTION, f.connection), T(POWER, f.power),
        S(HEADING, f.heading), T(PAGE, f.page), V(PAGER, n->pages > 1),
        V(LIST, f.list), V(HOT, f.hot), ROW(0), ROW(1), ROW(2),
        V(NAV, dashboard && !controls), V(MARK0, n->tab == REMOTE_HOME), V(MARK1, n->tab == REMOTE_SESSIONS),
        V(MARK2, n->tab == REMOTE_PRESETS), V(MARK3, n->tab == REMOTE_MODELS), V(MARK4, n->tab == REMOTE_HOSTS),
        V(PUBLIC_QR, qr), V(VIEWFINDER, d->viewfinder_active),
        V(INFO, dashboard && !f.list && !qr && !d->viewfinder_active),
        S(SUBJECT, f.subject), T(DESTINATION, f.destination), T(BODY, f.body),
        S(FOOT, f.foot), V(CONTROLS, controls), V(ACTION, n->can_act), S(VERB, f.verb),
        V(ALTERNATE, f.other != NULL), S(OTHER, f.other),
        S(GATE_TITLE, f.gate_title), S(GATE_TEXT, f.gate_text), V(ENTER, enter),
        T(OPEN_TEXT, "Unlock"), V(SETUP, enter && !d->port->simulation && s->lock == REMOTE_HARD),
        S(EDIT_TITLE, f.edit_title), T(FIELD, f.field), S(HINT, f.hint),
        V(SHOW_PASSWORD, unlock && !reveal), V(HIDE_PASSWORD, reveal), V(PREVIEW, reveal),
        V(DICTATE, editor && n->view == EDIT && *d->panel.reply && d->port->mic_signal && !d->posted),
        V(STRIP, awake), V(DASHBOARD, dashboard), V(GATE, gate), V(EDITOR, editor), V(SLEEP, !awake)
    };
    const esp_gsp_update_options_t options = {
        .complete_at = d->port->blank && transfer ? ESP_GSP_UPDATE_TRANSFERRED : ESP_GSP_UPDATE_RENDERED,
        .timeout_ms = 2000
    };
    esp_gsp_err_t rc = esp_gsp_update_submit(d->ui, commands, sizeof(commands) / sizeof(*commands), &options, &d->receipt);
    remote_clear(&f, sizeof(f));
    d->painted_ms = s->now;
    return rc;
}
