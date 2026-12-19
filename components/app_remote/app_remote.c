// SPDX-License-Identifier: Apache-2.0
#include "dashboard.h"
#include <stdlib.h>
#include <string.h>

#define A(name) GSP_REMOTE_ACT_ID_##name

enum { REVEAL_MS = REVEAL_SECONDS * 1000 };

static void clear_view(dashboard_t *d)
{
    remote_clear(&d->nav, sizeof(d->nav));
    remote_clear(&d->next, sizeof(d->next));
    remote_clear(&d->panel, sizeof(d->panel));
    d->posted = d->arm_review = false;
    d->talking = false;
    d->nav.view = d->state.lock == REMOTE_OPEN ? BROWSE : GATE;
}

static void lock_screen(dashboard_t *d, bool manual)
{
    if (manual) {
        // An asynchronous hardware fault can strengthen the lock,
        // but only local input may wake a sleeping display.
        bool awake = d->state.awake;
        remote_apply(&d->state, &(remote_event_t){.kind = REMOTE_LOCK});
        d->state.awake = awake;
    }
    d->port->lock(d->state.lock == REMOTE_HARD);
    d->locking = d->port->quiescent && !d->port->quiescent();
    clear_view(d);
}

static bool tick(dashboard_t *d)
{
    uint64_t epoch = d->state.epoch;
    remote_apply(&d->state, &(remote_event_t){.kind = REMOTE_TICK, .now = d->port->time_ms()});
    if (epoch == d->state.epoch) return false;
    lock_screen(d, false);
    return true;
}

static void display_fault(dashboard_t *d, esp_gsp_err_t err)
{
    d->error = err;
    if (d->port->blank && !d->blanked) {
        d->port->blank(true);
        d->blanked = true;
    }
    lock_screen(d, true);
    d->retry = true;
}

static void paint(dashboard_t *d)
{
    d->dirty = false;
    esp_gsp_err_t err = dashboard_render(d);
    if (err != ESP_GSP_OK) {
        display_fault(d, err);
    } else {
        d->retry = false;
    }
}

static bool rendered(dashboard_t *d)
{
    if (!d->receipt) return !d->retry;
    esp_gsp_update_status_t status;
    if (!esp_gsp_update_query(d->receipt, &status) || status.result == ESP_GSP_UPDATE_PENDING) return false;
    esp_gsp_update_release(d->receipt);
    d->receipt = NULL;
    if (status.result == ESP_GSP_UPDATE_COMPLETE) {
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        if (d->qr_token && d->qr_token == d->panel.token && d->port->login_presented && login_visible(d))
            d->port->login_presented(d->panel.qr_id);
#endif
        if (d->arm_review) {
            d->nav.ready_at = d->state.now + 350;
            d->arm_review = false;
        }
        if (d->blanked) {
            d->port->blank(false);
            d->blanked = false;
        }
        // Only a completed black frame may arm Display On. Even an ambiguous
        // off result needs an explicit wake; keep the black frame on failure.
        if (!d->state.awake && d->port->display_power) {
            d->wake_required = true;
            if (!d->port->display_power(false)) d->retry_off_ms = d->state.now + 1000;
        }
        return true;
    }
    display_fault(d, ESP_GSP_ERR_INVALID_STATE);
    return false;
}

static bool publish(dashboard_t *d)
{
    remote_state_t *s = &d->state;
    remote_apply(s, &(remote_event_t){.kind = REMOTE_TICK, .now = d->port->time_ms()});
    bool ok = remote_apply(s, &(remote_event_t){.kind = REMOTE_SNAPSHOT, .snapshot = &d->next,
                                               .sequence = s->sequence + 1, .epoch = s->epoch});
    remote_clear(&d->next, sizeof(d->next));
    return ok;
}

static bool check_unlock(dashboard_t *d)
{
    remote_state_t *s = &d->state;
    remote_auth_t result = d->port->poll(s->epoch, &d->next);
    if (result == AUTH_WAIT) return false;
    if (result == AUTH_OK && remote_apply(s, &(remote_event_t){.kind = REMOTE_UNLOCK,
                    .epoch = s->epoch, .now = d->port->time_ms()}) && publish(d)) {
        clear_view(d);
    } else {
        lock_screen(d, true);
        d->nav.message = result == AUTH_MISSING ? "No vault. Create one first." :
                         result == AUTH_EXISTS ? "Vault exists. Use Unlock." :
                         result == AUTH_REJECTED ? "Unlock failed. Check passphrase." :
                         "Vault unavailable. Use USB recovery.";
    }
    return true;
}

static bool receive_panel(dashboard_t *d)
{
    if (!d->port->panel || d->state.lock != REMOTE_OPEN) return false;
    // Reuse the otherwise idle authentication snapshot storage via a separate
    // panel slot. Never let an async counts change erase a draft in progress.
    panel_t *p = &d->incoming;
    if (!d->port->panel(p)) return false;
    if (p->epoch != d->state.epoch) {
        remote_clear(p, sizeof(*p));
        return false;
    }
    if (d->panel.token == p->token) {
        d->state.online = d->panel.online = p->online;
        d->state.attention = d->panel.attention = p->attention;
        remote_clear(p, sizeof(*p));
        return true;
    }
    // A new second on the same UTC review must not re-arm the tap delay.
    bool tick = d->panel.ticking_utc && p->ticking_utc && !d->posted;
    d->panel = *p;
    remote_clear(p, sizeof(*p));
    p = &d->panel;
    d->posted = false;
    d->state.online = p->online;
    d->state.attention = p->attention;
    if (tick) return true;
    navigation_t *n = &d->nav;
    remote_clear(n, sizeof(*n));
    n->tab = p->tab;
    n->view = p->kind == PANEL_LIST ? BROWSE : p->kind == PANEL_INPUT ? EDIT :
              p->kind == PANEL_REVIEW ? REVIEW : DETAIL;
    n->list_page = p->page;
    if (n->view == EDIT && strlen(p->body) <= REMOTE_TEXT) strcpy(n->action.text, p->body);
    n->ready_at = UINT64_MAX;
    return true;
}

static void post(dashboard_t *d, panel_key_t key, unsigned value)
{
    if (!d->panel.token || d->posted) return;
    panel_input_t cmd = {.epoch=d->panel.epoch, .token=d->panel.token, .key=key, .value=value};
    if (key == PANEL_TEXT || key == PANEL_DICTATE) strcpy(cmd.text, d->nav.action.text);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (key == PANEL_PRIMARY && d->panel.network_start && d->port->network_arm) d->port->network_arm();
#endif
    d->posted = d->port->post(&cmd);
    remote_clear(&cmd, sizeof(cmd));
    if (!d->posted) d->nav.message = "Busy. Try again.";
}

// A button click arrives on release. Only a fresh physical down inside the
// displayed Hold button can start capture; a slide into it must never do so.
static void pointer(esp_gsp_handle_t ui, int32_t x, int32_t y, bool pressed, void *ctx)
{
    (void)ui;
    dashboard_t *d = ctx;
    bool down = pressed && !d->pointer_down;
    d->pointer_down = pressed;
    if (d->talking) {
        if (pressed && y > d->press_y - 48) return;
        bool cancel = pressed || d->port->time_ms() - d->press_ms < VOICE_MIN_MS;
        d->port->mic_signal(cancel ? MIC_CANCEL : MIC_RELEASE);
        d->talking = false;
        return;
    }
    if (!down || x < 306 || x >= 462 || y < 408 || y >= 464 || !d->panel.hold ||
        !d->state.awake || d->state.lock != REMOTE_OPEN || d->posted || d->locking || d->dirty) return;
    if (tick(d)) { d->dirty = true; return; }
    if (!rendered(d)) return;
    remote_apply(&d->state, &(remote_event_t){.kind=REMOTE_TOUCH, .now=d->state.now});
    d->press_ms = d->state.now;
    d->press_y = y;
    d->port->mic_signal(MIC_HOLD);
    post(d, PANEL_HOLD, 0);
    d->talking = d->posted;
    if (!d->talking) d->port->mic_signal(MIC_CANCEL);
    d->dirty = true;
}

static void finish_input(dashboard_t *d)
{
    navigation_t *n = &d->nav;
    char *text = n->action.text;
    if (n->view == EDIT) {
        if (d->port->panel) {
            post(d, PANEL_TEXT, 0);
            return;
        }
        if (!text[strspn(text, " ")]) {
            n->message = "Type a reply before review.";
            return;
        }
        n->view = REVIEW;
        n->page = 0;
        return;
    }
    n->reveal_until = 0;
    if (!d->port->simulation && strlen(text) < 12) {
        n->message = "Use at least 12 characters.";
        return;
    }
    if (n->view == CREATE) {
        memcpy(n->first, text, sizeof(n->first));
        remote_clear(text, sizeof(n->action.text));
        n->view = REPEAT;
        n->message = NULL;
        return;
    }
    if (n->view == REPEAT) {
        unsigned difference = 0;
        for (size_t i = 0; i < sizeof(n->first); ++i) difference |= n->first[i] ^ text[i];
        if (difference) {
            clear_view(d);
            n->view = CREATE;
            n->message = "Did not match. Start again.";
            return;
        }
    }
    bool pending = d->port->begin(n->view == REPEAT, text, d->state.epoch);
    clear_view(d);
    if (pending) n->view = VERIFYING;
    else n->message = "Vault busy. Try again shortly.";
}

static void key(dashboard_t *d, unsigned code)
{
    navigation_t *n = &d->nav;
    if (n->view != UNLOCK && n->view != CREATE && n->view != REPEAT && n->view != EDIT) return;
    // No esp_gsp_keyboard_attach: passphrases never enter a framework text bind.
    char *text = n->action.text;
    size_t len = strlen(text);
    n->message = NULL;
    if (n->view == UNLOCK && n->reveal_until)
        n->reveal_until = d->state.now < n->reveal_until ? d->state.now + REVEAL_MS : 0;
    if (code == 8 && len) text[len - 1] = 0;
    else if (code == 13 || code == 10) finish_input(d);
    else if (code >= 32 && code <= 126) {
        if (len == REMOTE_TEXT) n->message = "128 character limit reached.";
        else text[len] = (char)code;
    }
}

static void back(dashboard_t *d)
{
    navigation_t *n = &d->nav;
    if (n->view == VERIFYING || n->view == GATE) return;
    n->message = NULL;
    n->page = 0;
    if (n->view == REVIEW && n->action.kind == REMOTE_REPLY) n->view = EDIT;
    else if (n->view == REVIEW || n->view == EDIT) {
        remote_clear(n->action.text, sizeof(n->action.text));
        n->view = DETAIL;
    } else if (n->view == DETAIL || n->view == RECEIPT) {
        remote_clear(&n->action, sizeof(n->action));
        n->view = BROWSE;
    } else clear_view(d);
}

static void start_action(dashboard_t *d)
{
    navigation_t *n = &d->nav;
    if (!n->can_act || !d->port->simulation || !d->port->simulate) return;
    if (n->view == DETAIL) {
        n->page = 0;
        n->view = n->action.kind == REMOTE_REPLY ? EDIT : REVIEW;
    } else if (n->view == REVIEW && n->page + 1 == n->pages && d->state.now >= n->ready_at) {
        remote_request_t request;
        if (remote_prepare(&d->state, &n->action, &request) &&
            remote_apply(&d->state, &(remote_event_t){.kind = REMOTE_SUBMIT, .request = &request})) {
            n->view = RECEIPT;
            n->page = 0;
            n->ready_at = d->state.now + 500;
        }
        remote_clear(&request, sizeof(request));
    }
}

static void complete_action(dashboard_t *d)
{
    remote_state_t *s = &d->state;
    remote_request_t request = {.serial = s->serial, .action = d->nav.action};
    d->next = s->data;
    remote_outcome_t result = d->port->simulate(&request, &d->next);
    remote_clear(&request, sizeof(request));
    remote_clear(d->nav.action.text, sizeof(d->nav.action.text));
    remote_apply(s, &(remote_event_t){.kind = REMOTE_RESULT, .outcome = result,
                                     .sequence = s->serial, .epoch = s->epoch});
    if (!publish(d)) lock_screen(d, true);
}

static void live_input(dashboard_t *d, unsigned id, unsigned arg, remote_button_t button)
{
    static const unsigned tabs[] = {A(TAB0), A(TAB1), A(TAB2), A(TAB3), A(TAB4)};
    static const unsigned rows[] = {A(ROW0), A(ROW1), A(ROW2)};
    navigation_t *n = &d->nav;
    if (button == INPUT_HOME) post(d, PANEL_TAB, REMOTE_HOME);
    else if (button == INPUT_BACK || id == A(BACK) || id == A(CANCEL)) post(d, PANEL_BACK, 0);
    else if (id == A(KEYS_KEY)) key(d, arg);
    else if (id == A(DICTATE) && n->view == EDIT && *d->panel.reply && d->port->mic_signal)
        post(d, PANEL_DICTATE, 0);
    else if (id == A(NEXT) || id == A(PREV)) {
        unsigned page = n->view == BROWSE ? n->list_page : n->page;
        if (id == A(NEXT) ? page + 1 >= n->pages : !page) return;
        page = id == A(NEXT) ? page + 1 : page - 1;
        if (n->view == BROWSE) post(d, PANEL_PAGE, page);
        else { n->page = page; n->ready_at = UINT64_MAX; }
    } else if (n->view == BROWSE) {
        for (unsigned i = 0; i < 5; ++i) if (id == tabs[i]) post(d, PANEL_TAB, i);
        for (unsigned i = 0; i < 3; ++i) if (id == rows[i]) post(d, PANEL_SELECT, i);
    } else {
        if (n->view == REVIEW && (n->page + 1 != n->pages || d->state.now < n->ready_at)) return;
        if (id == A(PRIMARY) && *d->panel.primary && !d->panel.hold) post(d, PANEL_PRIMARY, 0);
        if (id == A(SECONDARY) && *d->panel.secondary) post(d, PANEL_SECONDARY, 0);
    }
}

static void navigate(dashboard_t *d, unsigned id, unsigned arg)
{
    navigation_t *n = &d->nav;
    if (id == A(KEYS_KEY)) {
        key(d, arg);
    } else if (n->view == UNLOCK && id == A(SHOW_PASSWORD)) {
        n->reveal_until = d->state.now + REVEAL_MS;
    } else if (n->view == UNLOCK && id == A(HIDE_PASSWORD)) {
        n->reveal_until = 0;
    } else if (n->view == GATE && !d->port->diagnostic &&
               (id == A(OPEN) || (id == A(CREATE) && !d->port->simulation && d->state.lock == REMOTE_HARD))) {
        if (d->port->private_display && !d->port->private_display()) {
            n->message = "Stop USB capture, then retry.";
            return;
        }
        n->message = NULL;
        n->view = id == A(OPEN) ? UNLOCK : CREATE;
    } else if (id == A(BACK) || id == A(CANCEL)) {
        back(d);
    } else if (d->state.lock == REMOTE_OPEN) {
        if (id == A(PRIMARY)) start_action(d);
        else if (id == A(NEXT) || id == A(PREV)) {
            unsigned *p = n->view == BROWSE ? &n->list_page : &n->page;
            if (id == A(NEXT) && *p + 1 < n->pages) ++*p;
            if (id == A(PREV) && *p) --*p;
        } else if (n->view == BROWSE) {
            static const unsigned tabs[] = {A(TAB0), A(TAB1), A(TAB2), A(TAB3), A(TAB4)};
            static const unsigned rows[] = {A(ROW0), A(ROW1), A(ROW2)};
            for (unsigned i = 0; i < 5; ++i) {
                if (id == tabs[i]) {
                    clear_view(d);
                    n->tab = (remote_tab_t)i;
                    return;
                }
            }
            for (unsigned i = 0; i < 3; ++i) {
                if (id != rows[i]) continue;
                const remote_item_t *r = remote_row(&d->state, n->tab, n->list_page * 3 + i);
                if (!r) return;
                n->action = (remote_action_t){.kind = r->capability, .target = r->id,
                                             .epoch = d->state.epoch, .revision = r->revision};
                n->view = DETAIL;
                n->page = 0;
            }
        }
    }
}

static void input(dashboard_t *d, unsigned id, unsigned arg, remote_button_t button)
{
    tick(d);
    bool active = remote_apply(&d->state, &(remote_event_t){.kind = REMOTE_TOUCH, .now = d->state.now});
    if (!active && d->wake_required) {
        if (!d->port->display_power(true)) {
            d->state.awake = false;
            return;
        }
        d->wake_required = false;
        d->retry_off_ms = 0;
    }
    if (!active || id == A(LOCK)) {
        if (active) lock_screen(d, true);
        paint(d);
        return;
    }
    bool leave = button == INPUT_HOME || button == INPUT_BACK || id == A(CANCEL) || id == A(BACK);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    bool cancel = (leave && (d->panel.network_pending || (d->panel.network_start && d->posted))) ||
                  (id == A(PRIMARY) && d->panel.network_pending && *d->panel.primary);
    if (cancel && d->port->network_cancel) d->port->network_cancel();
#endif
    if (d->locking || d->posted || d->state.outcome == REMOTE_SENDING) return;
    bool ready = rendered(d);
    // Characters (including delete and OK) arrive faster than presentation
    // receipts. Coalesce redraws, never keystrokes. Only an active editor
    // accepts keys; a newly opened review must be painted before acting.
    // A pending repaint must not swallow Hide or keep the camera running.
    bool dismiss = d->nav.view == UNLOCK && (id == A(HIDE_PASSWORD) || leave);
    bool cancel_scan = (d->panel.kind == PANEL_SCAN || d->panel.kind == PANEL_LOGIN_QR) && leave;
    if ((!ready || d->dirty) && id != A(KEYS_KEY) && !dismiss && !cancel_scan) return;
    view_t previous = d->nav.view;
    if (d->port->panel && d->state.lock == REMOTE_OPEN) live_input(d, id, arg, button);
    else if (button == INPUT_HOME && previous != VERIFYING) clear_view(d);
    else if (button == INPUT_BACK) back(d);
    else navigate(d, id, arg);
    if (previous != REVIEW && d->nav.view == REVIEW) d->nav.ready_at = d->state.now + 350;
    if (ready || (cancel_scan && d->posted)) paint(d);
    else d->dirty = true;
}

static void event(esp_gsp_handle_t ui, const esp_gsp_event_t *e, void *ctx)
{
    (void)ui;
    if (e->type == ESP_GSP_EVENT_CALL) input(ctx, e->action_id, e->arg, INPUT_NONE);
}

esp_gsp_err_t viewfinder_stop(dashboard_t *d)
{
    if (!d->viewfinder_active) return ESP_GSP_OK;
    esp_gsp_err_t rc = esp_gsp_canvas_stop(d->ui, GSP_REMOTE_BIND_CAMERA_PIXELS);
    if (rc == ESP_GSP_OK) d->viewfinder_active = false;
    return rc;
}

// Run on the 100 ms dispatcher tick. Only the first frame changes the scene;
// subsequent frames repaint just the canvas and don't gate Back on a receipt.
static bool update_viewfinder(dashboard_t *d)
{
    if (d->panel.kind != PANEL_SCAN || d->posted || !d->state.awake ||
        d->state.lock != REMOTE_OPEN || !d->port->take_preview) return false;
    app_scan_preview_t frame;
    if (!d->port->take_preview(&frame)) return false;
    esp_gsp_err_t rc = esp_gsp_canvas_try_push(d->ui, GSP_REMOTE_BIND_CAMERA_PIXELS,
        frame.pixels, APP_SCAN_WIDTH * sizeof(*frame.pixels), frame.release, frame.ctx);
    if (rc != ESP_GSP_OK) {
        frame.release(frame.ctx);
        if (rc != ESP_GSP_ERR_TIMEOUT) display_fault(d, rc);
        return false;
    }
    bool first = !d->viewfinder_active;
    d->viewfinder_active = true;
    return first;
}

static void service(esp_gsp_handle_t ui, void *ctx)
{
    (void)ui;
    dashboard_t *d = ctx;
    bool changed = tick(d);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    // Never leave an expired or withdrawn code on the panel waiting for a
    // network worker, a free mailbox, or an earlier presentation receipt.
    if (d->qr_token && d->panel.kind == PANEL_LOGIN_QR && !login_visible(d)) changed = true;
#endif
    // Read the physical veto before acknowledging a pending login frame.
    bool pending = d->panel.network_pending || (d->panel.network_start && d->posted);
    if (!pending && !changed && !rendered(d) && !d->retry) return;
    if (d->nav.reveal_until && d->state.now >= d->nav.reveal_until) {
        d->nav.reveal_until = 0;
        changed = true;
    }
    if (d->port->button) {
        remote_button_t button = d->port->button();
        if (button != INPUT_NONE) {
            input(d, UINT16_MAX, 0, button);
            return;
        }
    }
    if (pending && !changed && !rendered(d) && !d->retry) return;
    if (d->retry_off_ms && d->state.now >= d->retry_off_ms) {
        d->retry_off_ms = 0;
        d->port->display_power(false);
    }
    if (d->port->shutdown_fault && d->port->shutdown_fault() && !d->blanked &&
        (d->state.lock != REMOTE_HARD || !d->locking || !d->nav.message)) {
        lock_screen(d, true);
        d->nav.message = "Power off the device.";
        changed |= d->state.awake;
    }
    if (d->locking && d->port->quiescent()) {
        d->locking = false;
        changed |= d->state.awake;
    }
    if (d->state.lock == REMOTE_IDLE && d->port->counts) {
        remote_event_t counts = {.kind = REMOTE_COUNTS, .epoch = d->state.epoch};
        if (d->port->counts(&counts) && counts.kind == REMOTE_COUNTS && remote_apply(&d->state, &counts)) {
            if (d->state.alert && d->port->alert) d->port->alert();
            changed |= d->state.awake;
        }
    }
    if (d->nav.view == VERIFYING) changed |= check_unlock(d);
    changed |= receive_panel(d);
    changed |= update_viewfinder(d);
    if (d->state.outcome == REMOTE_SENDING && d->state.now >= d->nav.ready_at) {
        complete_action(d);
        changed = true;
    }
    if (d->state.awake && (d->battery != d->port->battery() ||
        (d->panel.recording_since && d->state.now - d->painted_ms >= 200) ||
        ((d->nav.view == BROWSE || d->nav.view == DETAIL || d->nav.view == REVIEW) &&
         d->state.online && d->state.now - d->painted_ms >= 1000))) changed = true;
    if (changed || d->retry || d->dirty) paint(d);
}

esp_gsp_err_t app_remote_create(esp_gsp_handle_t ui, const app_remote_port_t *port, app_remote_handle_t *out)
{
    if (!out) return ESP_GSP_ERR_INVALID_ARG;
    *out = NULL;
    if (!ui || !port || !port->time_ms || !port->battery || !port->begin || !port->poll || !port->lock)
        return ESP_GSP_ERR_INVALID_ARG;
    if (!!port->panel != !!port->post) return ESP_GSP_ERR_INVALID_ARG;
    dashboard_t *d = calloc(1, sizeof(*d));
    if (!d) return ESP_GSP_ERR_NO_MEM;
    d->ui = ui;
    d->port = port;
    d->state.now = d->state.input_ms = port->time_ms();
    d->state.awake = true;
    if (port->simulation) check_unlock(d);
    esp_gsp_err_t err = dashboard_render(d);
    if (err == ESP_GSP_OK) err = esp_gsp_on_event(ui, event, d);
    if (err == ESP_GSP_OK && port->mic_signal) {
        err = esp_gsp_set_pointer_observer(ui, pointer, d);
        if (err != ESP_GSP_OK) {
            esp_gsp_on_event(ui, NULL, NULL);
            *out = d;
            return err;
        }
    }
    if (err == ESP_GSP_OK) {
        d->timer = esp_gsp_timer_create(ui, 100, service, d);
        if (!d->timer) {
            // Event dispatch may have started. Never free a published context
            // on the running device when its timer could not be installed.
            esp_gsp_on_event(ui, NULL, NULL);
            *out = d;
            return ESP_GSP_ERR_NO_MEM;
        }
        *out = d;
        return ESP_GSP_OK;
    }
    esp_gsp_update_release(d->receipt);
    remote_clear(d, sizeof(*d));
    free(d);
    return err;
}

esp_gsp_err_t app_remote_destroy(app_remote_handle_t *handle)
{
    if (!handle) return ESP_GSP_ERR_INVALID_ARG;
    dashboard_t *d = *handle;
    if (!d) return ESP_GSP_OK;
    esp_gsp_err_t err = esp_gsp_on_event(d->ui, NULL, NULL);
    if (err == ESP_GSP_OK && d->port->mic_signal) err = esp_gsp_set_pointer_observer(d->ui, NULL, NULL);
    if (err == ESP_GSP_OK && d->timer) err = esp_gsp_timer_delete(d->ui, d->timer);
    if (err == ESP_GSP_OK && d->preview_active) {
        d->nav.reveal_until = 0;
        err = unlock_preview(d, false);
    }
    if (err == ESP_GSP_OK) err = dashboard_qr(d, false);
    if (err == ESP_GSP_OK) err = viewfinder_stop(d);
    // A queued canvas stop must finish before its draw context can be freed.
    // The portable simulator stops synchronously, after dispatch has ended.
    if (err == ESP_GSP_OK && !d->port->simulation) err = esp_gsp_flush(d->ui, 2000);
    if (err != ESP_GSP_OK) return err;
    esp_gsp_update_release(d->receipt);
    d->port->lock(true);
    err = d->error;
    remote_clear(d, sizeof(*d));
    free(d);
    *handle = NULL;
    return err;
}
