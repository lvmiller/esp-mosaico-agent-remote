// SPDX-License-Identifier: Apache-2.0
#include "remote.h"
#include <string.h>

void remote_clear(void *buffer, size_t size)
{
    volatile unsigned char *p = buffer;
    while (size--) *p++ = 0;
}

static bool same(remote_id_t a, remote_id_t b)
{
    return a.host == b.host && a.instance == b.instance && a.profile == b.profile &&
           a.session == b.session && a.birth == b.birth;
}

// Only admit glyphs the baked font can display faithfully. No terminal escapes,
// bidirectional controls, invalid UTF-8 or invisible replacement characters.
static bool printable(const char *text, size_t capacity, bool multiline)
{
    for (size_t i = 0; i < capacity; ++i) {
        unsigned char c = text[i];
        if (!c) return true;
        if ((c < 32 || c > 126) && !(multiline && c == '\n')) return false;
    }
    return false;
}

static bool valid(const remote_state_t *s, const remote_snapshot_t *d)
{
    if (!d || d->count > REMOTE_CAPACITY || d->online > REMOTE_CAPACITY) return false;
    for (unsigned i = 0; i < d->count; ++i) {
        const remote_item_t *r = &d->items[i];
        if (!r->id.host || !r->id.instance || !r->id.profile || !r->id.session || !r->id.birth ||
            !r->revision || r->updated_ms > s->now || (unsigned)r->tab > REMOTE_HOSTS ||
            (unsigned)r->status > REMOTE_UNAVAILABLE || (unsigned)r->capability > REMOTE_STOP ||
            !*r->host || !*r->title || !*r->source || !printable(r->host, sizeof(r->host), false) ||
            !printable(r->source, sizeof(r->source), false) || !printable(r->title, sizeof(r->title), false) ||
            !printable(r->body, sizeof(r->body), true)) return false;
        const remote_item_t *old = remote_find(s, r->id);
        if (old && (r->revision < old->revision ||
            (r->revision == old->revision && (old->status != r->status || old->tab != r->tab ||
             old->capability != r->capability || old->partial != r->partial ||
             strcmp(old->body, r->body) || strcmp(old->title, r->title) ||
             strcmp(old->host, r->host) || strcmp(old->source, r->source))))) return false;
        for (unsigned j = 0; j < i; ++j) {
            if (same(r->id, d->items[j].id)) return false;
        }
    }
    return true;
}

const remote_item_t *remote_find(const remote_state_t *s, remote_id_t id)
{
    if (s->lock != REMOTE_OPEN || !s->fresh) return NULL;
    for (unsigned i = 0; i < s->data.count; ++i) {
        if (same(s->data.items[i].id, id)) return &s->data.items[i];
    }
    return NULL;
}

const remote_item_t *remote_row(const remote_state_t *s, remote_tab_t tab, unsigned row)
{
    if (s->lock != REMOTE_OPEN || !s->fresh) return NULL;
    for (unsigned i = 0; i < s->data.count; ++i) {
        const remote_item_t *r = &s->data.items[tab == REMOTE_HOME ? s->order[i] : i];
        if (tab <= REMOTE_SESSIONS ? r->tab <= REMOTE_SESSIONS : tab == r->tab) {
            if (!row--) return r;
        }
    }
    return NULL;
}

static unsigned priority(const remote_item_t *r)
{
    return r->status == REMOTE_REVIEW ? 0 : r->status == REMOTE_WORKING ? 1 : 2;
}

static bool snapshot(remote_state_t *s, const remote_event_t *e)
{
    if (s->lock != REMOTE_OPEN || e->epoch != s->epoch || e->sequence <= s->sequence) return false;
    s->sequence = e->sequence;
    s->fresh = valid(s, e->snapshot);
    remote_clear(&s->data, sizeof(s->data));
    s->online = s->attention = 0;
    if (!s->fresh) {
        // A broken snapshot breaks continuity even if a later snapshot reuses
        // all the same IDs. No review from that epoch is transferable.
        ++s->epoch;
        if (s->outcome == REMOTE_SENDING) s->outcome = REMOTE_UNKNOWN;
        return false;
    }
    s->data.count = e->snapshot->count;
    s->data.online = s->online = e->snapshot->online;
    for (unsigned i = 0; i < s->data.count; ++i) {
        remote_item_t *r = &s->data.items[i];
        *r = e->snapshot->items[i];
        if (r->status == REMOTE_REVIEW && r->tab <= REMOTE_SESSIONS) ++s->attention;
        unsigned p = i;
        while (p) {
            const remote_item_t *prev = &s->data.items[s->order[p - 1]];
            if (priority(prev) < priority(r) ||
                (priority(prev) == priority(r) && prev->updated_ms >= r->updated_ms)) break;
            s->order[p] = s->order[p - 1];
            --p;
        }
        s->order[p] = i;
    }
    return true;
}

// Never displace an unanswered request for another target. An exhausted
// ledger is fail-closed until the next authenticated workspace.
static unsigned attempt_slot(const remote_state_t *s, remote_id_t id)
{
    for (unsigned i = 0; i < REMOTE_CAPACITY; ++i) {
        if (!s->attempts[i].revision || same(s->attempts[i].id, id)) return i;
    }
    return REMOTE_CAPACITY;
}

bool remote_prepare(const remote_state_t *s, const remote_action_t *a, remote_request_t *out)
{
    if (!s || !a || !out || a->epoch != s->epoch || !s->online || s->outcome == REMOTE_SENDING) return false;
    const remote_item_t *r = remote_find(s, a->target);
    unsigned slot = attempt_slot(s, a->target);
    if (!r || r->partial || r->revision != a->revision || r->capability != a->kind ||
        s->now - r->updated_ms >= REMOTE_STALE_MS || slot == REMOTE_CAPACITY ||
        s->attempts[slot].revision >= a->revision) return false;
    switch (a->kind) {
    case REMOTE_REPLY:
        if (r->tab > REMOTE_SESSIONS || r->status != REMOTE_READY ||
            !printable(a->text, sizeof(a->text), false) || !a->text[strspn(a->text, " ")]) return false;
        break;
    case REMOTE_START:
        if (r->tab != REMOTE_PRESETS || r->status != REMOTE_AVAILABLE || *a->text) return false;
        break;
    case REMOTE_STOP:
        if (r->tab > REMOTE_SESSIONS || r->status != REMOTE_WORKING || *a->text) return false;
        break;
    default: return false;
    }
    *out = (remote_request_t){.action = *a, .serial = s->serial + 1};
    return true;
}

static void transition(remote_state_t *s, remote_lock_t lock)
{
    uint64_t epoch = s->epoch + 1, now = s->now;
    bool usb = s->usb;
    unsigned online = s->online, attention = s->attention;
    remote_clear(s, sizeof(*s));
    s->epoch = epoch;
    s->now = s->input_ms = now;
    s->usb = usb;
    s->lock = lock;
    s->awake = lock != REMOTE_IDLE;
    if (lock == REMOTE_IDLE) {
        s->online = online;
        s->attention = attention;
    }
}

bool remote_apply(remote_state_t *s, const remote_event_t *e)
{
    if (!s || !e) return false;
    s->alert = false;
    switch (e->kind) {
    case REMOTE_TICK:
        if (e->now < s->now) return false;
        s->now = e->now;
        if (s->awake && s->now - s->input_ms >= REMOTE_IDLE_MS) {
            transition(s, s->lock == REMOTE_HARD ? REMOTE_HARD : REMOTE_IDLE);
            s->awake = false;
        }
        return true;
    case REMOTE_POWER:
        s->usb = e->usb;
        return true;
    case REMOTE_TOUCH: {
        if (e->now < s->now) return false;
        bool awake = s->awake;
        s->awake = true;
        s->input_ms = s->now = e->now;
        return awake;
    }
    case REMOTE_LOCK:
        transition(s, REMOTE_HARD);
        return true;
    case REMOTE_UNLOCK:
        if (s->lock == REMOTE_OPEN || s->epoch != e->epoch || e->now < s->now) return false;
        s->now = e->now;
        transition(s, REMOTE_OPEN);
        return true;
    case REMOTE_COUNTS:
        if (s->lock != REMOTE_IDLE || e->epoch != s->epoch || e->sequence <= s->sequence ||
            e->online > REMOTE_CAPACITY || e->attention > REMOTE_CAPACITY * REMOTE_CAPACITY) return false;
        s->sequence = e->sequence;
        s->alert = e->attention > s->attention;
        s->attention = e->attention;
        s->online = e->online;
        return true;
    case REMOTE_SNAPSHOT: return snapshot(s, e);
    case REMOTE_SUBMIT: {
        remote_request_t checked;
        if (!e->request || !remote_prepare(s, &e->request->action, &checked)) return false;
        bool current = checked.serial == e->request->serial;
        remote_clear(&checked, sizeof(checked));
        if (!current) return false;
        s->serial = e->request->serial;
        unsigned slot = attempt_slot(s, e->request->action.target);
        s->attempts[slot].id = e->request->action.target;
        s->attempts[slot].revision = e->request->action.revision;
        s->outcome = REMOTE_SENDING;
        return true;
    }
    case REMOTE_RESULT:
        if (s->lock != REMOTE_OPEN || s->epoch != e->epoch || e->sequence != s->serial ||
            s->outcome != REMOTE_SENDING || e->outcome < REMOTE_ACCEPTED || e->outcome > REMOTE_UNKNOWN) return false;
        s->outcome = e->outcome;
        return true;
    }
    return false;
}
