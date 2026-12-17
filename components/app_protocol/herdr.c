// SPDX-License-Identifier: Apache-2.0
#include "herdr.h"
#include "rpc_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Each Core has two independent line assemblers, one shared parser and one
// outstanding request per pipe. No string or pointer into a response survives it.
enum { FRAME = 24576, TOKENS = 2048, RPC_TIMEOUT = 12000, HEARTBEAT_TIMEOUT = 35000 };
typedef enum { NONE, HELLO, SUBSCRIBE, LIST, PRESETS, BEFORE_READ, READ, AFTER_READ,
               CHECK_AGENT, CHECK_PRESET, SEND, INTERRUPT, RUN } call_t;
typedef struct {
    char line[FRAME + 1], out[512];
    size_t used, offset, length;
    uint64_t deadline;
    unsigned id;
    call_t call;
} pipe_t;
typedef struct {
    char address[16];
    uint64_t pid, turn, status_ms;
    unsigned preset;
} target_t;
struct herdr {
    const herdr_config_t *cfg;
    pipe_t pipes[2];
    json_t tokens[TOKENS];
    remote_snapshot_t view;
    target_t targets[REMOTE_CAPACITY];
    uint64_t now, heartbeat, refreshed, seq, revision;
    bool rpc_ready, subscribed, dirty, fresh, sent;
    unsigned next_id, selected;
    remote_request_t request;
    const remote_state_t *owner;
    herdr_receipt_t receipt;
    char tail[sizeof(((remote_item_t *)0)->body)];
    bool partial;
};

static bool eq(const char *s, const char *other) { return s && other && !strcmp(s, other); }
static bool empty(const json_t *v) { return !v || is(v, 'n'); }
static bool ascii(const char *s, size_t limit)
{
    if (!s || !*s) return false;
    for (size_t i = 0; i < limit; ++i) {
        if (!s[i]) return true;
        if (s[i] < ' ' || s[i] > '~') return false;
    }
    return false;
}

static bool same(remote_id_t a, remote_id_t b)
{
    return a.host == b.host && a.instance == b.instance && a.profile == b.profile &&
           a.session == b.session && a.birth == b.birth;
}

static bool queue(herdr_t *h, herdr_lane_t lane, call_t call, const char *method, const char *params)
{
    pipe_t *p = &h->pipes[lane];
    if (p->call != NONE || !++h->next_id) return false;
    p->id = h->next_id;
    int n = snprintf(p->out, sizeof(p->out), "{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"%s\",\"params\":%s}\n",
                     p->id, method, params);
    if (n <= 0 || (size_t)n >= sizeof(p->out)) return false;
    p->call = call;
    p->deadline = h->now + (call == RUN || call == SEND ? 95000 : RPC_TIMEOUT);
    p->offset = 0;
    p->length = (size_t)n;
    return true;
}

static bool terminal_call(herdr_t *h, call_t call, const char *method)
{
    char params[80];
    snprintf(params, sizeof(params), "{\"terminal\":\"%s\"%s}", h->targets[h->selected].address,
             call == READ ? ",\"lines\":24" : "");
    return queue(h, HERDR_RPC, call, method, params);
}

static void finish(herdr_t *h, remote_outcome_t outcome, bool unsent)
{
    if (h->request.serial) {
        h->receipt.event = (remote_event_t){.kind=REMOTE_RESULT, .epoch=h->request.action.epoch,
            .sequence=h->request.serial, .outcome=outcome};
        h->receipt.started_without_message = unsent;
        remote_clear(&h->request, sizeof(h->request));
    }
    h->owner = NULL;
    h->sent = false;
    h->fresh = false;
    h->dirty = true;
}

void herdr_disconnect(herdr_t *h)
{
    if (!h) return;
    finish(h, h->sent ? REMOTE_UNKNOWN : REMOTE_FAILED, false);
    herdr_receipt_t receipt = h->receipt;
    remote_clear(h, sizeof(*h));
    h->receipt = receipt;
}

static bool failed(herdr_t *h)
{
    herdr_disconnect(h);
    return false;
}

void herdr_destroy(herdr_t *h)
{
    if (h) remote_clear(h, sizeof(*h));
    free(h);
}

bool herdr_take_receipt(herdr_t *h, herdr_receipt_t *out)
{
    if (!out || !h || !h->receipt.event.sequence) return false;
    *out = h->receipt;
    h->receipt = (herdr_receipt_t){0};
    return true;
}

herdr_t *herdr_create(const herdr_config_t *c, uint64_t now)
{
    if (!c || !c->host || !c->instance || !ascii(c->label, sizeof(((remote_item_t *)0)->host)) ||
        !ascii(c->core_id, 128) || c->preset_count > REMOTE_CAPACITY || (c->preset_count && !c->presets)) return NULL;
    if ((c->agent_path || c->agent_app) && (!ascii(c->agent_path, 256) || c->agent_path[0] != '/' ||
        !ascii(c->agent_app, 48))) return NULL;
    for (unsigned i = 0; i < c->preset_count; ++i) {
        const herdr_preset_t *p = &c->presets[i];
        if (!ascii(p->name, 48) || !ascii(p->command, 256) ||
            strspn(p->name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen(p->name))
            return NULL;
        for (unsigned j = 0; j < i; ++j) if (eq(p->name, c->presets[j].name)) return NULL;
    }
    herdr_t *h = calloc(1, sizeof(*h));
    if (!h) return NULL;
    h->cfg = c;
    h->now = now;
    const char *hello = "{\"generation\":1,\"framed\":false}";
    if (!queue(h, HERDR_RPC, HELLO, "hello", hello) || !queue(h, HERDR_EVENTS, HELLO, "hello", hello)) {
        herdr_destroy(h);
        return NULL;
    }
    return h;
}

static bool supports(const json_t *methods, const char *name)
{
    if (!is(methods, '[')) return false;
    EACH_VALUE(m, methods) if (eq(string(m), name)) return true;
    return false;
}

static bool hello(herdr_t *h, herdr_lane_t lane, const json_t *r)
{
    const json_t *m = field(r, "methods");
    uint64_t generation;
    if (!number(field(r, "generation"), &generation) || generation != 1 || !is(field(r, "framed"), 'f') ||
        !eq(string(field(field(r, "core"), "id")), h->cfg->core_id)) return false;
    if (lane == HERDR_EVENTS)
        return supports(m, "events.subscribe") && queue(h, lane, SUBSCRIBE, "events.subscribe", "{}");
    if (!supports(m, "terminal.list") || !supports(m, "terminal.get") || !supports(m, "terminal.read")) return false;
    if (h->cfg->agent_path && (!supports(m, "terminal.send") || !supports(m, "terminal.interrupt"))) return false;
    if (h->cfg->preset_count && (!supports(m, "templates.list") || !supports(m, "terminal.run"))) return false;
    h->rpc_ready = true;
    return true;
}

// Canonical local t<base36> addresses only. A relayed machine/t7 belongs to a
// different authority and must not be attributed to the SSH login's Core.
static uint64_t address_id(const char *s)
{
    if (!s || *s++ != 't' || *s == '0') return 0;
    uint64_t id = 0;
    for (; *s; ++s) {
        unsigned d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else return 0;
        if (id > (UINT64_MAX - d) / 36) return 0;
        id = id * 36 + d;
    }
    return id;
}

static bool direct(const json_t *argv, const char *path)
{
    return is(argv, '[') && argv->width == 2 && eq(string(argv + 1), path);
}

static bool blocked_child(const json_t *records)
{
    if (empty(records)) return false;
    if (!is(records, '{')) return true;
    for (const json_t *k = records + 1; k < records + records->width; k += 1 + k[1].width) {
        if (eq(string(field(k + 1, "state")), "blocked")) return true;
    }
    return false;
}

static bool terminal(herdr_t *h, const json_t *r, target_t *t, remote_item_t *item)
{
    const char *addr = string(field(r, "address"));
    const char *state = string(field(r, "state"));
    uint64_t id = address_id(addr), birth;
    if (!id || strlen(addr) >= sizeof(t->address) || !number(field(r, "created_ms"), &birth) || !birth ||
        (!eq(state, "live") && !eq(state, "finished"))) return false;
    strcpy(t->address, addr);
    item->id = (remote_id_t){h->cfg->host, h->cfg->instance, 1, id, birth};
    item->updated_ms = h->now;
    item->revision = h->revision;
    strcpy(item->host, h->cfg->label);
    strcpy(item->source, "Herdr");
    const char *name = string(field(r, "name"));
    if (!ascii(name, 38)) name = string(field(r, "title"));
    snprintf(item->title, sizeof(item->title), "%s / %s", ascii(name, 38) ? name : "Terminal", addr);
    const json_t *status = field(r, "status"), *fg = field(r, "foreground");
    const char *word = string(field(status, "state"));
    const char *body = "Status unknown. View only.";
    item->status = REMOTE_UNAVAILABLE;
    if (eq(state, "finished")) {
        item->status = REMOTE_DONE;
        body = "Terminal finished.";
    } else if (eq(word, "blocked") || blocked_child(field(r, "records"))) {
        item->status = REMOTE_REVIEW;
        body = "Review on computer. No permission granted.";
    } else if (eq(word, "done")) {
        item->status = REMOTE_DONE;
        body = "Agent reports done.";
    } else if (eq(word, "error")) {
        body = "Agent reports an error. Review on computer.";
    } else if (eq(word, "working") || eq(word, "idle")) {
        bool working = eq(word, "working");
        item->status = working ? REMOTE_WORKING : REMOTE_READY;
        body = working ? "Working. View only." : "Idle. View only.";
        uint64_t pid;
        const json_t *stamp = field(r, "status_ms");
        if (h->cfg->agent_path && is(field(r, "reported"), 't') && is(field(r, "keep"), 'f') &&
            empty(field(r, "reason")) && empty(field(r, "stop")) && empty(field(r, "submit")) &&
            eq(string(field(status, "app")), h->cfg->agent_app) &&
            direct(field(r, "argv"), h->cfg->agent_path) && direct(field(fg, "argv"), h->cfg->agent_path) &&
            number(field(r, "pid"), &t->pid) && t->pid && t->pid <= INT32_MAX &&
            number(field(fg, "pid"), &pid) && pid == t->pid && number(field(r, "turn"), &t->turn) &&
            (empty(stamp) || number(stamp, &t->status_ms))) {
            item->capability = working ? REMOTE_STOP : REMOTE_REPLY;
            body = working ? "Working. Interrupt this turn?" : "Idle. Reply to this agent?";
        }
    }
    strcpy(item->body, body);
    return true;
}

static bool inventory(herdr_t *h, const json_t *result)
{
    const json_t *list = field(result, "terminals");
    if (!is(list, '[')) return false;
    remote_clear(&h->view, sizeof(h->view));
    remote_clear(h->targets, sizeof(h->targets));
    h->view.online = 1;
    EACH_VALUE(r, list) {
        const char *addr = string(field(r, "address"));
        if (addr && strchr(addr, '/')) continue;
        unsigned i = h->view.count;
        if (i == REMOTE_CAPACITY || !terminal(h, r, &h->targets[i], &h->view.items[i])) return false;
        for (unsigned j = 0; j < i; ++j) if (eq(addr, h->targets[j].address)) return false;
        ++h->view.count;
    }
    return true;
}

static bool presets(herdr_t *h, const json_t *result, bool checking)
{
    const json_t *list = field(result, "templates");
    if (!is(list, '[')) return false;
    for (unsigned j = 0; j < h->cfg->preset_count; ++j) {
        if (checking && h->targets[h->selected].preset != j) continue;
        const herdr_preset_t *p = &h->cfg->presets[j];
        const json_t *match = NULL;
        EACH_VALUE(entry, list) {
            if (eq(string(field(entry, "name")), p->name)) {
                if (match) return false;
                match = entry;
            }
        }
        if (!match || !empty(field(match, "error")) || !eq(string(field(match, "command")), p->command)) continue;
        if (checking) return true;
        if (h->view.count == REMOTE_CAPACITY) return false;
        unsigned i = h->view.count++;
        h->targets[i].preset = j;
        remote_item_t *item = &h->view.items[i];
        item->id = (remote_id_t){h->cfg->host,h->cfg->instance,2,j+1,1};
        item->tab = REMOTE_PRESETS;
        item->status = REMOTE_AVAILABLE;
        item->capability = REMOTE_START;
        item->updated_ms = h->now;
        item->revision = h->revision;
        strcpy(item->source, "Herdr");
        strcpy(item->host, h->cfg->label);
        strcpy(item->title, p->name);
        snprintf(item->body, sizeof(item->body), "Start approved preset %s on %s?", p->name, h->cfg->label);
    }
    return !checking;
}

static bool refresh(herdr_t *h)
{
    if (!h->dirty || !h->subscribed || !h->rpc_ready || h->pipes[HERDR_RPC].call != NONE) return true;
    h->dirty = false;
    h->fresh = false;
    remote_clear(h->tail, sizeof(h->tail));
    return ++h->revision && queue(h, HERDR_RPC, LIST, "terminal.list", "{}");
}

static bool changed(herdr_t *h)
{
    h->fresh = false;
    h->dirty = true;
    pipe_t *p = &h->pipes[HERDR_RPC];
    if (p->call >= SEND && p->offset < p->length) {
        if (p->offset) return false; // Never complete a write across a continuity break.
        remote_clear(p->out, sizeof(p->out));
        p->length = 0;
        p->call = NONE;
        finish(h, REMOTE_FAILED, false);
    }
    return true;
}

static bool notification(herdr_t *h, const json_t *root)
{
    const json_t *params = field(root, "params");
    const char *method = string(field(root, "method"));
    uint64_t seq;
    if (!h->subscribed || field(root, "id") || field(root, "result") || field(root, "error") ||
        !number(field(params, "seq"), &seq)) return false;
    bool missed = eq(method, "missed"), beat = eq(method, "heartbeat");
    if (missed && !is(field(params, "terminals"), '[')) return false;
    if (!missed && !beat && !eq(method, "event")) return false;
    if (seq < h->seq) return !beat && !missed;
    if (seq == h->seq && !missed) {
        if (beat) h->heartbeat = h->now;
        return true;
    }
    // Coalesce changes, including sequence gaps and missed snapshots. Never
    // patch a reviewed row from an event. Re-list on the independent RPC pipe.
    h->seq = seq;
    h->heartbeat = h->now;
    return changed(h);
}

static bool matches(herdr_t *h, const json_t *result)
{
    target_t t = {0};
    remote_item_t row = {0};
    const target_t *old = &h->targets[h->selected];
    const remote_item_t *r = &h->view.items[h->selected];
    return terminal(h, result, &t, &row) && same(row.id, r->id) && row.status == r->status &&
           row.capability == r->capability && eq(r->title, row.title) && t.pid == old->pid &&
           t.turn == old->turn && t.status_ms == old->status_ms;
}

static bool send_text(herdr_t *h)
{
    char quoted[2*REMOTE_TEXT + 1], params[384];
    size_t n = 0;
    // remote_prepare has already rejected control bytes and non-ASCII text.
    for (const char *s = h->request.action.text; *s; ++s) {
        if (*s == '"' || *s == '\\') quoted[n++] = '\\';
        quoted[n++] = *s;
    }
    quoted[n] = 0;
    snprintf(params, sizeof(params), "{\"terminal\":\"%s\",\"if\":\"idle\",\"text\":\"%s\"}",
             h->targets[h->selected].address, quoted);
    bool ok = queue(h, HERDR_RPC, SEND, "terminal.send", params);
    remote_clear(quoted, sizeof(quoted));
    remote_clear(params, sizeof(params));
    return ok;
}

static bool tail(herdr_t *h, const json_t *result)
{
    const json_t *complete = field(result, "complete"), *text = field(result, "text");
    if ((!is(complete, 't') && !is(complete, 'f')) || !string(text)) return false;
    size_t n = text->length;
    h->partial = is(complete, 'f') || n >= sizeof(h->tail);
    const char *s = text->text + (n < sizeof(h->tail) ? 0 : n - sizeof(h->tail) + 1);
    for (size_t i = 0; s[i]; ++i) {
        if ((s[i] < ' ' && s[i] != '\n') || s[i] > '~') {
            h->partial = true;
            strcpy(h->tail, "Unsupported output. Review on computer.");
            return true;
        }
    }
    strcpy(h->tail, s);
    return true;
}

static bool response(herdr_t *h, herdr_lane_t lane, call_t call, const json_t *r)
{
    remote_item_t *item = &h->view.items[h->selected];
    if (call == HELLO) return hello(h, lane, r);
    if (call == SUBSCRIBE) {
        if (!number(field(r, "seq"), &h->seq) || !is(field(r, "terminals"), '[') || !empty(field(r, "channel")))
            return false;
        h->subscribed = h->dirty = true;
        h->heartbeat = h->now;
        return true;
    }
    if (call >= LIST && call < SEND && h->dirty) {
        if (h->request.serial) finish(h, REMOTE_FAILED, false);
        return true;
    }
    switch (call) {
    case LIST:
        if (!inventory(h, r)) return false;
        if (h->cfg->preset_count) return queue(h, HERDR_RPC, PRESETS, "templates.list", "{}");
        break;
    case PRESETS:
        if (!presets(h, r, false)) return false;
        break;
    case BEFORE_READ:
    case AFTER_READ:
    case CHECK_AGENT:
        if (!matches(h, r) || h->now - item->updated_ms >= REMOTE_STALE_MS) {
            finish(h, REMOTE_FAILED, false);
            return true;
        }
        if (call == BEFORE_READ) return terminal_call(h, READ, "terminal.read");
        if (call == CHECK_AGENT) {
            if (h->request.action.kind == REMOTE_REPLY) return send_text(h);
            return terminal_call(h, INTERRUPT, "terminal.interrupt");
        }
        remote_clear(item->body, sizeof(item->body));
        strcpy(item->body, h->tail);
        remote_clear(h->tail, sizeof(h->tail));
        item->partial = h->partial;
        item->revision = ++h->revision;
        item->updated_ms = h->now;
        return true;
    case READ:
        return tail(h, r) && terminal_call(h, AFTER_READ, "terminal.get");
    case CHECK_PRESET: {
        if (!presets(h, r, true) || h->now - item->updated_ms >= REMOTE_STALE_MS) {
            finish(h, REMOTE_FAILED, false);
            return true;
        }
        char params[112];
        snprintf(params, sizeof(params), "{\"argv\":[\"%s\"],\"keep\":false}", item->title);
        return queue(h, HERDR_RPC, RUN, "terminal.run", params);
    }
    case SEND: {
        uint64_t turn;
        if (!number(field(r, "turn"), &turn)) return false;
        finish(h, REMOTE_ACCEPTED, false); // admission, not completion
        return true;
    }
    case INTERRUPT: {
        const char *outcome = string(field(r, "outcome"));
        if (eq(outcome, "stopped") || eq(outcome, "exited")) finish(h, REMOTE_INTERRUPTED, false);
        else if (eq(outcome, "still_working")) finish(h, REMOTE_FAILED, false);
        else return false;
        return true;
    }
    case RUN: {
        uint64_t birth;
        const json_t *sent = field(field(r, "first_message"), "sent");
        if (!eq(string(field(r, "template")), item->title) || !address_id(string(field(r, "address"))) ||
            !number(field(r, "created_ms"), &birth) || !birth || (!is(sent, 't') && !is(sent, 'f'))) return false;
        finish(h, REMOTE_ACCEPTED, is(sent, 'f'));
        return true;
    }
    default: return false;
    }
    h->fresh = true;
    h->refreshed = h->now;
    return true;
}

static bool frame(herdr_t *h, herdr_lane_t lane)
{
    pipe_t *p = &h->pipes[lane];
    const json_t *root = h->tokens;
    if (!json_parse_line(p->line, h->tokens, TOKENS) || !eq(string(field(root, "jsonrpc")), "2.0")) return false;
    if (lane == HERDR_EVENTS && p->call == NONE) return notification(h, root);
    uint64_t id;
    const json_t *result = field(root, "result"), *error = field(root, "error");
    if (!p->call || p->offset != p->length || !number(field(root, "id"), &id) || id != p->id ||
        field(root, "method") || (result && error)) return false;
    call_t call = p->call;
    p->call = NONE;
    if (error) {
        const char *kind = string(field(field(error, "data"), "kind"));
        if (call < BEFORE_READ || !kind) return false;
        // Only definite rejections count as failure. Unavailable may mean
        // spawn_pending: the process could already be running.
        bool refused = eq(kind, "denied") || eq(kind, "not_found") || eq(kind, "invalid_params") ||
            (call == SEND && (eq(kind, "status_mismatch") || eq(kind, "blocked"))) ||
            (call == RUN && (eq(kind, "invalid_template") || eq(kind, "spawn_failed")));
        if (call >= SEND && !refused) return false;
        finish(h, REMOTE_FAILED, false);
        return true;
    }
    return is(result, '{') && response(h, lane, call, result);
}

static bool authorized(const herdr_t *h)
{
    const remote_state_t *s = h->owner;
    if (!s) return true;
    if (s->lock != REMOTE_OPEN || s->epoch != h->request.action.epoch ||
        s->serial != h->request.serial || s->outcome != REMOTE_SENDING) return false;
    const pipe_t *p = &h->pipes[HERDR_RPC];
    if (h->sent && p->offset == p->length) return true; // still collect the receipt
    const remote_item_t *row = remote_find(s, h->request.action.target);
    return row && row->revision == h->request.action.revision && s->now - row->updated_ms < REMOTE_STALE_MS;
}

bool herdr_feed(herdr_t *h, herdr_lane_t lane, const uint8_t *data, size_t size)
{
    if (!h || !h->cfg || (unsigned)lane > HERDR_EVENTS || (size && !data)) return false;
    if (!authorized(h)) return failed(h);
    pipe_t *p = &h->pipes[lane];
    while (size) {
        // A response cannot start before the entire request has left, even
        // if its terminating LF does not arrive until the next pump.
        if ((!h->subscribed || lane == HERDR_RPC) && (!p->call || p->offset != p->length)) return failed(h);
        const uint8_t *lf = memchr(data, '\n', size);
        size_t n = lf ? (size_t)(lf-data) : size;
        if (n > FRAME - p->used || memchr(data, 0, n)) return failed(h);
        memcpy(p->line + p->used, data, n);
        p->used += n;
        if (!lf) break;
        p->line[p->used] = 0;
        if (!frame(h, lane)) return failed(h);
        remote_clear(p->line, p->used);
        p->used = 0;
        size -= n + 1;
        data = lf + 1;
    }
    return refresh(h) || failed(h);
}

bool herdr_tick(herdr_t *h, uint64_t now)
{
    if (!h || !h->cfg) return false;
    if (now < h->now || !authorized(h) || (h->subscribed && now - h->heartbeat >= HEARTBEAT_TIMEOUT))
        return failed(h);
    h->now = now;
    const pipe_t *rpc = &h->pipes[HERDR_RPC];
    if (rpc->call >= SEND && rpc->offset < rpc->length &&
        now - h->view.items[h->selected].updated_ms >= REMOTE_STALE_MS && !changed(h)) return failed(h);
    for (unsigned i = 0; i < 2; ++i) {
        pipe_t *p = &h->pipes[i];
        if (p->call && now >= p->deadline) return failed(h);
    }
    if (h->fresh && h->pipes[HERDR_RPC].call == NONE && now - h->refreshed >= 30000) changed(h);
    return refresh(h) || failed(h);
}

const char *herdr_output(const herdr_t *h, herdr_lane_t lane)
{
    if (!h || (unsigned)lane > HERDR_EVENTS || !authorized(h)) return NULL;
    const pipe_t *p = &h->pipes[lane];
    if (p->call >= SEND && h->pipes[HERDR_EVENTS].used) return NULL;
    return p->offset < p->length ? p->out + p->offset : NULL;
}

bool herdr_written(herdr_t *h, herdr_lane_t lane, size_t bytes)
{
    if (!herdr_output(h, lane)) return false;
    pipe_t *p = &h->pipes[lane];
    if (bytes > p->length - p->offset) return failed(h);
    if (p->call >= SEND && bytes) h->sent = true;
    p->offset += bytes;
    if (p->offset == p->length) remote_clear(p->out, p->length);
    return true;
}

const remote_snapshot_t *herdr_view(const herdr_t *h)
{
    return h && h->fresh ? &h->view : NULL;
}

void herdr_idle_counts(herdr_t *h, unsigned *attention)
{
    if (!h->fresh || !h->view.online) return;
    *attention = 0;
    for (unsigned i = 0; i < h->view.count; ++i)
        if (h->view.items[i].status == REMOTE_REVIEW) ++*attention;
    remote_clear(&h->view, sizeof(h->view));
    remote_clear(h->targets, sizeof(h->targets));
}

static bool select_target(herdr_t *h, remote_id_t id)
{
    if (!herdr_view(h) || h->pipes[HERDR_RPC].call != NONE || h->receipt.event.sequence) return false;
    for (unsigned i = 0; i < h->view.count; ++i) {
        if (same(h->view.items[i].id, id)) {
            h->selected = i;
            return true;
        }
    }
    return false;
}

bool herdr_read(herdr_t *h, remote_id_t target)
{
    if (!select_target(h, target)) return false;
    const remote_item_t *r = &h->view.items[h->selected];
    // Never replace a structured permission warning with terminal text.
    return r->tab == REMOTE_HOME && r->status != REMOTE_REVIEW && terminal_call(h, BEFORE_READ, "terminal.get");
}

bool herdr_submit(herdr_t *h, remote_state_t *owner, const remote_request_t *req)
{
    if (!owner || !req || !select_target(h, req->action.target)) return false;
    const remote_item_t *item = &h->view.items[h->selected];
    const remote_item_t *shown = remote_find(owner, item->id);
    if (!shown || item->partial || item->capability != req->action.kind || item->revision != req->action.revision ||
        h->now - item->updated_ms >= REMOTE_STALE_MS || !eq(shown->title, item->title) || !eq(shown->host, item->host) ||
        !eq(shown->body, item->body) || !eq(shown->source, item->source) || shown->status != item->status ||
        !remote_apply(owner, &(remote_event_t){.kind=REMOTE_SUBMIT,.request=req})) return false;
    h->request = *req;
    h->owner = owner;
    bool ok = item->tab == REMOTE_PRESETS ? queue(h, HERDR_RPC, CHECK_PRESET, "templates.list", "{}") :
        terminal_call(h, CHECK_AGENT, "terminal.get");
    if (!ok) failed(h);
    return true;
}
