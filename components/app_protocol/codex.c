// SPDX-License-Identifier: Apache-2.0
#include "codex.h"
#include "codex_policy.h"
#include <psa/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
enum {
    FRAME = 24576, TOKENS = 2048, EARLY = 8192, TEXT = 4096,
    PARAMS = 3072, ID = 129, CURSOR = 257, MODELS = 64, PAGES = 16, REFUSALS = 4,
    RPC_MS = 15000, TURN_MS = 180000, CATALOG_MS = 180000,
};
typedef enum { NONE, INIT, INITIALIZED, ACCOUNT, CATALOG, BEFORE_THREAD, THREAD,
               MCP, BEFORE_TURN, TURN, STOP } call_t;
typedef enum { NOTICE_OK, NOTICE_BAD, NOTICE_DEFER } notice_t;

struct codex {
    const remote_state_t *owner;
    const char *status;
    uint64_t epoch, now, rpc_since, turn_since, refusal_since, line_since, catalog_at;
    cx_state_t state;
    cx_auth_t auth;
    call_t call;
    unsigned id, count, pages, selected, refuse_head, refuse_count;
    size_t used, out_off, out_len, refuse_off, text_len, item_start, early_used;
    uint8_t account_stamp[32];
    bool dead, turn_sent, partial;
    char workspace[REMOTE_TEXT + 1], prompt[REMOTE_TEXT + 1], profile[41];
    char thread[ID], turn[ID], item[ID], models[MODELS][ID], cursors[PAGES][CURSOR];
    char line[FRAME + 1], text[TEXT + 1], early[EARLY], out[PARAMS + 128];
    char refuse[REFUSALS][6 * ID + 96];
    json_t tokens[TOKENS];
};

static bool eq(const json_t *v, const char *s)
{
    return is(v, '"') && !strcmp(v->text, s);
}

static bool absent(const json_t *v) { return !v || is(v, 'n'); }

static bool identifier(const char *s, bool model)
{
    if (!s || !*s || strlen(s) >= ID) return false;
    return s[strspn(s, model ? "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:"
                              : "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")] == 0;
}

static bool visible(const codex_t *c)
{
    return c && !c->dead && c->owner->lock == REMOTE_OPEN && c->owner->epoch == c->epoch;
}

static bool terminal(cx_state_t state)
{
    return state == CX_COMPLETE || state == CX_INTERRUPTED || state == CX_FAILED || state == CX_UNKNOWN;
}

static void clear_text(codex_t *c)
{
    remote_clear(c->text, c->text_len);
    c->text_len = c->item_start = 0;
    c->item[0] = 0;
    c->partial = false;
}

static bool close_link(codex_t *c, cx_state_t state, const char *status)
{
    remote_clear(c, sizeof(*c));
    c->dead = true;
    c->state = state;
    c->status = status;
    return false;
}

static bool lost(codex_t *c, const char *status)
{
    if (terminal(c->state)) return close_link(c, c->state, c->status);
    bool uncertain = c->turn_sent || (c->call == THREAD && (!c->out_len || c->out_off));
    return uncertain ? close_link(c, CX_UNKNOWN, "Unknown outcome. Check the computer before acting again. No retry.") :
                       close_link(c, CX_FAILED, status);
}

static bool permitted(codex_t *c)
{
    if (visible(c)) return true;
    if (c && !c->dead) return lost(c, "Codex connection closed after lock or session change.");
    return false;
}

static bool queue(codex_t *c, call_t call, const char *method, const char *params)
{
    if (c->call != NONE || c->out_len) return false;
    int n;
    if (call == INITIALIZED) n = snprintf(c->out, sizeof(c->out), "{\"method\":\"initialized\"}\n");
    else n = snprintf(c->out, sizeof(c->out), "{\"id\":%u,\"method\":\"%s\",\"params\":%s}\n",
                      ++c->id, method, params);
    if (n <= 0 || (size_t)n >= sizeof(c->out)) return false;
    c->call = call;
    c->out_len = (size_t)n;
    c->rpc_since = c->now;
    return true;
}

static bool account(codex_t *c, call_t call)
{
    return queue(c, call, "account/read", "{\"refreshToken\":false}");
}

static bool make_profile(codex_t *c)
{
    uint8_t bytes[16];
    if (psa_generate_random(bytes, sizeof(bytes)) != PSA_SUCCESS) {
        remote_clear(bytes, sizeof(bytes));
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    memcpy(c->profile, "mosaico-", 8);
    for (size_t i = 0; i < sizeof(bytes); ++i) {
        c->profile[8 + 2 * i] = hex[bytes[i] >> 4];
        c->profile[9 + 2 * i] = hex[bytes[i] & 15];
    }
    remote_clear(bytes, sizeof(bytes));
    return true;
}

static bool begin_thread(codex_t *c)
{
    char params[PARAMS];
    return make_profile(c) &&
           cx_thread_params(params, sizeof(params), c->workspace, c->models[c->selected], c->profile) >= 0 &&
           queue(c, THREAD, "thread/start", params);
}

static bool begin_turn(codex_t *c)
{
    char params[PARAMS];
    bool ok = cx_turn_params(params, sizeof(params), c->workspace, c->models[c->selected],
                             c->thread, c->prompt) >= 0 && queue(c, TURN, "turn/start", params);
    remote_clear(c->prompt, sizeof(c->prompt));
    remote_clear(params, sizeof(params));
    return ok;
}

// Escape already decoded UTF-8. Max expansion is six bytes per input byte.
static void quote(char *out, const char *s)
{
    static const char hex[] = "0123456789abcdef";
    *out++ = '"';
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p < 32) {
            memcpy(out, "\\u00", 4);
            out += 4;
            *out++ = hex[*p >> 4];
            *out++ = hex[*p & 15];
        } else {
            if (*p == '"' || *p == '\\') *out++ = '\\';
            *out++ = (char)*p;
        }
    }
    *out++ = '"';
    *out = 0;
}

static bool catalog(codex_t *c, const char *cursor)
{
    if (!cursor) return queue(c, CATALOG, "model/list", "{\"limit\":5,\"includeHidden\":false}");
    char encoded[6 * CURSOR + 3], params[sizeof(encoded) + 64];
    quote(encoded, cursor);
    int n = snprintf(params, sizeof(params), "{\"limit\":5,\"includeHidden\":false,\"cursor\":%s}", encoded);
    return n > 0 && (size_t)n < sizeof(params) && queue(c, CATALOG, "model/list", params);
}

static bool models(codex_t *c, const json_t *result)
{
    const json_t *data = field(result, "data"), *next = field(result, "nextCursor");
    if (!is(data, '[')) return false;
    EACH_VALUE(model, data) {
        const json_t *hidden = field(model, "hidden");
        if (is(hidden, 't')) continue;
        const char *id = string(field(model, "model"));
        if (!is(hidden, 'f') || !identifier(id, true)) return false;
        unsigned i = 0;
        for (; i < c->count; ++i) if (!strcmp(c->models[i], id)) break;
        if (i < c->count) continue;
        if (c->count == MODELS) return false;
        strcpy(c->models[c->count++], id);
    }
    if (absent(next)) {
        c->state = c->count ? CX_READY : CX_FAILED;
        c->catalog_at = c->now;
        c->status = c->count ? "Choose a model for the Codex coding agent." : "No Codex models available.";
        return true;
    }
    const char *cursor = string(next);
    if (!cursor || !*cursor || next->length >= CURSOR || c->pages == PAGES - 1) return false;
    for (unsigned i = 0; i < c->pages; ++i) if (!strcmp(c->cursors[i], cursor)) return false;
    strcpy(c->cursors[c->pages++], cursor);
    return catalog(c, cursor);
}

// account/read exposes no identity for API keys. For ChatGPT, bind both
// rechecks to the discovery identity and plan, never to a display string.
static bool same_account(codex_t *c, call_t call, const json_t *a)
{
    const json_t *email = field(a, "email"), *plan = field(a, "planType");
    if (!is(email, '"') || !email->length || email->length > 320 ||
        !identifier(string(plan), false) || eq(plan, "unknown")) return false;
    uint8_t identity[321 + ID], stamp[32];
    size_t length, n = email->length + 1;
    memcpy(identity, email->text, n);
    memcpy(identity + n, plan->text, plan->length);
    bool valid = psa_hash_compute(PSA_ALG_SHA_256, identity, n + plan->length,
                                  stamp, sizeof(stamp), &length) == PSA_SUCCESS && length == sizeof(stamp);
    if (valid && call == ACCOUNT) memcpy(c->account_stamp, stamp, sizeof(stamp));
    else if (valid) valid = !memcmp(c->account_stamp, stamp, sizeof(stamp));
    remote_clear(identity, sizeof(identity));
    remote_clear(stamp, sizeof(stamp));
    return valid;
}

static bool rpc_account(codex_t *c, call_t call, const json_t *result)
{
    const json_t *a = field(result, "account"), *type = field(a, "type");
    if (!is(field(result, "requiresOpenaiAuth"), 't')) {
        return close_link(c, CX_FAILED, "Codex OpenAI account routing could not be verified.");
    }
    cx_auth_t mode = CX_NO_AUTH;
    if (eq(type, "chatgpt")) mode = CX_CHATGPT;
    else if (eq(type, "apiKey")) mode = CX_API_KEY;
    else if (!absent(a)) return close_link(c, CX_FAILED, "Unsupported Codex account mode.");
    if ((call != ACCOUNT && mode != c->auth) || (mode == CX_CHATGPT && !same_account(c, call, a)))
        return close_link(c, CX_FAILED, "Cannot verify the same Codex account and plan. Reconnect and review.");
    if (call != ACCOUNT) {
        return call == BEFORE_THREAD ? begin_thread(c) : begin_turn(c);
    }
    c->auth = mode;
    if (mode != CX_NO_AUTH) return catalog(c, NULL);
    c->state = CX_SIGN_IN;
    c->status = "Sign in to Codex on the computer, then reconnect.";
    return true;
}

static bool rpc_thread(codex_t *c, const json_t *result)
{
    if (!cx_thread_valid(result, c->workspace, c->models[c->selected], c->profile)) {
        return close_link(c, CX_FAILED, "Codex did not confirm the selected model or workspace policy.");
    }
    strcpy(c->thread, string(field(field(result, "thread"), "id")));
    char params[ID + 64];
    int n = snprintf(params, sizeof(params), "{\"threadId\":\"%s\",\"limit\":1,\"detail\":\"toolsAndAuthOnly\"}", c->thread);
    return n > 0 && (size_t)n < sizeof(params) && queue(c, MCP, "mcpServerStatus/list", params);
}

static bool quota(const json_t *info)
{
    return eq(info, "usageLimitExceeded") || eq(info, "rateLimitExceeded") ||
           eq(info, "sessionBudgetExceeded");
}

static const char *turn_error(const json_t *err)
{
    return quota(field(err, "codexErrorInfo")) ? "Codex usage or rate limit reached." : "Codex turn failed.";
}

static bool turn_shape(const json_t *turn)
{
    return identifier(string(field(turn, "id")), false) && is(field(turn, "items"), '[');
}

static bool message_text(codex_t *c, const char *item, const json_t *text, bool complete);

static bool agent_item(codex_t *c, const json_t *item)
{
    if (!is(field(item, "type"), '"')) return false;
    return !eq(field(item, "type"), "agentMessage") ||
           message_text(c, string(field(item, "id")), field(item, "text"), true);
}

static bool finish_turn(codex_t *c, const json_t *turn)
{
    const json_t *state = field(turn, "status"), *err = field(turn, "error");
    if (eq(state, "completed") && absent(err)) {
        // Some servers omit the item list; others supply an authoritative
        // transcript instead of (or in addition to) intermediate events.
        bool rebuild = false;
        const json_t *items = field(turn, "items");
        EACH_VALUE(item, items) {
            if (!eq(field(item, "type"), "agentMessage")) continue;
            if (!rebuild) { clear_text(c); rebuild = true; }
            if (!agent_item(c, item)) return false;
        }
        c->state = CX_COMPLETE;
        c->status = c->partial ? "Codex completed; output truncated." : "Codex completed.";
    } else if (eq(state, "interrupted") && absent(err)) {
        c->state = CX_INTERRUPTED;
        c->status = "Codex turn interrupted.";
        clear_text(c);
    } else if (eq(state, "failed") && (absent(err) || is(field(err, "message"), '"'))) {
        c->state = CX_FAILED;
        c->status = turn_error(err);
    } else return false;
    c->turn_sent = false;
    return true;
}

static bool rpc_turn(codex_t *c, const json_t *result)
{
    const json_t *turn = field(result, "turn");
    if (!turn_shape(turn)) return false;
    strcpy(c->turn, string(field(turn, "id")));
    if (!eq(field(turn, "status"), "inProgress")) return finish_turn(c, turn);
    if (!absent(field(turn, "error"))) return false;
    c->state = CX_RUNNING;
    c->status = "Codex coding agent is running.";
    c->turn_since = c->now;
    return true;
}

static bool exact_version(const json_t *result)
{
    static const char prefix[] = "mosaico/0.153.4 ";
    const char *ua = string(field(result, "userAgent"));
    const json_t *os = field(result, "platformOs");
    return ua && !strncmp(ua, prefix, sizeof(prefix) - 1) &&
           eq(field(result, "platformFamily"), "unix") && (eq(os, "macos") || eq(os, "linux"));
}

static bool response(codex_t *c, const json_t *frame)
{
    uint64_t id;
    const json_t *r = field(frame, "result"), *err = field(frame, "error");
    if (!number(field(frame, "id"), &id) || id != c->id || c->call == NONE || c->out_len ||
        field(frame, "params") || (!!r == !!err)) return false;
    call_t call = c->call;
    if (err) {
        const json_t *code = field(err, "code"), *data = field(err, "data");
        if (!is(code, '#') || !is(field(err, "message"), '"')) return false;
        for (size_t i = code->text[0] == '-'; i < code->length; ++i) {
            if (code->text[i] < '0' || code->text[i] > '9') return false;
        }
        c->call = NONE;
        if (call == STOP) return lost(c, "Codex could not confirm the stop request.");
        return close_link(c, CX_FAILED, (code->length == 3 && !memcmp(code->text, "429", 3)) ||
                          quota(field(data, "codexErrorInfo")) ? "Codex usage or rate limit reached." :
                          "Codex refused the request. Check the computer.");
    }
    if (!is(r, '{')) return false;
    // A malformed turn reply is not evidence that the submitted turn did not run.
    c->call = NONE;
    switch (call) {
    case INIT:
        if (!exact_version(r)) return close_link(c, CX_FAILED, "Unsupported Codex App Server version or platform.");
        return queue(c, INITIALIZED, NULL, NULL);
    case ACCOUNT: case BEFORE_THREAD: case BEFORE_TURN: return rpc_account(c, call, r);
    case CATALOG: return models(c, r);
    case THREAD: return rpc_thread(c, r);
    case MCP: {
        const json_t *data = field(r, "data");
        if (!is(data, '[') || data->width != 1 || !absent(field(r, "nextCursor"))) {
            return close_link(c, CX_FAILED, "Codex external tools could not be ruled out.");
        }
        return account(c, BEFORE_TURN);
    }
    case TURN: return rpc_turn(c, r);
    case STOP: return r->width == 1;
    default: return false;
    }
}

static bool refusal(codex_t *c, const json_t *id)
{
    char encoded[6 * ID + 3];
    if (is(id, '"') && id->length < ID) quote(encoded, id->text);
    else if (is(id, '#')) {
        const char *s = id->text;
        unsigned sign = s[0] == '-';
        uint64_t n;
        json_t digits = *id;
        digits.text += sign;
        digits.length -= (uint16_t)sign;
        if (!number(&digits, &n) || n > (uint64_t)INT64_MAX + sign || id->length > 20) return false;
        memcpy(encoded, s, id->length);
        encoded[id->length] = 0;
    } else return false;
    if (c->refuse_count == REFUSALS) return false;
    char *out = c->refuse[(c->refuse_head + c->refuse_count) % REFUSALS];
    int n = snprintf(out, sizeof(c->refuse[0]), "{\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Request not permitted\"}}\n", encoded);
    if (n <= 0 || (size_t)n >= sizeof(c->refuse[0])) return false;
    if (!c->refuse_count++) c->refusal_since = c->now;
    return true;
}

static bool message_text(codex_t *c, const char *item, const json_t *d, bool complete)
{
    if (!identifier(item, false) || !is(d, '"')) return false;
    const unsigned char *s = (const unsigned char *)d->text;
    for (size_t i = 0; i < d->length; ++i) {
        if ((s[i] < 32 && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') || s[i] == 127 ||
            (s[i] == 0xc2 && s[i + 1] >= 0x80 && s[i + 1] <= 0x9f)) return false;
    }
    if (c->state == CX_STOPPING || (!d->length && !complete)) return true;
    if (complete && !strcmp(item, c->item)) {
        remote_clear(c->text + c->item_start, c->text_len - c->item_start);
        c->text_len = c->item_start;
        c->partial = false;
    } else if (c->partial) return true;
    else if (strcmp(item, c->item)) {
        if (c->text_len && c->text_len < TEXT) c->text[c->text_len++] = '\n';
        c->item_start = c->text_len;
        strcpy(c->item, item);
    }
    size_t n = d->length;
    if (n > TEXT - c->text_len) {
        n = TEXT - c->text_len;
        while (n && (s[n] & 0xc0) == 0x80) --n;
        c->partial = true;
        c->status = "Codex is running; output truncated.";
    }
    memcpy(c->text + c->text_len, s, n);
    c->text_len += n;
    c->text[c->text_len] = 0;
    return true;
}

static bool settings(const codex_t *c, const json_t *r)
{
    const json_t *active = field(r, "activePermissionProfile"), *sandbox = field(r, "sandboxPolicy");
    return eq(field(r, "model"), c->models[c->selected]) && eq(field(r, "modelProvider"), "openai") &&
           eq(field(r, "approvalPolicy"), "never") && eq(field(r, "cwd"), c->workspace) &&
           eq(field(active, "id"), c->profile) && absent(field(active, "extends")) &&
           eq(field(sandbox, "type"), "readOnly") && is(field(sandbox, "networkAccess"), 'f') &&
           absent(field(r, "serviceTier"));
}

static notice_t notice(codex_t *c, const char *method, const json_t *p)
{
    if (!strcmp(method, "account/updated")) {
        const json_t *mode = field(p, "authMode");
        if (!is(p, '{') || (!absent(mode) && !is(mode, '"'))) return NOTICE_BAD;
        if (c->auth != CX_NO_AUTH) {
            lost(c, "Codex account changed. Reconnect and review.");
            return NOTICE_BAD;
        }
        return NOTICE_OK;
    }
    if (!strcmp(method, "account/rateLimits/updated")) {
        const json_t *rate = field(p, "rateLimits");
        if (!is(rate, '{')) return NOTICE_BAD;
        if (!terminal(c->state) && (is(field(rate, "spendControlReached"), 't') ||
            is(field(rate, "rateLimitReachedType"), '"'))) {
            if (c->turn_sent) c->status = "Codex reports an account limit.";
            else {
                close_link(c, CX_FAILED, "Codex usage or rate limit reached.");
                return NOTICE_BAD;
            }
        }
        return NOTICE_OK;
    }
    bool started = !strcmp(method, "turn/started"), completed = !strcmp(method, "turn/completed");
    bool message = !strcmp(method, "item/agentMessage/delta"), error = !strcmp(method, "error");
    bool reroute = !strcmp(method, "model/rerouted"), changed = !strcmp(method, "thread/settings/updated");
    bool closed = !strcmp(method, "thread/closed"), item = !strcmp(method, "item/completed");
    bool status = !strcmp(method, "thread/status/changed"), mcp = !strcmp(method, "mcpServer/startupStatus/updated");
    if (!(started || completed || message || item || error || reroute || changed || closed || status || mcp))
        return NOTICE_OK;
    if (terminal(c->state) && !reroute) return NOTICE_OK;
    const json_t *thread = field(p, "threadId");
    if (mcp && absent(thread)) {
        if (!c->thread[0]) return NOTICE_OK;
    } else {
        if (!identifier(string(thread), false)) return NOTICE_BAD;
        if (!eq(thread, c->thread)) return NOTICE_OK;
    }
    if (mcp) {
        if (eq(field(p, "status"), "failed") || eq(field(p, "status"), "cancelled")) return NOTICE_OK;
        lost(c, "Codex external tools detected. Request cancelled.");
        return NOTICE_BAD;
    }
    if (status && (c->turn_sent || eq(field(field(p, "status"), "type"), "idle"))) return NOTICE_OK;
    if (changed || closed) {
        if (changed && settings(c, field(p, "threadSettings"))) return NOTICE_OK;
        lost(c, "Codex thread or routing policy changed. Reconnect and review.");
        return NOTICE_BAD;
    }
    // A terminal turn/start receipt clears turn_sent before deferred notices
    // are replayed. A matching reroute still overrides that receipt.
    if ((!c->turn_sent && !terminal(c->state)) || (c->call == TURN && c->out_len)) {
        lost(c, "Unexpected activity on the new Codex thread. Reconnect and review.");
        return NOTICE_BAD;
    }
    const json_t *turn = field(p, "turn");
    const json_t *id = started || completed ? field(turn, "id") : field(p, "turnId");
    if (!identifier(string(id), false)) return NOTICE_BAD;
    if (c->call == TURN && !c->out_len) return NOTICE_DEFER;
    if (!eq(id, c->turn)) return NOTICE_OK;
    if (reroute) {
        close_link(c, CX_UNKNOWN, "Model reroute. Unknown outcome. Check the computer. No retry.");
        return NOTICE_BAD;
    }
    if (c->state != CX_RUNNING && c->state != CX_STOPPING) return NOTICE_OK;
    if (message) return message_text(c, string(field(p, "itemId")), field(p, "delta"), false) ? NOTICE_OK : NOTICE_BAD;
    if (item) return agent_item(c, field(p, "item")) ? NOTICE_OK : NOTICE_BAD;
    if (error) {
        const json_t *err = field(p, "error"), *retry = field(p, "willRetry");
        if (!is(field(err, "message"), '"') || (!is(retry, 't') && !is(retry, 'f'))) return NOTICE_BAD;
        if (is(retry, 't')) {
            if (quota(field(err, "codexErrorInfo"))) {
                lost(c, "Codex hit a usage or rate limit and reported a retry. Connection closed.");
                return NOTICE_BAD;
            }
            if (c->state == CX_RUNNING) c->status = "Codex is retrying on the computer.";
        } else {
            c->state = CX_FAILED;
            c->status = turn_error(err);
            c->turn_sent = false;
        }
        return NOTICE_OK;
    }
    if (!turn_shape(turn)) return NOTICE_BAD;
    if (started) return eq(field(turn, "status"), "inProgress") && absent(field(turn, "error")) ? NOTICE_OK : NOTICE_BAD;
    if (!finish_turn(c, turn)) return NOTICE_BAD;
    if (c->call == STOP && c->out_len && !c->out_off) {
        remote_clear(c->out, c->out_len);
        c->out_len = 0;
        c->call = NONE;
    }
    return NOTICE_OK;
}

static notice_t dispatch(codex_t *c, char *line)
{
    json_t *root = c->tokens;
    if (!json_parse_line(line, root, COUNT(c->tokens)) || !is(root, '{') || field(root, "jsonrpc")) return NOTICE_BAD;
    const json_t *method = field(root, "method");
    if (!method) return response(c, root) ? NOTICE_OK : NOTICE_BAD;
    if (!is(method, '"') || !method->length || field(root, "result") || field(root, "error")) return NOTICE_BAD;
    const json_t *id = field(root, "id"), *params = field(root, "params");
    if (id) return refusal(c, id) ? NOTICE_OK : NOTICE_BAD;
    return notice(c, method->text, params);
}

static bool invalid(codex_t *c)
{
    return c->dead ? false : lost(c, "Invalid or unsupported Codex protocol data. Connection closed.");
}

// Notifications can arrive before the turn/start receipt. Save only bounded
// notifications for our thread, then dispatch them against the authoritative ID.
static bool frame(codex_t *c)
{
    size_t n = c->used + 1;
    bool can_save = c->call == TURN && !c->out_len && n <= sizeof(c->early) - c->early_used;
    char *saved = c->early + c->early_used;
    c->line[c->used] = 0;
    if (can_save) memcpy(saved, c->line, n);
    notice_t received = dispatch(c, c->line);
    if (received == NOTICE_BAD) return invalid(c);
    remote_clear(c->line, n);
    c->used = 0;
    if (received == NOTICE_DEFER) {
        if (!can_save) return invalid(c);
        c->early_used += n;
        return true;
    }
    if (can_save) remote_clear(saved, n);
    if (c->call != TURN && c->early_used) {
        for (size_t offset = 0; offset < c->early_used;) {
            char *pending = c->early + offset;
            offset += strlen(pending) + 1;
            if (dispatch(c, pending) != NOTICE_OK) return invalid(c);
        }
        remote_clear(c->early, c->early_used);
        c->early_used = 0;
    }
    return true;
}

codex_t *cx_new(const remote_state_t *owner, const char *workspace, uint64_t now)
{
    if (!owner || owner->lock != REMOTE_OPEN || !cx_workspace(workspace) || psa_crypto_init() != PSA_SUCCESS) return NULL;
    codex_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->owner = owner;
    c->epoch = owner->epoch;
    c->now = now;
    c->state = CX_DISCOVERING;
    c->status = "Checking Codex App Server and account mode.";
    strcpy(c->workspace, workspace);
    if (!queue(c, INIT, "initialize", "{\"clientInfo\":{\"name\":\"mosaico\",\"title\":\"Mosaico\",\"version\":\"1.4.2\"},"
               "\"capabilities\":{\"experimentalApi\":true}}")) {
        cx_free(c);
        return NULL;
    }
    return c;
}

void cx_free(codex_t *c)
{
    if (!c) return;
    remote_clear(c, sizeof(*c));
    free(c);
}

bool cx_tick(codex_t *c, uint64_t now)
{
    if (!permitted(c)) return false;
    if (now < c->now) return lost(c, "Codex connection clock changed.");
    c->now = now;
    if (c->state == CX_READY && now - c->catalog_at >= CATALOG_MS)
        return lost(c, "Model list expired. Reconnect to refresh.");
    if ((c->call != NONE && now - c->rpc_since >= RPC_MS) ||
        (c->refuse_count && now - c->refusal_since >= RPC_MS) ||
        (c->used && now - c->line_since >= RPC_MS) ||
        (c->state == CX_RUNNING && now - c->turn_since >= TURN_MS) ||
        (c->state == CX_STOPPING && now - c->turn_since >= RPC_MS)) {
        return lost(c, "Codex timed out. Check the computer before trying again.");
    }
    return true;
}

bool cx_feed(codex_t *c, const uint8_t *bytes, size_t size)
{
    if (!permitted(c)) return false;
    if (!bytes && size) return invalid(c);
    while (size) {
        const uint8_t *lf = memchr(bytes, '\n', size);
        size_t n = lf ? (size_t)(lf - bytes) : size;
        if (n > FRAME - c->used || memchr(bytes, 0, n)) return invalid(c);
        if (!c->used) c->line_since = c->now;
        memcpy(c->line + c->used, bytes, n);
        c->used += n;
        if (!lf) break;
        if (!frame(c)) return false;
        bytes += n + 1;
        size -= n + 1;
    }
    return true;
}

static bool refuse_first(const codex_t *c) { return c->refuse_count && !c->out_off; }

const char *cx_output(const codex_t *c)
{
    // A partial notification may revoke a new prompt. A stop already bound
    // to one thread and turn must still progress under continuous output.
    if (!visible(c) || (c->used && c->state != CX_STOPPING)) return NULL;
    if (refuse_first(c)) return c->refuse[c->refuse_head] + c->refuse_off;
    return c->out_len ? c->out + c->out_off : NULL;
}

bool cx_written(codex_t *c, size_t n)
{
    if (!permitted(c)) return false;
    if (refuse_first(c)) {
        char *out = c->refuse[c->refuse_head];
        size_t remaining = strlen(out + c->refuse_off);
        if (n > remaining) return invalid(c);
        c->refuse_off += n;
        if (n == remaining) {
            remote_clear(out, c->refuse_off);
            c->refuse_head = (c->refuse_head + 1) % REFUSALS;
            --c->refuse_count;
            c->refuse_off = 0;
        }
        return true;
    }
    if (!c->out_len || n > c->out_len - c->out_off) return invalid(c);
    if (n && c->call == TURN) c->turn_sent = true;
    c->out_off += n;
    if (c->out_off != c->out_len) return true;
    remote_clear(c->out, c->out_len);
    c->out_len = 0;
    c->out_off = 0;
    if (c->call != INITIALIZED) return true;
    c->call = NONE;
    return account(c, ACCOUNT) || invalid(c);
}

cx_state_t cx_state(const codex_t *c) { return c ? c->state : CX_FAILED; }
cx_auth_t cx_auth(const codex_t *c) { return visible(c) ? c->auth : CX_NO_AUTH; }
unsigned cx_count(const codex_t *c) { return visible(c) && c->state != CX_DISCOVERING ? c->count : 0; }
const char *cx_model(const codex_t *c, unsigned index) { return index < cx_count(c) ? c->models[index] : NULL; }
const char *cx_text(const codex_t *c) { return visible(c) ? c->text : ""; }
const char *cx_status(const codex_t *c) { return c ? c->status : "Codex is disconnected."; }

bool cx_start(codex_t *c, unsigned index, const char *text)
{
    if (!permitted(c) || c->state != CX_READY || index >= c->count || !text ||
        strlen(text) > REMOTE_TEXT || !text[strspn(text, " ")]) return false;
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) if (*p < 32 || *p > 126) return false;
    if (!account(c, BEFORE_THREAD)) return invalid(c);
    c->selected = index;
    strcpy(c->prompt, text);
    c->state = CX_STARTING;
    c->status = "Checking Codex account and workspace policy before sending.";
    return true;
}

bool cx_interrupt(codex_t *c)
{
    if (!permitted(c) || c->state != CX_RUNNING) return false;
    char params[2 * ID + 40];
    int n = snprintf(params, sizeof(params), "{\"threadId\":\"%s\",\"turnId\":\"%s\"}", c->thread, c->turn);
    if (n <= 0 || (size_t)n >= sizeof(params) || !queue(c, STOP, "turn/interrupt", params)) return invalid(c);
    clear_text(c);
    c->state = CX_STOPPING;
    c->turn_since = c->now;
    c->status = "Waiting for the Codex stop outcome.";
    return true;
}
