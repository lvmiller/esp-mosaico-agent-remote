// SPDX-License-Identifier: Apache-2.0
#include "codex.h"
#include "rpc_json.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define WORKSPACE "/lab/mosaico"
#define MODEL "fixture-codex"
#define ACCOUNT "{\"account\":{\"type\":\"chatgpt\",\"email\":\"private@example.invalid\",\"planType\":\"plus\"},\"requiresOpenaiAuth\":true}"
#define API_KEY "{\"account\":{\"type\":\"apiKey\"},\"requiresOpenaiAuth\":true}"
#define EMPTY_MCP "{\"data\":[],\"nextCursor\":null}"
#define MODEL_FIELDS "\"id\":\"catalog-fixture\",\"model\":\"" MODEL "\",\"hidden\":false,\"displayName\":\"Fixture\",\"description\":\"\",\"isDefault\":false,\"defaultReasoningEffort\":\"medium\",\"supportedReasoningEfforts\":[]"
#define MODEL_PAGE "{\"data\":[{" MODEL_FIELDS "}],\"nextCursor\":null}"
#define TURN_PROGRESS "{\"turn\":{\"id\":\"turn-1\",\"status\":\"inProgress\",\"items\":[]}}"
#define TURN_EVENT(id, status) "{\"method\":\"turn/completed\",\"params\":{\"threadId\":\"thread-1\",\"turn\":{\"id\":\"" id "\",\"status\":\"" status "\",\"items\":[]}}}\n"
#define DELTA(thread, turn, text) "{\"method\":\"item/agentMessage/delta\",\"params\":{\"threadId\":\"" thread "\",\"turnId\":\"" turn "\",\"itemId\":\"agent-1\",\"delta\":\"" text "\"}}\n"

static bool feed(codex_t *cx, const char *line)
{
    return cx_feed(cx, (const uint8_t *)line, strlen(line));
}

struct frame { char line[4096]; json_t node[256]; };

static const json_t *take(codex_t *cx, struct frame *wire, const char *method)
{
    const char *out = cx_output(cx);
    assert(out);
    size_t n = strlen(out);
    assert(n && n < sizeof(wire->line) && out[n - 1] == '\n');
    memcpy(wire->line, out, n - 1);
    wire->line[n - 1] = 0;
    assert(json_parse_line(wire->line, wire->node, sizeof(wire->node) / sizeof(wire->node[0])));
    assert(!field(wire->node, "jsonrpc"));
    const json_t *name = field(wire->node, "method");
    if (method) assert(is(name, '"') && !strcmp(name->text, method));
    else assert(!name);
    assert(cx_written(cx, 1));
    assert(!strcmp(cx_output(cx), out + 1));
    assert(cx_written(cx, n - 1));
    return field(wire->node, "params");
}

static uint64_t request(codex_t *cx, struct frame *wire, const char *method)
{
    take(cx, wire, method);
    uint64_t id;
    assert(number(field(wire->node, "id"), &id));
    return id;
}

static void initializes(codex_t *cx, const char *version, bool expected)
{
    struct frame wire;
    uint64_t id = request(cx, &wire, "initialize");
    assert(is(field(field(field(wire.node, "params"), "capabilities"), "experimentalApi"), 't'));
    char line[512];
    int n = snprintf(line, sizeof(line), "{\"id\":%" PRIu64 ",\"result\":{\"userAgent\":\"mosaico/%s (Linux; arm64) unknown (mosaico; 1.4.2)\",\"codexHome\":\"/private/codex\",\"platformFamily\":\"unix\",\"platformOs\":\"linux\"}}\n", id, version);
    assert(n > 10 && (size_t)n < sizeof(line));
    assert(cx_feed(cx, (const uint8_t *)line, 10));
    assert(!cx_output(cx));
    assert(cx_feed(cx, (const uint8_t *)line + 10, (size_t)n - 10) == expected);
    if (expected) {
        take(cx, &wire, "initialized");
        assert(!field(wire.node, "id"));
    }
}

static bool result(codex_t *cx, uint64_t id, const char *value)
{
    char line[4096];
    int n = snprintf(line, sizeof(line), "{\"id\":%" PRIu64 ",\"result\":%s}\n", id, value);
    assert(n > 0 && (size_t)n < sizeof(line));
    return feed(cx, line);
}

static uint64_t account_request(codex_t *cx)
{
    struct frame wire;
    uint64_t id = request(cx, &wire, "account/read");
    assert(is(field(field(wire.node, "params"), "refreshToken"), 'f'));
    return id;
}

static codex_t *connect(remote_state_t *owner, const char *auth)
{
    codex_t *cx = cx_new(owner, WORKSPACE, 10);
    assert(cx);
    initializes(cx, "0.153.4", true);
    uint64_t id = account_request(cx);
    assert(result(cx, id, auth));
    return cx;
}

static codex_t *ready(remote_state_t *owner)
{
    codex_t *cx = connect(owner, ACCOUNT);
    struct frame wire;
    uint64_t id = request(cx, &wire, "model/list");
    assert(result(cx, id, MODEL_PAGE));
    assert(cx_state(cx) == CX_READY && cx_auth(cx) == CX_CHATGPT);
    return cx;
}

static uint64_t thread_request(codex_t *cx, char profile[64])
{
    struct frame wire;
    uint64_t id = request(cx, &wire, "thread/start");
    const json_t *params = field(wire.node, "params");
    const char *name = string(field(params, "permissions"));
    assert(name && strlen(name) < 64);
    strcpy(profile, name);
    assert(strncmp(profile, "mosaico-", 8) == 0);
    assert(!strcmp(string(field(params, "cwd")), WORKSPACE));
    assert(!strcmp(string(field(params, "model")), MODEL));
    return id;
}

static bool thread_result(codex_t *cx, uint64_t id, const char *profile, bool network)
{
    char body[1024];
    int n = snprintf(body, sizeof(body), "{\"thread\":{\"id\":\"thread-1\",\"ephemeral\":true,\"cliVersion\":\"0.153.4\","
                     "\"cwd\":\"" WORKSPACE "\",\"model\":\"" MODEL "\",\"modelProvider\":\"openai\","
                     "\"canAcceptDirectInput\":true,\"status\":{\"type\":\"idle\"},\"turns\":[]},"
                     "\"cwd\":\"" WORKSPACE "\",\"model\":\"" MODEL "\",\"modelProvider\":\"openai\",\"approvalPolicy\":\"never\","
                     "\"runtimeWorkspaceRoots\":[],\"activePermissionProfile\":{\"id\":\"%s\"},"
                     "\"sandbox\":{\"type\":\"readOnly\",\"networkAccess\":%s},\"instructionSources\":[]}", profile, network ? "true" : "false");
    assert(n > 0 && (size_t)n < sizeof(body));
    return result(cx, id, body);
}

static void check_mcp(codex_t *cx, const char *page, bool expected)
{
    struct frame wire;
    uint64_t id = request(cx, &wire, "mcpServerStatus/list");
    assert(!strcmp(string(field(field(wire.node, "params"), "threadId")), "thread-1"));
    assert(result(cx, id, page) == expected);
}

static void approve_start(codex_t *cx)
{
    assert(cx_start(cx, 0, "Review this \"code\"."));
    assert(!cx_start(cx, 0, "Duplicate"));
    uint64_t id = account_request(cx);
    assert(result(cx, id, ACCOUNT));
    char profile[64];
    id = thread_request(cx, profile);
    assert(thread_result(cx, id, profile, false));
    check_mcp(cx, EMPTY_MCP, true);
}

static void running(codex_t *cx)
{
    approve_start(cx);
    uint64_t id = account_request(cx);
    assert(result(cx, id, ACCOUNT));
    struct frame wire;
    id = request(cx, &wire, "turn/start");
    const json_t *params = field(wire.node, "params");
    const json_t *input = field(params, "input");
    assert(!strcmp(string(field(params, "threadId")), "thread-1"));
    assert(is(input, '[') && input->width > 1);
    assert(!strcmp(string(field(input + 1, "text")), "Review this \"code\"."));
    assert(result(cx, id, TURN_PROGRESS));
    assert(cx_state(cx) == CX_RUNNING);
}

static void discover_pages_and_reject_cursor_cycles(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=1};
    struct frame wire;
    codex_t *cx = connect(&owner, API_KEY);
    uint64_t id = request(cx, &wire, "model/list");
    assert(result(cx, id, "{\"data\":[{" MODEL_FIELDS "}],\"nextCursor\":\"page\\\"two\"}"));
    assert(cx_state(cx) != CX_READY && !cx_start(cx, 0, "Do not send"));
    id = request(cx, &wire, "model/list");
    assert(!strcmp(string(field(field(wire.node, "params"), "cursor")), "page\"two"));
    assert(result(cx, id, "{\"data\":[{\"id\":\"hidden\",\"model\":\"hidden\",\"hidden\":true},{\"id\":\"second-display\",\"model\":\"second-model\",\"hidden\":false}],\"nextCursor\":null}"));
    assert(cx_auth(cx) == CX_API_KEY && cx_count(cx) == 2);
    assert(!strcmp(cx_model(cx, 0), MODEL) && !strcmp(cx_model(cx, 1), "second-model"));
    assert(!cx_start(cx, 2, "Do not send"));
    cx_free(cx);

    cx = connect(&owner, ACCOUNT);
    for (unsigned i = 0; i < 3; ++i) {
        id = request(cx, &wire, "model/list");
        assert(result(cx, id, i == 1 ? "{\"data\":[],\"nextCursor\":\"B\"}" : "{\"data\":[],\"nextCursor\":\"A\"}") == (i != 2));
    }
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);
}

static void rejects_unsupported_and_auth_changes(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=2};
    codex_t *cx = cx_new(&owner, WORKSPACE, 10);
    assert(cx);
    initializes(cx, "0.153.40", false);
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);

    cx = connect(&owner, "{\"account\":null,\"requiresOpenaiAuth\":true}");
    assert(cx_state(cx) == CX_SIGN_IN && !cx_output(cx) && !cx_start(cx, 0, "Do not send"));
    cx_free(cx);

    cx = ready(&owner);
    assert(!strstr(cx_status(cx), "private@example.invalid"));
    assert(cx_start(cx, 0, "Do not send"));
    uint64_t id = account_request(cx);
    assert(!result(cx, id, API_KEY));
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);

    cx = ready(&owner);
    approve_start(cx);
    id = account_request(cx);
    assert(!result(cx, id, API_KEY));
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);

    cx = ready(&owner);
    running(cx);
    assert(!feed(cx, "{\"method\":\"account/updated\",\"params\":{\"authMode\":\"apikey\",\"planType\":null}}\n"));
    assert(cx_state(cx) == CX_UNKNOWN && !cx_output(cx));
    cx_free(cx);
}

static void recheck_identity_and_preflight(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN,.epoch=4};
    const char *changed[]={
        "{\"account\":{\"type\":\"chatgpt\",\"email\":\"other@example.invalid\",\"planType\":\"plus\"},\"requiresOpenaiAuth\":true}",
        "{\"account\":{\"type\":\"chatgpt\",\"email\":\"private@example.invalid\",\"planType\":\"team\"},\"requiresOpenaiAuth\":true}"
    };
    for (size_t i=0;i<2;++i) {
        codex_t *cx=ready(&owner);
        approve_start(cx);
        assert(!result(cx,account_request(cx),changed[i]));
        assert(cx_state(cx)==CX_FAILED && !cx_output(cx));
        cx_free(cx);
    }
    const char *events[]={
        "{\"method\":\"turn/started\",\"params\":{\"threadId\":\"thread-1\",\"turn\":{\"id\":\"busy\",\"items\":[],\"status\":\"inProgress\"}}}\n",
        "{\"method\":\"mcpServer/startupStatus/updated\",\"params\":{\"threadId\":\"thread-1\",\"name\":\"tool\",\"status\":\"starting\"}}\n",
        "{\"method\":\"thread/status/changed\",\"params\":{\"threadId\":\"thread-1\",\"status\":{\"type\":\"active\"}}}\n"
    };
    for (size_t i=0;i<3;++i) {
        codex_t *cx=ready(&owner);
        approve_start(cx);
        assert(result(cx,account_request(cx),ACCOUNT));
        assert(!feed(cx,events[i]) && !cx_output(cx) && cx_state(cx)==CX_FAILED);
        cx_free(cx);
    }
}

static void completed_messages(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN,.epoch=4};
    codex_t *cx=ready(&owner);
    running(cx);
    assert(feed(cx,DELTA("thread-1","turn-1","part")));
    assert(feed(cx,"{\"method\":\"item/completed\",\"params\":{\"threadId\":\"thread-1\",\"turnId\":\"turn-1\","
                   "\"item\":{\"type\":\"agentMessage\",\"id\":\"agent-1\",\"text\":\"partial\"}}}\n"));
    assert(!strcmp(cx_text(cx),"partial"));
    assert(feed(cx,"{\"method\":\"turn/completed\",\"params\":{\"threadId\":\"thread-1\",\"turn\":{\"id\":\"turn-1\","
                   "\"status\":\"completed\",\"items\":[{\"type\":\"agentMessage\",\"id\":\"agent-1\",\"text\":\"partial\"},"
                   "{\"type\":\"agentMessage\",\"id\":\"agent-2\",\"text\":\"final\"}]}}}\n"));
    assert(cx_state(cx)==CX_COMPLETE && !strcmp(cx_text(cx),"partial\nfinal"));
    cx_free(cx);
}

static void rejects_policy_mismatch_and_mcp(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=3};
    for (unsigned i = 0; i < 2; ++i) {
        codex_t *cx = ready(&owner);
        assert(cx_start(cx, 0, "Do not send"));
        uint64_t id = account_request(cx);
        assert(result(cx, id, ACCOUNT));
        char profile[64];
        id = thread_request(cx, profile);
        assert(!thread_result(cx, id, i ? "mosaico-other" : profile, i == 0));
        assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
        cx_free(cx);
    }
    codex_t *cx = ready(&owner);
    assert(cx_start(cx, 0, "Do not send"));
    uint64_t id = account_request(cx);
    assert(result(cx, id, ACCOUNT));
    char profile[64];
    id = thread_request(cx, profile);
    assert(thread_result(cx, id, profile, false));
    check_mcp(cx, "{\"data\":[{}],\"nextCursor\":null}", false);
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);
}

static void stream_scoped_output_and_decline_requests(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=4};
    codex_t *cx = ready(&owner);
    running(cx);
    assert(feed(cx, DELTA("another-thread", "turn-1", "foreign")
                    DELTA("thread-1", "another-turn", "foreign")
                    DELTA("thread-1", "turn-1", "one ")
                    DELTA("thread-1", "turn-1", "two")));
    assert(!strcmp(cx_text(cx), "one two"));
    assert(feed(cx, TURN_EVENT("unrelated", "completed")) && cx_state(cx) == CX_RUNNING);
    assert(feed(cx, "{\"id\":\"srv\\\"7\",\"method\":\"item/commandExecution/requestApproval\",\"params\":{\"command\":\"NEVER ECHO ME\"}}\n"
                    "{\"id\":-3,\"method\":\"item/tool/call\",\"params\":{}}\n"
                    "{\"id\":99,\"method\":\"unknown/request\",\"params\":{}}\n"));
    struct frame wire;
    assert(!strstr(cx_output(cx), "NEVER ECHO ME"));
    for (unsigned i = 0; i < 3; ++i) {
        take(cx, &wire, NULL);
        const json_t *id = field(wire.node, "id");
        if (i == 0) assert(!strcmp(string(id), "srv\"7"));
        else if (i == 1) assert(is(id, '#') && id->length == 2 && !memcmp(id->text, "-3", 2));
        else {
            uint64_t n;
            assert(number(id, &n) && n == 99);
        }
        assert(is(field(wire.node, "error"), '{') && !field(wire.node, "result"));
    }
    assert(!cx_output(cx));
    assert(feed(cx, TURN_EVENT("turn-1", "completed")));
    assert(cx_state(cx) == CX_COMPLETE && !strcmp(cx_text(cx), "one two"));
    assert(!cx_start(cx, 0, "Reconnect before another run"));
    cx_free(cx);
}

static void reports_stop_outcome_and_never_claims_receipt_is_stop(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=5};
    for (unsigned i = 0; i < 3; ++i) {
        codex_t *cx = ready(&owner);
        running(cx);
        assert(feed(cx, DELTA("thread-1", "turn-1", "sensitive context")));
        assert(cx_interrupt(cx) && !cx_interrupt(cx));
        struct frame wire;
        uint64_t id = request(cx, &wire, "turn/interrupt");
        assert(!strcmp(string(field(field(wire.node, "params"), "turnId")), "turn-1"));
        if (i == 1) assert(feed(cx, TURN_EVENT("turn-1", "completed")));
        assert(result(cx, id, "{}"));
        if (i == 1) assert(cx_state(cx) == CX_COMPLETE);
        else {
            assert(cx_state(cx) == CX_STOPPING);
            if (i == 0) {
                assert(feed(cx, TURN_EVENT("turn-1", "interrupted")));
                assert(cx_state(cx) == CX_INTERRUPTED);
            } else {
                assert(!cx_tick(cx, 600000));
                assert(cx_state(cx) == CX_UNKNOWN && !cx_output(cx));
            }
        }
        assert(!*cx_text(cx));
        cx_free(cx);
    }
}

static void rejects_reroutes_and_handles_quota_without_echo_or_retry(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=6};
    codex_t *cx = ready(&owner);
    running(cx);
    assert(feed(cx, "{\"method\":\"model/rerouted\",\"params\":{\"threadId\":\"thread-1\",\"turnId\":\"other\",\"fromModel\":\"fixture-codex\",\"toModel\":\"other\",\"reason\":\"highRiskCyberActivity\"}}\n"));
    assert(!feed(cx, "{\"method\":\"model/rerouted\",\"params\":{\"threadId\":\"thread-1\",\"turnId\":\"turn-1\",\"fromModel\":\"fixture-codex\",\"toModel\":\"other\",\"reason\":\"highRiskCyberActivity\"}}\n"));
    assert(cx_state(cx) == CX_UNKNOWN && !cx_output(cx) && !*cx_text(cx));
    cx_free(cx);

    cx = ready(&owner);
    running(cx);
    assert(feed(cx, "{\"method\":\"error\",\"params\":{\"threadId\":\"thread-1\",\"turnId\":\"turn-1\",\"willRetry\":false,\"error\":{\"message\":\"private account details\",\"codexErrorInfo\":\"usageLimitExceeded\"}}}\n"));
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    assert(strstr(cx_status(cx), "limit") && !strstr(cx_status(cx), "private"));
    assert(!cx_start(cx, 0, "Do not send"));
    cx_free(cx);
}

static void correlates_notifications_received_before_the_turn_receipt(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=10};
    codex_t *cx = ready(&owner);
    approve_start(cx);
    uint64_t id = account_request(cx);
    assert(result(cx, id, ACCOUNT));
    struct frame wire;
    id = request(cx, &wire, "turn/start");
    assert(feed(cx, DELTA("thread-1", "another-turn", "wrong")
                    DELTA("thread-1", "turn-1", "early")
                    TURN_EVENT("turn-1", "completed")));
    assert(cx_state(cx) == CX_STARTING && !*cx_text(cx));
    assert(result(cx, id, TURN_PROGRESS));
    assert(cx_state(cx) == CX_COMPLETE && !strcmp(cx_text(cx), "early"));
    cx_free(cx);

    cx = ready(&owner);
    approve_start(cx);
    assert(result(cx, account_request(cx), ACCOUNT));
    id = request(cx, &wire, "turn/start");
    assert(feed(cx, "{\"method\":\"model/rerouted\",\"params\":{\"threadId\":\"thread-1\",\"turnId\":\"turn-1\"}}\n"));
    assert(!result(cx, id, "{\"turn\":{\"id\":\"turn-1\",\"status\":\"completed\",\"items\":[]}}"));
    assert(cx_state(cx) == CX_UNKNOWN && strstr(cx_status(cx), "reroute") && !cx_output(cx) && !*cx_text(cx));
    cx_free(cx);
}

static void lock_partial_write_and_malformed_stream(void)
{
    remote_state_t owner = {.lock=REMOTE_OPEN, .epoch=7};
    codex_t *cx = ready(&owner);
    approve_start(cx);
    uint64_t id = account_request(cx);
    assert(result(cx, id, ACCOUNT));
    assert(cx_written(cx, 1));
    owner.lock = REMOTE_IDLE;
    assert(!cx_output(cx) && !*cx_text(cx) && !cx_count(cx));
    assert(!cx_tick(cx, 11));
    owner.lock = REMOTE_OPEN;
    ++owner.epoch;
    assert(cx_state(cx) == CX_UNKNOWN && !cx_output(cx));
    assert(!cx_start(cx, 0, "Do not resend"));
    cx_free(cx);

    cx = ready(&owner);
    running(cx);
    assert(!feed(cx, DELTA("thread-1", "turn-1", "\\u001b[2J")));
    assert(!*cx_text(cx) && !cx_output(cx));
    cx_free(cx);

    cx = ready(&owner);
    assert(!feed(cx, "{\"method\":\"turn/started\",\"method\":\"other\"}\n"));
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);

    cx = ready(&owner);
    assert(!cx_tick(cx, 180010) && !cx_start(cx, 0, "Expired"));
    cx_free(cx);

    cx = ready(&owner);
    approve_start(cx);
    id = account_request(cx);
    assert(result(cx, id, ACCOUNT));
    assert(cx_output(cx) && feed(cx, "{\"method\":\"account/upd"));
    assert(!cx_output(cx));
    assert(!feed(cx, "ated\",\"params\":{\"authMode\":\"apiKey\"}}\n"));
    assert(!cx_output(cx) && cx_state(cx) == CX_FAILED);
    cx_free(cx);

    cx = ready(&owner);
    assert(feed(cx, "{\"method\":\"turn/started"));
    assert(!cx_tick(cx, 600000));
    assert(cx_state(cx) == CX_FAILED && !cx_output(cx));
    cx_free(cx);
}

int main(void)
{
    discover_pages_and_reject_cursor_cycles();
    rejects_unsupported_and_auth_changes();
    recheck_identity_and_preflight();
    completed_messages();
    rejects_policy_mismatch_and_mcp();
    stream_scoped_output_and_decline_requests();
    reports_stop_outcome_and_never_claims_receipt_is_stop();
    rejects_reroutes_and_handles_quota_without_echo_or_retry();
    correlates_notifications_received_before_the_turn_receipt();
    lock_partial_write_and_malformed_stream();
    return 0;
}
