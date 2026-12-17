// SPDX-License-Identifier: Apache-2.0
#include "herdr.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "%d: %s\n", __LINE__, #cond); exit(1); } } while (0)
#define METHODS "[\"terminal.list\",\"terminal.get\",\"terminal.read\",\"terminal.send\",\"terminal.interrupt\",\"terminal.run\",\"templates.list\",\"events.subscribe\"]"
#define HELLO(id) "{\"core\":{\"id\":\"" id "\"},\"generation\":1,\"framed\":false,\"methods\":" METHODS "}"
#define RECORD(address, birth, pid, state) "{\"address\":\"" address "\",\"created_ms\":" birth \
    ",\"name\":\"same\",\"argv\":[\"/lab/agent\"],\"keep\":false,\"reported\":true,\"turn\":7,\"state\":\"live\"," \
    "\"pid\":" pid ",\"foreground\":{\"pid\":" pid ",\"argv\":[\"/lab/agent\"]},\"status\":{\"app\":\"probe\",\"state\":\"" state "\"}}"
#define IDLE RECORD("t7", "9007199254740993", "82", "idle")
#define WORK RECORD("t7", "9007199254740993", "82", "working")
#define BLOCK RECORD("t7", "9007199254740993", "82", "blocked")
#define LIVE "{\"terminals\":[" IDLE "]}"
#define TEMPLATES "{\"templates\":[{\"name\":\"lab-check\",\"command\":\"/lab/agent\",\"description\":\"fixture\"}]}"
#define EVENT(seq) "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"type\":\"status\",\"terminal\":\"t7\",\"seq\":" seq "}}\n"
static const herdr_preset_t preset = {"lab-check", "/lab/agent"};
static const herdr_config_t config = {.host = 7, .instance = 44, .label = "Lab", .core_id = "local",
    .agent_path = "/lab/agent", .agent_app = "probe", .presets = &preset, .preset_count = 1};
static remote_state_t ui;

static bool input(herdr_t *h, herdr_lane_t lane, const char *text)
{
    for (; *text; ++text) if (!herdr_feed(h, lane, (const uint8_t *)text, 1)) return false;
    return true;
}

static unsigned take(herdr_t *h, herdr_lane_t lane, const char *method)
{
    const char *wire = herdr_output(h, lane);
    CHECK(wire && strstr(wire, method) && !strstr(wire, "force") && !strstr(wire, "terminal.keys"));
    const char *id = strstr(wire, "\"id\":");
    CHECK(id && strchr(wire, '\n') == wire + strlen(wire) - 1);
    unsigned n = (unsigned)strtoul(id + 5, NULL, 10);
    char suffix[512];
    CHECK(strlen(wire) < sizeof(suffix));
    strcpy(suffix, wire + 5);
    CHECK(herdr_written(h, lane, 5) && !strcmp(herdr_output(h, lane), suffix));
    CHECK(herdr_written(h, lane, strlen(suffix)) && !herdr_output(h, lane));
    return n;
}

static bool answer(herdr_t *h, herdr_lane_t lane, const char *method, const char *result)
{
    char frame[4096];
    unsigned id = take(h, lane, method);
    int size = snprintf(frame, sizeof(frame), "{\"jsonrpc\":\"2.0\",\"id\":%u,\"result\":%s}\n", id, result);
    CHECK(size > 0 && size < (int)sizeof(frame));
    return input(h, lane, frame);
}

static herdr_t *open_core(const char *list)
{
    herdr_t *h = herdr_create(&config, 100);
    CHECK(h && !herdr_view(h));
    CHECK(answer(h, HERDR_RPC, "hello", HELLO("local")));
    CHECK(answer(h, HERDR_EVENTS, "hello", HELLO("local")));
    CHECK(answer(h, HERDR_EVENTS, "events.subscribe", "{\"seq\":10,\"terminals\":[]}"));
    CHECK(answer(h, HERDR_RPC, "terminal.list", list));
    CHECK(answer(h, HERDR_RPC, "templates.list", TEMPLATES));
    CHECK(herdr_view(h));
    return h;
}

static remote_request_t confirm(herdr_t *h, unsigned row)
{
    ui = (remote_state_t){0};
    CHECK(remote_apply(&ui, &(remote_event_t){.kind=REMOTE_UNLOCK, .now=100}));
    CHECK(remote_apply(&ui, &(remote_event_t){.kind=REMOTE_SNAPSHOT, .epoch=ui.epoch,
        .sequence=1, .snapshot=herdr_view(h)}));
    const remote_item_t *r = &ui.data.items[row];
    remote_action_t a = {.kind=r->capability, .target=r->id, .revision=r->revision, .epoch=ui.epoch};
    if (a.kind == REMOTE_REPLY) strcpy(a.text, "quoted \"value\" \\ tab");
    remote_request_t req;
    CHECK(remote_prepare(&ui, &a, &req));
    CHECK(herdr_submit(h, &ui, &req) && ui.outcome == REMOTE_SENDING);
    CHECK(!herdr_submit(h, &ui, &req));
    return req;
}

static void receipt(herdr_t *h, remote_outcome_t expected, bool unsent)
{
    herdr_receipt_t r;
    CHECK(herdr_take_receipt(h, &r) && r.started_without_message == unsent);
    CHECK(remote_apply(&ui, &r.event) && ui.outcome == expected);
    CHECK(!herdr_take_receipt(h, &r));
}

static void malformed(void)
{
    const char *bad[] = {HELLO("elsewhere"), "{\"generation\":2}",
        "{\"generation\":1,\"core\":{\"id\":\"local\"},\"framed\":false,\"methods\":[]}",
        "{\"generation\":1,\"core\":{\"id\":\"local\"},\"framed\":true,\"methods\":" METHODS "}",
        "{\"generation\":2,\"generati\\u006fn\":1,\"core\":{\"id\":\"local\"},\"framed\":false,\"methods\":" METHODS "}",
        "{\"x\":\"\\u0000\"}", "[[],,[]]", "{\"x\":01}", "{\"x\":\"\xc0\x80\"}", "[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]"};
    for (unsigned i = 0; i < sizeof(bad)/sizeof(*bad); ++i) {
        herdr_t *h = herdr_create(&config, 100);
        CHECK(h && !answer(h, HERDR_RPC, "hello", bad[i]) && !herdr_view(h));
        herdr_destroy(h);
    }
    herdr_t *h = herdr_create(&config, 100);
    CHECK(answer(h, HERDR_RPC, "hello", HELLO("local")));
    CHECK(!answer(h, HERDR_EVENTS, "hello", HELLO("replacement")));
    herdr_destroy(h);
    h = herdr_create(&config, 100);
    static uint8_t huge[65536];
    memset(huge, 'a', sizeof(huge));
    CHECK(!herdr_feed(h, HERDR_RPC, huge, sizeof(huge)));
    herdr_destroy(h);
}

static void inventory(void)
{
    herdr_t *h = open_core("{\"terminals\":[" BLOCK "," RECORD("box/t7","1","9","idle") ","
        RECORD("t8","3","9","unknown") "," RECORD("t9","4","10","idle") "]}");
    const remote_snapshot_t *v = herdr_view(h);
    CHECK(v->online == 1 && v->count == 4 && v->items[0].id.birth == UINT64_C(9007199254740993));
    CHECK(v->items[0].status == REMOTE_REVIEW && v->items[0].capability == REMOTE_VIEW);
    CHECK(strstr(v->items[0].body, "computer") && v->items[1].capability == REMOTE_VIEW);
    CHECK(v->items[2].capability == REMOTE_REPLY && v->items[2].id.session != v->items[0].id.session);
    CHECK(herdr_read(h, v->items[2].id));
    CHECK(answer(h, HERDR_RPC, "terminal.get", RECORD("t9","4","10","idle")));
    CHECK(answer(h, HERDR_RPC, "terminal.read", "{\"text\":\"partial\\nnot a permission\",\"complete\":false}"));
    CHECK(answer(h, HERDR_RPC, "terminal.get", RECORD("t9","4","10","idle")));
    CHECK(herdr_view(h)->items[2].partial && strstr(herdr_view(h)->items[2].body, "not a permission"));
    CHECK(input(h, HERDR_EVENTS, EVENT("12")) && !herdr_view(h));
    CHECK(answer(h, HERDR_RPC, "terminal.list", LIVE));
    CHECK(answer(h, HERDR_RPC, "templates.list", TEMPLATES));
    CHECK(herdr_view(h)->items[0].status == REMOTE_READY);
    const char batch[] = "{\"jsonrpc\":\"2.0\",\"method\":\"missed\",\"params\":{\"seq\":19,\"terminals\":[]}}\n" EVENT("18");
    CHECK(herdr_feed(h, HERDR_EVENTS, (const uint8_t *)batch, sizeof(batch)-1) && !herdr_view(h));
    CHECK(answer(h, HERDR_RPC, "terminal.list", "{\"terminals\":[]}"));
    CHECK(answer(h, HERDR_RPC, "templates.list", "{\"templates\":[]}"));
    CHECK(herdr_view(h)->count == 0);
    CHECK(herdr_tick(h, 29000));
    CHECK(input(h, HERDR_EVENTS, "{\"jsonrpc\":\"2.0\",\"method\":\"heartbeat\",\"params\":{\"seq\":19}}\n"));
    CHECK(herdr_tick(h, 41000) && !herdr_tick(h, 80000) && !herdr_view(h));
    herdr_destroy(h);
}

static void changes_during_review(void)
{
    const char *changed[] = {WORK, BLOCK, RECORD("t7","91","82","idle"), RECORD("t7","9007199254740993","83","idle"),
        RECORD("t8","9007199254740993","82","idle"), "{\"address\":\"t7\",\"created_ms\":9007199254740993,\"state\":\"finished\"}"};
    for (unsigned i=0; i<sizeof(changed)/sizeof(*changed); ++i) {
        herdr_t *h = open_core(LIVE);
        confirm(h, 0);
        CHECK(answer(h, HERDR_RPC, "terminal.get", changed[i]));
        receipt(h, REMOTE_FAILED, false);
        CHECK(!herdr_view(h) && strstr(herdr_output(h, HERDR_RPC), "terminal.list"));
        herdr_destroy(h);
    }
    herdr_t *h = open_core(LIVE);
    confirm(h, 0);
    CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
    CHECK(input(h, HERDR_EVENTS, EVENT("11")));
    CHECK(strstr(herdr_output(h, HERDR_RPC), "terminal.list"));
    receipt(h, REMOTE_FAILED, false);
    herdr_destroy(h);
    h = open_core(LIVE);
    confirm(h, 0);
    CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
    CHECK(herdr_written(h, HERDR_RPC, 4));
    CHECK(!input(h, HERDR_EVENTS, EVENT("11")));
    receipt(h, REMOTE_UNKNOWN, false);
    CHECK(!herdr_output(h, HERDR_RPC));
    herdr_destroy(h);
}

static void guard_edges(void)
{
    // Arrival order is a byte-stream property, not a property of the last LF.
    herdr_t *h = herdr_create(&config, 100);
    CHECK(h && !input(h, HERDR_RPC, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":" HELLO("local") "}"));
    herdr_destroy(h);
    h = open_core(LIVE);
    confirm(h, 0);
    CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
    CHECK(input(h, HERDR_EVENTS, "{\"jsonrpc\":\"2.0\",\"method\":\"missed\",\"params\":{\"seq\":25,\"terminals\":[]}}"));
    CHECK(!herdr_output(h, HERDR_RPC));
    CHECK(input(h, HERDR_EVENTS, "\n"));
    receipt(h, REMOTE_FAILED, false);
    CHECK(strstr(herdr_output(h, HERDR_RPC), "terminal.list"));
    herdr_destroy(h);

    for (unsigned stage = 0; stage < 2; ++stage) {
        h = open_core(LIVE);
        confirm(h, stage);
        if (stage) CHECK(answer(h, HERDR_RPC, "templates.list", TEMPLATES));
        else take(h, HERDR_RPC, "terminal.get");
        CHECK(remote_apply(&ui, &(remote_event_t){.kind=REMOTE_LOCK}));
        CHECK(!herdr_output(h, HERDR_RPC));
        CHECK(!herdr_tick(h, 101) && !herdr_view(h));
        herdr_destroy(h);
    }
    for (unsigned written = 0; written < 3; ++written) {
        h = open_core(LIVE);
        confirm(h, 0);
        CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
        if (written == 1) CHECK(herdr_written(h, HERDR_RPC, 3));
        if (written == 2) take(h, HERDR_RPC, "terminal.send");
        for (unsigned i = 1; i < 3; ++i) {
            CHECK(herdr_tick(h, 100 + i * 20000));
            CHECK(input(h, HERDR_EVENTS, "{\"jsonrpc\":\"2.0\",\"method\":\"heartbeat\",\"params\":{\"seq\":10}}\n"));
        }
        CHECK(herdr_tick(h, 60100) == (written != 1));
        if (written == 2) {
            herdr_receipt_t r;
            CHECK(!herdr_take_receipt(h, &r)); // still waiting for an acknowledgement
            herdr_disconnect(h);
        }
        receipt(h, written ? REMOTE_UNKNOWN : REMOTE_FAILED, false);
        CHECK(!herdr_output(h, HERDR_RPC) || strstr(herdr_output(h, HERDR_RPC), "terminal.list"));
        herdr_destroy(h);
    }
    h = open_core("{\"terminals\":[{\"address\":\"t7\",\"created_ms\":42,\"state\":\"live\","
        "\"status\":{\"state\":\"idle\"},\"records\":{\"child\":{\"state\":\"blocked\",\"kind\":\"permission\"}}}]}");
    CHECK(herdr_view(h)->items[0].status == REMOTE_REVIEW && !herdr_read(h, herdr_view(h)->items[0].id));
    herdr_destroy(h);
}

static void rejected(void)
{
    for (unsigned launch = 0; launch < 2; ++launch) {
        herdr_t *h = open_core(LIVE);
        confirm(h, launch);
        if (launch) CHECK(answer(h, HERDR_RPC, "templates.list", TEMPLATES));
        else CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
        unsigned id = take(h, HERDR_RPC, launch ? "terminal.run" : "terminal.send");
        char frame[192];
        snprintf(frame, sizeof(frame), "{\"jsonrpc\":\"2.0\",\"id\":%u,\"error\":{\"code\":-32000,"
            "\"message\":\"rejected\",\"data\":{\"kind\":\"%s\"}}}\n", id, launch ? "spawn_failed" : "status_mismatch");
        CHECK(input(h, HERDR_RPC, frame));
        receipt(h, REMOTE_FAILED, false);
        CHECK(strstr(herdr_output(h, HERDR_RPC), "terminal.list"));
        herdr_destroy(h);
    }
}

static void delivery(void)
{
    herdr_t *h = open_core(LIVE);
    confirm(h, 0);
    CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
    const char *msg = herdr_output(h, HERDR_RPC);
    CHECK(strstr(msg, "\"if\":\"idle\"") && strstr(msg, "\"text\":\"quoted \\\"value\\\" \\\\ tab\""));
    CHECK(answer(h, HERDR_RPC, "terminal.send", "{\"turn\":7,\"started\":false}"));
    receipt(h, REMOTE_ACCEPTED, false);
    herdr_destroy(h);
    h = open_core(LIVE);
    confirm(h, 0);
    CHECK(answer(h, HERDR_RPC, "terminal.get", IDLE));
    take(h, HERDR_RPC, "terminal.send");
    herdr_disconnect(h);
    receipt(h, REMOTE_UNKNOWN, false);
    CHECK(!herdr_view(h) && !herdr_output(h, HERDR_RPC));
    herdr_destroy(h);
    h = open_core("{\"terminals\":[" WORK "]}");
    confirm(h, 0);
    CHECK(answer(h, HERDR_RPC, "terminal.get", WORK));
    CHECK(answer(h, HERDR_RPC, "terminal.interrupt", "{\"outcome\":\"still_working\",\"key\":\"esc\"}"));
    receipt(h, REMOTE_FAILED, false);
    herdr_destroy(h);
    h = open_core(LIVE);
    confirm(h, 1);
    CHECK(answer(h, HERDR_RPC, "templates.list", "{\"templates\":[]}"));
    receipt(h, REMOTE_FAILED, false);
    herdr_destroy(h);
    h = open_core(LIVE);
    confirm(h, 1);
    CHECK(answer(h, HERDR_RPC, "templates.list", TEMPLATES));
    CHECK(strstr(herdr_output(h, HERDR_RPC), "\"argv\":[\"lab-check\"]"));
    CHECK(answer(h, HERDR_RPC, "terminal.run", "{\"address\":\"t9\",\"template\":\"lab-check\",\"created_ms\":41,\"first_message\":{\"sent\":false}}"));
    receipt(h, REMOTE_ACCEPTED, true);
    CHECK(strstr(herdr_output(h, HERDR_RPC), "terminal.list"));
    herdr_destroy(h);
}

int main(void)
{
    malformed();
    inventory();
    changes_during_review();
    guard_edges();
    rejected();
    delivery();
    puts("Herdr: framing, independent streams, invalidation, targeting and receipts passed");
    return 0;
}
