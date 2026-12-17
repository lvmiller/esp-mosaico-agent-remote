// SPDX-License-Identifier: Apache-2.0
#include "desk_source.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define METHODS "[\"terminal.list\",\"terminal.get\",\"terminal.read\",\"terminal.send\",\"terminal.interrupt\",\"terminal.run\",\"templates.list\",\"events.subscribe\"]"
#define HELLO "{\"core\":{\"id\":\"office-core\"},\"generation\":1,\"framed\":false,\"methods\":" METHODS "}"
#define RECORD(addr, birth, phase) "{\"address\":\"" addr "\",\"created_ms\":" birth ",\"name\":\"same\",\"argv\":[\"/lab/agent\"]," \
    "\"keep\":false,\"reported\":true,\"turn\":7,\"state\":\"live\",\"pid\":82," \
    "\"foreground\":{\"pid\":82,\"argv\":[\"/lab/agent\"]},\"status\":{\"app\":\"probe\",\"state\":\"" phase "\"}}"
#define IDLE RECORD("t7", "9007199254740993", "idle")
#define WORK RECORD("t7", "9007199254740993", "working")
#define BLOCK RECORD("t8", "15", "blocked")
#define LIVE(row) "{\"terminals\":[" row "]}"
#define TEMPLATES "{\"templates\":[{\"name\":\"lab-check\",\"command\":\"/lab/agent\"},{\"name\":\"unlisted\",\"command\":\"/bin/sh\"}]}"
#define COMPLETE "{\"text\":\"Fresh output\\nSecond line\",\"complete\":true}"
#define CHANGE "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"seq\":11,\"type\":\"status\",\"terminal\":\"t7\"}}\n"

static const herdr_preset_t preset = {"lab-check", "/lab/agent"};
typedef struct {
    herdr_config_t config;
    remote_state_t owner;
    herdr_t *core;
    desk_source_t *desk;
} fixture_t;

typedef struct { panel_row_t rows[REMOTE_CAPACITY]; unsigned count; } rows_t;

static void feed(fixture_t *f, herdr_lane_t lane, const char *frame)
{
    for (; *frame; ++frame) CHECK(herdr_feed(f->core, lane, (const uint8_t *)frame, 1));
}

static unsigned take(fixture_t *f, herdr_lane_t lane, const char *method, const char *params)
{
    const char *wire = herdr_output(f->core, lane);
    char name[64];
    snprintf(name, sizeof(name), "\"method\":\"%s\"", method);
    CHECK(wire && strstr(wire, name) && (!params || strstr(wire, params)));
    const char *id = strstr(wire, "\"id\":");
    CHECK(id);
    unsigned n = (unsigned)strtoul(id + 5, NULL, 10);
    size_t len = strlen(wire);
    CHECK(n && len > 7 && herdr_written(f->core, lane, 7));
    CHECK(herdr_written(f->core, lane, len - 7) && !herdr_output(f->core, lane));
    return n;
}

static void answer(fixture_t *f, herdr_lane_t lane, const char *method, const char *params, const char *result)
{
    char frame[2048];
    int n = snprintf(frame, sizeof(frame), "{\"jsonrpc\":\"2.0\",\"id\":%u,\"result\":%s}\n",
        take(f, lane, method, params), result);
    CHECK(n > 0 && (size_t)n < sizeof(frame));
    feed(f, lane, frame);
}

static void inventory(fixture_t *f, const char *list)
{
    answer(f, HERDR_RPC, "terminal.list", NULL, list);
    if (f->config.preset_count) answer(f, HERDR_RPC, "templates.list", NULL, TEMPLATES);
    f->desk->poll(f->desk);
}

static void setup(fixture_t *f, uint64_t host, const char *label, bool enrolled, const char *list)
{
    *f = (fixture_t){0};
    f->config = (herdr_config_t){.host=host, .instance=100+host, .label=label, .core_id="office-core",
        .agent_path=enrolled ? "/lab/agent" : NULL, .agent_app=enrolled ? "probe" : NULL,
        .presets=enrolled ? &preset : NULL, .preset_count=enrolled ? 1 : 0};
    CHECK(remote_apply(&f->owner, &(remote_event_t){.kind=REMOTE_UNLOCK, .now=100}));
    f->core = herdr_create(&f->config, 100);
    CHECK(f->core);
    f->desk = desk_herdr(f->core, &f->config, &f->owner);
    CHECK(f->desk);
    answer(f, HERDR_RPC, "hello", NULL, HELLO);
    answer(f, HERDR_EVENTS, "hello", NULL, HELLO);
    answer(f, HERDR_EVENTS, "events.subscribe", NULL, "{\"seq\":10,\"terminals\":[]}");
    inventory(f, list);
}

static void close_fixture(fixture_t *f)
{
    f->desk->leave(f->desk);
    herdr_disconnect(f->core);
    f->desk->poll(f->desk);
    f->desk->destroy(f->desk);
    herdr_destroy(f->core);
}

static void emit(void *ctx, const panel_row_t *row)
{
    rows_t *out = ctx;
    CHECK(out->count < REMOTE_CAPACITY);
    out->rows[out->count++] = *row;
}

static void rows(fixture_t *f, remote_tab_t tab, rows_t *out)
{
    out->count = 0;
    f->desk->rows(f->desk, tab, emit, out);
}

static panel_row_t first(fixture_t *f, remote_tab_t tab)
{
    rows_t items;
    rows(f, tab, &items);
    CHECK(items.count);
    return items.rows[0];
}

static panel_t render(fixture_t *f)
{
    panel_t p = {0};
    f->desk->render(f->desk, &p);
    return p;
}

static void key(fixture_t *f, panel_key_t action, const char *text)
{
    CHECK(f->desk->input(f->desk, action, text));
}

static void read_t7(fixture_t *f, const char *terminal, const char *output)
{
    f->desk->poll(f->desk);
    CHECK(render(f).kind == PANEL_WAIT);
    answer(f, HERDR_RPC, "terminal.get", "\"terminal\":\"t7\"", terminal);
    answer(f, HERDR_RPC, "terminal.read", "\"terminal\":\"t7\"", output);
    answer(f, HERDR_RPC, "terminal.get", "\"terminal\":\"t7\"", terminal);
    f->desk->poll(f->desk);
    CHECK(render(f).kind == PANEL_DETAIL);
}

static void terminal_page(fixture_t *f, const char *terminal, const char *output)
{
    panel_row_t row = first(f, REMOTE_SESSIONS);
    CHECK(f->desk->open(f->desk, &row));
    read_t7(f, terminal, output);
}

static void draft_reply(fixture_t *f, const char *message)
{
    key(f, PANEL_PRIMARY, NULL);
    CHECK(render(f).kind == PANEL_INPUT && strstr(render(f).reply, "office-core") && !herdr_output(f->core, HERDR_RPC));
    key(f, PANEL_TEXT, message);
    CHECK(render(f).kind == PANEL_REVIEW && !herdr_output(f->core, HERDR_RPC));
}

static void test_row_policy_and_partial_output(void)
{
    fixture_t f, other;
    setup(&f, 7, "Desk Mac", true, LIVE(IDLE "," BLOCK));
    setup(&other, 8, "Spare Mac", false, LIVE(IDLE));
    panel_row_t idle = first(&f, REMOTE_SESSIONS);
    panel_row_t blocked = first(&f, REMOTE_HOME);
    CHECK(strstr(idle.origin, "Herdr") && strstr(idle.origin, "Desk Mac"));
    CHECK(blocked.status == REMOTE_REVIEW && f.desk->attention == 1);
    CHECK(!other.desk->open(other.desk, &idle));
    terminal_page(&other, IDLE, COMPLETE);
    CHECK(!render(&other).primary[0]); // matching terminal advertisement alone grants nothing
    CHECK(f.desk->open(f.desk, &blocked));
    f.desk->poll(f.desk);
    panel_t p = render(&f);
    CHECK(p.kind == PANEL_DETAIL && strstr(p.body, "Review on computer") && !p.primary[0] && !p.secondary[0]);
    CHECK(!herdr_output(f.core, HERDR_RPC));
    CHECK(!f.desk->input(f.desk, PANEL_BACK, NULL));
    f.desk->leave(f.desk);
    terminal_page(&f, IDLE, "{\"text\":\"A partial line\",\"complete\":false}");
    p = render(&f);
    CHECK(strstr(p.body, "A partial line") && strstr(p.foot, "Partial") && !p.primary[0]);
    key(&f, PANEL_PRIMARY, NULL);
    CHECK(!herdr_output(f.core, HERDR_RPC) && render(&f).kind != PANEL_INPUT);
    CHECK(!f.desk->open(f.desk, &idle)); // read advanced the displayed revision
    close_fixture(&other);
    close_fixture(&f);
}

static void test_reply_review_edits_and_admission(void)
{
    fixture_t f;
    setup(&f, 7, "Desk Mac", true, LIVE(IDLE));
    terminal_page(&f, IDLE, COMPLETE);
    CHECK(strstr(render(&f).body, "Second line"));
    draft_reply(&f, "Do not send this");
    panel_t p = render(&f);
    CHECK(strstr(p.body, "Desk Mac") && strstr(p.body, "office-core") && strstr(p.body, "t7"));
    CHECK(strstr(p.body, "9007199254740993") && strstr(p.body, "Do not send this"));
    key(&f, PANEL_BACK, NULL);
    CHECK(render(&f).kind == PANEL_INPUT && strstr(render(&f).body, "Do not send this"));
    key(&f, PANEL_TEXT, "bad\ninput");
    CHECK(render(&f).kind == PANEL_INPUT && !herdr_output(f.core, HERDR_RPC));
    key(&f, PANEL_TEXT, "Review \"quoted\" \\ text");
    key(&f, PANEL_PRIMARY, NULL);
    CHECK(f.desk->sending && render(&f).kind == PANEL_WAIT);
    key(&f, PANEL_PRIMARY, NULL);
    key(&f, PANEL_BACK, NULL);
    answer(&f, HERDR_RPC, "terminal.get", "\"terminal\":\"t7\"", IDLE);
    const char *wire = herdr_output(f.core, HERDR_RPC);
    CHECK(wire && strstr(wire, "\"if\":\"idle\"") && !strstr(wire, "force") && !strstr(wire, "Do not send this"));
    answer(&f, HERDR_RPC, "terminal.send", "\"text\":\"Review \\\"quoted\\\" \\\\ text\"", "{\"turn\":7,\"started\":false}");
    f.desk->poll(f.desk);
    p = render(&f);
    CHECK(p.kind == PANEL_RESULT && !f.desk->sending && f.owner.outcome == REMOTE_ACCEPTED);
    CHECK(strstr(p.body, "not") && strstr(p.body, "complete") && !strstr(p.body, "quoted"));
    key(&f, PANEL_PRIMARY, NULL);
    CHECK(strstr(herdr_output(f.core, HERDR_RPC), "terminal.list"));
    close_fixture(&f);
}

static void test_stale_draft_and_selection(void)
{
    for (unsigned replaced = 0; replaced < 2; ++replaced) {
        fixture_t f;
        setup(&f, 7, "Desk Mac", true, LIVE(IDLE "," BLOCK));
        panel_row_t old = first(&f, REMOTE_SESSIONS);
        terminal_page(&f, IDLE, COMPLETE);
        if (replaced) {
            key(&f, PANEL_PRIMARY, NULL);
            CHECK(render(&f).kind == PANEL_INPUT);
        } else {
            draft_reply(&f, "Stale reviewed reply");
        }
        feed(&f, HERDR_EVENTS, CHANGE);
        f.desk->poll(f.desk);
        panel_t p = render(&f);
        CHECK(p.kind != PANEL_INPUT && p.kind != PANEL_REVIEW && !*p.reply && !strstr(p.body, "Stale reviewed reply"));
        key(&f, replaced ? PANEL_TEXT : PANEL_PRIMARY, "Stale typed reply");
        CHECK(render(&f).kind != PANEL_REVIEW && !f.desk->sending);
        inventory(&f, replaced ? LIVE(BLOCK "," RECORD("t7", "99", "idle")) : LIVE(BLOCK "," IDLE));
        if (replaced) {
            CHECK(!render(&f).primary[0]);
            key(&f, PANEL_PRIMARY, NULL);
            CHECK(!herdr_output(f.core, HERDR_RPC));
        } else {
            read_t7(&f, IDLE, "{\"text\":\"Fresh from original t7 after reorder\",\"complete\":true}");
            CHECK(strstr(render(&f).body, "original t7"));
            key(&f, PANEL_PRIMARY, NULL);
            CHECK(render(&f).kind == PANEL_INPUT && !render(&f).body[0]);
        }
        CHECK(!f.desk->open(f.desk, &old));
        close_fixture(&f);
    }
}

static void test_disconnect_is_not_admission(void)
{
    for (unsigned sent = 0; sent < 2; ++sent) {
        fixture_t f;
        setup(&f, 7, "Desk Mac", true, LIVE(IDLE));
        terminal_page(&f, IDLE, COMPLETE);
        draft_reply(&f, "Only once");
        key(&f, PANEL_PRIMARY, NULL);
        answer(&f, HERDR_RPC, "terminal.get", "\"terminal\":\"t7\"", IDLE);
        if (sent) take(&f, HERDR_RPC, "terminal.send", "\"text\":\"Only once\"");
        herdr_disconnect(f.core);
        f.desk->poll(f.desk);
        panel_t p = render(&f);
        CHECK(p.kind == PANEL_RESULT && !f.desk->sending && !p.primary[0] && !p.secondary[0]);
        CHECK(f.owner.outcome == (sent ? REMOTE_UNKNOWN : REMOTE_FAILED));
        CHECK(!strstr(p.body, "Only once") && strstr(p.body, sent ? "unknown" : "failed"));
        key(&f, PANEL_PRIMARY, NULL);
        f.desk->poll(f.desk);
        CHECK(!herdr_output(f.core, HERDR_RPC));
        close_fixture(&f);
    }
}

static void test_presets_and_interrupt(void)
{
    fixture_t f;
    setup(&f, 7, "Desk Mac", true, LIVE(WORK));
    rows_t presets;
    rows(&f, REMOTE_PRESETS, &presets);
    CHECK(presets.count == 1 && strcmp(presets.rows[0].title, "lab-check") == 0);
    CHECK(f.desk->open(f.desk, &presets.rows[0]));
    key(&f, PANEL_PRIMARY, NULL);
    panel_t p = render(&f);
    CHECK(p.kind == PANEL_REVIEW && strstr(p.body, "lab-check") && strstr(p.body, "/lab/agent"));
    CHECK(!herdr_output(f.core, HERDR_RPC));
    key(&f, PANEL_PRIMARY, NULL);
    answer(&f, HERDR_RPC, "templates.list", NULL, TEMPLATES);
    answer(&f, HERDR_RPC, "terminal.run", "\"argv\":[\"lab-check\"],\"keep\":false",
        "{\"address\":\"t9\",\"template\":\"lab-check\",\"created_ms\":41,\"first_message\":{\"sent\":false}}");
    f.desk->poll(f.desk);
    p = render(&f);
    CHECK(p.kind == PANEL_RESULT && f.owner.outcome == REMOTE_ACCEPTED && strstr(p.body, "first message"));
    CHECK(!f.desk->input(f.desk, PANEL_BACK, NULL));
    f.desk->leave(f.desk);
    inventory(&f, LIVE(WORK));
    terminal_page(&f, WORK, COMPLETE);
    key(&f, PANEL_PRIMARY, NULL);
    p = render(&f);
    CHECK(p.kind == PANEL_REVIEW && strstr(p.body, "interrupt") && !herdr_output(f.core, HERDR_RPC));
    key(&f, PANEL_PRIMARY, NULL);
    answer(&f, HERDR_RPC, "terminal.get", "\"terminal\":\"t7\"", WORK);
    answer(&f, HERDR_RPC, "terminal.interrupt", "\"terminal\":\"t7\"", "{\"outcome\":\"stopped\"}");
    f.desk->poll(f.desk);
    CHECK(render(&f).kind == PANEL_RESULT && f.owner.outcome == REMOTE_INTERRUPTED);
    close_fixture(&f);
}

int main(void)
{
    test_row_policy_and_partial_output();
    test_reply_review_edits_and_admission();
    test_stale_draft_and_selection();
    test_disconnect_is_not_admission();
    test_presets_and_interrupt();
    puts("Herdr dashboard: targeting, read gates, touch review and receipts");
    return 0;
}
