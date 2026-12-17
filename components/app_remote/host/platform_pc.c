// SPDX-License-Identifier: Apache-2.0
#include "app_remote.h"
#include "gsp_sim_bridge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static app_remote_handle_t controller;
static remote_auth_t result;
static uint64_t epoch, idle_at, button_at;
static bool reported, fail_off, fail_on;

static uint64_t time_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    uint64_t now = (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
    return idle_at && now >= idle_at ? now + REMOTE_IDLE_MS : now;
}

static bool scenario(const char *name)
{
    const char *value = getenv("AGENT_REMOTE_SIM");
    return value && !strcmp(name, value);
}

static int battery(void) { return 82; }
static bool begin(bool create, const char *text, uint64_t current)
{
    if (create) return false;
    epoch = current;
    result = !strcmp(text, "demo") ? AUTH_OK : AUTH_REJECTED;
    return true;
}

#define MAC "Studio Mac"
#define LINUX "Linux"
static const remote_item_t samples[] = {
    {.id = {1,1,1,1,1}, .host = MAC, .source = "Hermes", .title = "Review database change",
     .status = REMOTE_REVIEW, .body = "The migration changes an existing table. Review the full proposal on the computer. No permission has been granted."},
    {.id = {2,1,1,1,1}, .host = LINUX, .source = "Herdr", .title = "Rebuild search index",
     .status = REMOTE_WORKING, .capability = REMOTE_STOP, .body = "Indexing 312 documents.\n248 processed.\nNo errors reported."},
    {.id = {1,1,1,2,1}, .host = MAC, .source = "Codex", .title = "Update help pages",
     .status = REMOTE_READY, .capability = REMOTE_REPLY, .body = "I updated the setup instructions and kept the troubleshooting section intact. Should I also include a short example showing how to reconnect after a power outage? Nothing has been published."},
    {.id = {2,1,1,2,1}, .host = LINUX, .source = "Hermes", .title = "Run integration tests",
     .status = REMOTE_DONE, .partial = true, .body = "Last available output:\n24 tests passed.\nEarlier output was not returned."},
    {.id = {2,1,1,3,1}, .host = LINUX, .source = "Herdr", .title = "Update help pages",
     .status = REMOTE_DENIED, .body = "This profile does not allow access to that session."},
    {.id = {2,1,1,4,1}, .host = LINUX, .source = "Herdr", .title = "Run checks",
     .tab = REMOTE_PRESETS, .status = REMOTE_AVAILABLE, .capability = REMOTE_START,
     .body = "Run the test preset in the sample project. No model or network access."},
    {.id = {1,1,1,5,1}, .host = MAC, .source = "Hermes", .title = "Ask a model",
     .tab = REMOTE_MODELS, .status = REMOTE_UNAVAILABLE, .body = "No verified provider or billing route. Choose a verified route on the computer first. No fallback."},
    {.id = {1,1,1,6,1}, .host = MAC, .source = "SSH", .title = "Studio Mac",
     .tab = REMOTE_HOSTS, .status = REMOTE_READY, .body = "Simulated connection.\nHermes and Codex.\nNo login was made."},
    {.id = {2,1,1,6,1}, .host = LINUX, .source = "SSH", .title = "Linux",
     .tab = REMOTE_HOSTS, .status = REMOTE_READY, .body = "Simulated connection.\nHerdr and Hermes.\nNo login was made."},
};

static remote_auth_t poll_auth(uint64_t current, remote_snapshot_t *d)
{
    if (epoch != current) return AUTH_ERROR;
    if (result != AUTH_OK || scenario("offline")) return result;
    d->online = 2;
    uint64_t now = time_ms();
    for (size_t i = 0; i < sizeof(samples) / sizeof(*samples); ++i) {
        if (scenario("empty") && samples[i].tab == REMOTE_HOME) continue;
        remote_item_t *r = &d->items[d->count++];
        *r = samples[i];
        r->revision = 1;
        unsigned age = (unsigned)i * 6000;
        r->updated_ms = now > age ? now - age : 0;
    }
    return result;
}

static remote_outcome_t simulate(const remote_request_t *request, remote_snapshot_t *next)
{
    if (scenario("unknown")) return REMOTE_UNKNOWN;
    if (scenario("failed")) return REMOTE_FAILED;
    const remote_action_t *a = &request->action;
    for (unsigned i = 0; i < next->count; ++i) {
        remote_item_t *r = &next->items[i];
        if (memcmp(&r->id, &a->target, sizeof(r->id)) || r->revision != a->revision) continue;
        if (a->kind == REMOTE_START) {
            if (next->count == REMOTE_CAPACITY) return REMOTE_FAILED;
            remote_item_t *job = &next->items[next->count++];
            *job = *r;
            job->tab = REMOTE_HOME;
            job->id.birth = ++r->revision;
            job->id.session = next->count;
            snprintf(job->title, sizeof(job->title), "Run checks #%u", next->count);
            r = job;
        }
        bool stop = a->kind == REMOTE_STOP;
        r->status = stop ? REMOTE_DONE : REMOTE_WORKING;
        r->capability = stop ? REMOTE_VIEW : REMOTE_STOP;
        ++r->revision;
        r->updated_ms = time_ms();
        snprintf(r->body, sizeof(r->body), "%s%s", stop ? "Simulation interrupted." :
                 a->kind == REMOTE_START ? "Simulation started." : "Simulated reply: ", a->text);
        return stop ? REMOTE_INTERRUPTED : REMOTE_ACCEPTED;
    }
    return REMOTE_FAILED;
}

static bool counts(remote_event_t *event)
{
    if (!idle_at || reported) return false;
    reported = true;
    event->sequence = 1;
    event->online = 2;
    event->attention = 2;
    return true;
}

static bool display_power(bool on)
{
    if (!on && fail_off) {
        fail_off = false;
        return false;
    }
    if (on && fail_on) {
        fail_on = false;
        button_at = time_ms() + 750;
        return false;
    }
    button_at = !on && (scenario("idle-ai") || scenario("idle-retry")) ? time_ms() + 750 : 0;
    return true;
}

static remote_button_t button(void)
{
    if (!button_at || time_ms() < button_at) return INPUT_NONE;
    button_at = 0;
    return INPUT_BACK;
}

static void lock_sim(bool hard)
{
    (void)hard;
    result = AUTH_WAIT;
}

esp_gsp_err_t gsp_bridge_app_init(esp_gsp_handle_t ui)
{
    static const app_remote_port_t port = {.simulation = true, .time_ms = time_ms, .battery = battery,
        .begin = begin, .poll = poll_auth, .lock = lock_sim, .counts = counts, .simulate = simulate,
        .display_power = display_power, .button = button};
    reported = false;
    idle_at = button_at = 0;
    fail_off = fail_on = scenario("idle-retry");
    if (scenario("idle") || scenario("idle-ai") || fail_off) idle_at = time_ms() + 2000;
    result = AUTH_OK;
    epoch = 0;
    return app_remote_create(ui, &port, &controller);
}

void gsp_bridge_app_deinit(esp_gsp_handle_t ui)
{
    (void)ui;
    esp_gsp_err_t err = app_remote_destroy(&controller);
    if (err != ESP_GSP_OK) fprintf(stderr, "remote_backend: GSP error %d\n", err);
}
