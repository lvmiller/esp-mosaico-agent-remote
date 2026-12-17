// SPDX-License-Identifier: Apache-2.0
#include "remote.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static remote_item_t job(unsigned host, remote_status_t status)
{
    return (remote_item_t){.id = {host, 1, 2, 3, 4}, .revision = 1, .status = status,
        .host = "Office", .source = "Hermes", .title = "Same title", .body = "Sensitive history",
        .capability = REMOTE_REPLY};
}

static bool update(remote_state_t *s, const remote_snapshot_t *data, unsigned seq)
{
    return remote_apply(s, &(remote_event_t){.kind = REMOTE_SNAPSHOT, .epoch = s->epoch,
        .sequence = seq, .snapshot = data});
}

static void targeting(void)
{
    remote_state_t s = {0};
    remote_snapshot_t data = {.count = 2, .online = 2};
    data.items[0] = job(1, REMOTE_READY);
    data.items[1] = job(2, REMOTE_WORKING);
    CHECK(!update(&s, &data, 1));
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_UNLOCK}));
    CHECK(update(&s, &data, 1));
    CHECK(remote_row(&s, REMOTE_HOME, 0)->id.host == 2);
    CHECK(remote_row(&s, REMOTE_SESSIONS, 0)->id.host == 1);
    remote_action_t a = {.kind = REMOTE_REPLY, .target = data.items[0].id,
        .epoch = s.epoch, .revision = 1, .text = "continue"};
    remote_request_t request;
    CHECK(remote_prepare(&s, &a, &request));
    data.items[1].status = REMOTE_DONE;
    data.items[1].revision++;
    CHECK(update(&s, &data, 2));
    CHECK(remote_row(&s, REMOTE_HOME, 0)->id.host == 1);
    CHECK(remote_prepare(&s, &a, &request) && request.action.target.host == 1);
    CHECK(!update(&s, &data, 1));
    CHECK(remote_prepare(&s, &a, &request));
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_SUBMIT, .request = &request}));
    CHECK(!remote_prepare(&s, &a, &request));
    remote_event_t result = {.kind = REMOTE_RESULT, .epoch = s.epoch, .sequence = s.serial, .outcome = REMOTE_UNKNOWN};
    CHECK(remote_apply(&s, &result));
    CHECK(!remote_apply(&s, &result));
    CHECK(!remote_prepare(&s, &a, &request));
    data.items[0].revision++;
    CHECK(update(&s, &data, 3));
    CHECK(!remote_prepare(&s, &a, &request));
    a.revision++;
    CHECK(remote_prepare(&s, &a, &request));
    data.items[0].id.instance++;
    CHECK(update(&s, &data, 4) && !remote_prepare(&s, &a, &request));
    data.items[0].id.instance--;
    data.items[0].id.birth++;
    CHECK(update(&s, &data, 5) && !remote_prepare(&s, &a, &request));
    data.items[0].id.birth--;
    data.items[0].partial = true;
    CHECK(update(&s, &data, 6) && !remote_prepare(&s, &a, &request));
    data.items[0].partial = false;
    data.items[0].status = REMOTE_DENIED;
    a.revision = ++data.items[0].revision;
    CHECK(update(&s, &data, 7) && !remote_prepare(&s, &a, &request));
    data.items[0].status = REMOTE_READY;
    data.items[0].capability = REMOTE_VIEW;
    a.revision = ++data.items[0].revision;
    CHECK(update(&s, &data, 8) && !remote_prepare(&s, &a, &request));
    data.items[0].capability = REMOTE_REPLY;
    data.items[1] = data.items[0];
    CHECK(!update(&s, &data, 9) && !remote_prepare(&s, &a, &request));
    data.count = 1;
    strcpy(data.items[0].body, "bad\033[31m");
    CHECK(!update(&s, &data, 10));
    strcpy(data.items[0].body, "bad\xc0\x80");
    CHECK(!update(&s, &data, 11));
    memset(data.items[0].body, 'X', sizeof(data.items[0].body));
    CHECK(!update(&s, &data, 12));
    data.count = REMOTE_CAPACITY + 1;
    CHECK(!update(&s, &data, 13));
    data.count = 1;
    data.items[0] = job(1, REMOTE_READY);
    a.epoch = s.epoch;
    a.revision = data.items[0].revision = 5;
    CHECK(update(&s, &data, 14));
    a.kind = REMOTE_START;
    CHECK(!remote_prepare(&s, &a, &request));
    a.kind = REMOTE_REPLY;
    strcpy(a.text, " ");
    CHECK(!remote_prepare(&s, &a, &request));
    strcpy(a.text, "go");
    CHECK(remote_prepare(&s, &a, &request));
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 60001}));
    CHECK(!remote_prepare(&s, &a, &request));
}

static void conflicting_reviews(void)
{
    remote_state_t s = {0};
    remote_snapshot_t data = {.count = 2, .online = 2};
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_UNLOCK}));
    data.items[0] = job(1, REMOTE_READY);
    data.items[1] = job(2, REMOTE_READY);
    CHECK(update(&s, &data, 1));
    remote_action_t a = {.kind = REMOTE_REPLY, .epoch = s.epoch, .revision = 1, .text = "go"};
    remote_request_t request;
    for (unsigned i = 0; i < 2; ++i) {
        a.target = data.items[i].id;
        CHECK(remote_prepare(&s, &a, &request));
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_SUBMIT, .request = &request}));
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_RESULT, .epoch = s.epoch,
                            .sequence = s.serial, .outcome = REMOTE_UNKNOWN}));
    }
    a.target = data.items[0].id;
    CHECK(!remote_prepare(&s, &a, &request));
    a.revision = ++data.items[0].revision;
    CHECK(update(&s, &data, 2) && remote_prepare(&s, &a, &request));
    strcpy(data.items[0].body, "replacement prompt");
    CHECK(!update(&s, &data, 3));
    CHECK(!remote_apply(&s, &(remote_event_t){.kind = REMOTE_SUBMIT, .request = &request}));
    CHECK(update(&s, &data, 4));
    CHECK(!remote_apply(&s, &(remote_event_t){.kind = REMOTE_SUBMIT, .request = &request}));
}

static void privacy(void)
{
    remote_state_t s = {0};
    remote_snapshot_t data = {.count = 1, .online = 1};
    data.items[0] = job(5, REMOTE_READY);
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_UNLOCK, .now = 200}));
    CHECK(update(&s, &data, 1));
    remote_action_t a = {.kind = REMOTE_REPLY, .target = data.items[0].id, .epoch = s.epoch,
        .revision = 1, .text = "private"};
    remote_request_t request;
    CHECK(remote_prepare(&s, &a, &request));
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_SUBMIT, .request = &request}));
    const remote_event_t late = {.kind = REMOTE_RESULT, .epoch = s.epoch, .sequence = s.serial, .outcome = REMOTE_ACCEPTED};
    const remote_event_t old = {.kind = REMOTE_SNAPSHOT, .epoch = s.epoch, .sequence = 2, .snapshot = &data};
    for (int usb = 0; usb < 2; ++usb) {
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_POWER, .usb = usb}));
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 300199}));
        CHECK(s.lock == REMOTE_OPEN);
    }
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 300200}));
    CHECK(s.lock == REMOTE_IDLE && !s.awake && s.online == 1 && !s.attention);
    CHECK(!memcmp(&s.data, &(remote_snapshot_t){0}, sizeof(s.data)));
    CHECK(!remote_apply(&s, &late) && !remote_apply(&s, &old));
    CHECK(!remote_prepare(&s, &a, &request));
    CHECK(!remote_apply(&s, &(remote_event_t){.kind = REMOTE_TOUCH, .now = 300201}));
    CHECK(s.lock == REMOTE_IDLE && s.awake);
    remote_event_t ping = {.kind = REMOTE_COUNTS, .epoch = s.epoch, .sequence = 1, .online = 1, .attention = 2};
    CHECK(remote_apply(&s, &ping) && s.alert && s.attention == 2);
    CHECK(!remote_apply(&s, &ping) && !s.alert);
    ping.sequence++;
    ping.online = 2;
    ping.attention = 2 * REMOTE_CAPACITY;
    CHECK(remote_apply(&s, &ping) && s.alert && s.attention == ping.attention);
    ping.sequence++;
    CHECK(remote_apply(&s, &ping) && !s.alert);
    ping.sequence++;
    ping.online = 0;
    ping.attention = 0;
    CHECK(remote_apply(&s, &ping) && s.online == 0 && !s.alert);
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_UNLOCK, .now = 300202, .epoch = s.epoch}));
    CHECK(!remote_apply(&s, &old) && !s.fresh && !remote_prepare(&s, &a, &request));
    CHECK(update(&s, &data, 1) && !remote_prepare(&s, &a, &request));
    CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_LOCK}));
    CHECK(s.lock == REMOTE_HARD && !s.online && !s.attention && !s.fresh);
    CHECK(!remote_apply(&s, &ping) && !remote_apply(&s, &late));
}

static void locked_sleep(void)
{
    for (int usb = 0; usb < 2; ++usb) {
        remote_state_t s = {.awake = true, .usb = usb, .lock = REMOTE_HARD};
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TOUCH, .now = 230}));
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 300229}));
        CHECK(s.awake);
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 300230}));
        CHECK(!s.awake && s.lock == REMOTE_HARD);
        uint64_t epoch = s.epoch;
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_POWER, .usb = !usb}));
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 900230}));
        CHECK(!s.awake && s.epoch == epoch);
        CHECK(!remote_apply(&s, &(remote_event_t){.kind = REMOTE_TOUCH, .now = 900231}));
        CHECK(s.awake && s.lock == REMOTE_HARD && !s.fresh);
        CHECK(remote_apply(&s, &(remote_event_t){.kind = REMOTE_TICK, .now = 1200231}));
        CHECK(!s.awake && s.lock == REMOTE_HARD);
    }
}

int main(void)
{
    locked_sleep();
    targeting();
    conflicting_reviews();
    privacy();
    puts("remote: stable target, review, bounds, lock, late event and count privacy checks passed");
}
