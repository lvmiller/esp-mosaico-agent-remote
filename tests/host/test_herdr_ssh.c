// SPDX-License-Identifier: Apache-2.0
#include "herdr_ssh.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "%d: %s\n", __LINE__, #cond); exit(1); } } while (0)

static uint64_t now(void)
{
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// The only program started in the test Core. No shell, network or provider.
// Recognize just the two expected messages and a single interrupt.
static int probe(void)
{
    struct termios mode;
    CHECK(tcgetattr(0, &mode) == 0);
    mode.c_lflag &= ~(ECHO | ICANON | ISIG);
    mode.c_cc[VMIN] = 1;
    mode.c_cc[VTIME] = 0;
    CHECK(tcsetattr(0, TCSANOW, &mode) == 0);
    puts("scratch-output");
    printf("\033]7501;state=idle:app=probe\033\\");
    fflush(stdout);
    char text[32] = {0};
    size_t n = 0;
    int c;
    while ((c = getchar()) != EOF) {
        if (c == '\r' || c == '\n') {
            if (!n) continue;
            CHECK(!strcmp(text, "check reply") || !strcmp(text, "check launch"));
            printf("\033]7501;state=working:app=probe\033\\");
            fflush(stdout);
            break;
        }
        CHECK(n + 1 < sizeof(text));
        text[n++] = (char)c;
    }
    while ((c = getchar()) != EOF) {
        if (c == 3 || c == 27) {
            printf("\033]7501;state=done:app=probe\033\\");
            fflush(stdout);
        }
    }
    return 0;
}

static remote_state_t ui;

static void submit(herdr_t *h, const remote_item_t *row, remote_operation_t kind)
{
    CHECK(row->capability == kind);
    CHECK(remote_apply(&ui, &(remote_event_t){.kind=REMOTE_TICK, .now=now()}));
    CHECK(remote_apply(&ui, &(remote_event_t){.kind=REMOTE_SNAPSHOT, .epoch=ui.epoch,
        .sequence=ui.sequence+1, .snapshot=herdr_view(h)}));
    remote_action_t a = {.kind=kind, .target=row->id, .revision=row->revision, .epoch=ui.epoch};
    if (kind == REMOTE_REPLY) strcpy(a.text, "check reply");
    remote_request_t request;
    CHECK(remote_prepare(&ui, &a, &request));
    CHECK(herdr_submit(h, &ui, &request));
}

int main(int argc, char **argv)
{
    if (argc == 1 && isatty(0)) return probe();
    CHECK(argc == 5 && strlen(argv[2]) == 64 && app_ssh_init());
    uint8_t pin[32];
    for (unsigned i = 0; i < sizeof(pin); ++i) CHECK(sscanf(argv[2]+2*i, "%2hhx", &pin[i]) == 1);
    app_ssh_keypair_t keys = {0};
    CHECK(app_ssh_generate(&keys));
    puts(keys.public_key);
    fflush(stdout);
    CHECK(getchar() == '+');
    app_ssh_client_t *client = app_ssh_start("127.0.0.1", atoi(argv[1]), "probe", pin, keys.private_key, 5000);
    app_ssh_clear_keypair(&keys);
    CHECK(client);
    const struct timespec delay = {.tv_nsec=1000000};
    app_ssh_result_t rc;
    while ((rc = app_ssh_connect_step(client)) == APP_SSH_AGAIN) nanosleep(&delay, NULL);
    CHECK(rc == APP_SSH_READY);
    const herdr_preset_t preset = {"lab-check", argv[4]};
    const herdr_config_t cfg = {.core_id=argv[3], .label="Scratch", .host=1, .instance=1,
        .agent_path=argv[4], .agent_app="probe", .presets=&preset, .preset_count=1};
    herdr_t *h = herdr_create(&cfg, now());
    herdr_ssh_t *link = herdr_ssh_open(h, client);
    CHECK(link);
    CHECK(remote_apply(&ui, &(remote_event_t){.kind=REMOTE_UNLOCK, .now=now()}));
    enum { SUBSCRIBE, OUTPUT, REPLY, WORKING, INTERRUPT, STOPPED, LAUNCH, STARTED } phase = SUBSCRIBE;
    uint64_t end = now() + 18000, reading = 0;
    while (now() < end) {
        CHECK(herdr_ssh_step(link, now()));
        herdr_receipt_t receipt;
        if (herdr_take_receipt(h, &receipt)) {
            CHECK(remote_apply(&ui, &receipt.event));
            CHECK(!receipt.started_without_message);
            CHECK(ui.outcome == (phase == INTERRUPT ? REMOTE_INTERRUPTED : REMOTE_ACCEPTED));
            CHECK(phase == REPLY || phase == INTERRUPT || phase == LAUNCH);
            ++phase;
        }
        const remote_snapshot_t *v = herdr_view(h);
        if (v && phase == SUBSCRIBE) {
            CHECK(v->count == 1 && v->items[0].capability == REMOTE_START);
            puts("subscribed");
            fflush(stdout);
            phase = OUTPUT;
        } else if (v && v->count == 2) {
            const remote_item_t *row = &v->items[0];
            if (phase == OUTPUT && row->capability == REMOTE_REPLY) {
                if (strstr(row->body, "scratch-output")) {
                    submit(h, row, REMOTE_REPLY);
                    phase = REPLY;
                } else if (reading != row->revision) {
                    reading = row->revision;
                    CHECK(herdr_read(h, row->id));
                }
            } else if (phase == WORKING && row->status == REMOTE_WORKING) {
                submit(h, row, REMOTE_STOP);
                phase = INTERRUPT;
            } else if (phase == STOPPED && row->status == REMOTE_DONE) {
                submit(h, &v->items[1], REMOTE_START);
                phase = LAUNCH;
            }
        } else if (phase == STARTED && v && v->count == 3) {
            CHECK(v->items[0].id.session != v->items[1].id.session);
            CHECK(v->items[0].status == REMOTE_WORKING || v->items[1].status == REMOTE_WORKING);
            herdr_ssh_close(link);
            CHECK(!herdr_view(h));
            herdr_destroy(h);
            app_ssh_free(client);
            puts("launch confirmed");
            return 0;
        }
        nanosleep(&delay, NULL);
    }
    const remote_snapshot_t *last = herdr_view(h);
    fprintf(stderr, "Core deadline: phase=%d rows=%u first status=%d operation=%d\n", phase,
            last ? last->count : 0, last ? last->items[0].status : 0, last ? last->items[0].capability : 0);
    return 1;
}
