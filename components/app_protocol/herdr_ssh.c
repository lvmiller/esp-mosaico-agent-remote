// SPDX-License-Identifier: Apache-2.0
#include "herdr_ssh.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    herdr_t *adapter;
    herdr_lane_t lane;
    app_ssh_stream_t *stream;
    bool invalid, received;
} channel_t;

struct herdr_ssh { channel_t channels[2]; };

static void receive(void *ctx, bool diagnostic, const uint8_t *data, size_t n)
{
    channel_t *c = ctx;
    // Drain but never interpret, display or log the command's stderr.
    if (!diagnostic && !c->invalid) {
        c->received = true;
        c->invalid = !herdr_feed(c->adapter, c->lane, data, n);
    }
}

void herdr_ssh_close(herdr_ssh_t *link)
{
    if (!link) return;
    herdr_disconnect(link->channels[0].adapter);
    for (unsigned i = 0; i < 2; ++i) app_ssh_stream_free(link->channels[i].stream);
    free(link);
}

herdr_ssh_t *herdr_ssh_open(herdr_t *adapter, app_ssh_client_t *client)
{
    if (!adapter || !client) return NULL;
    herdr_ssh_t *link = calloc(1, sizeof(*link));
    if (!link) return NULL;
    for (unsigned i = 0; i < 2; ++i) {
        channel_t *c = &link->channels[i];
        c->adapter = adapter;
        c->lane = (herdr_lane_t)i;
        c->stream = app_ssh_exec(client, APP_SSH_HERDR, 100000, receive, c);
        if (!c->stream) {
            herdr_ssh_close(link);
            return NULL;
        }
    }
    return link;
}

static bool pump(channel_t *c)
{
    c->received = false;
    const char *line = herdr_output(c->adapter, c->lane);
    size_t sent = 0;
    app_ssh_result_t rc = app_ssh_pump(c->stream, line, line ? strlen(line) : 0, false, &sent);
    if (c->invalid || (sent && !herdr_written(c->adapter, c->lane, sent)) || rc != APP_SSH_AGAIN) {
        herdr_disconnect(c->adapter);
        return false;
    }
    return true;
}

bool herdr_ssh_step(herdr_ssh_t *link, uint64_t now)
{
    if (!link) return false;
    channel_t *events = &link->channels[HERDR_EVENTS];
    if (!herdr_tick(events->adapter, now) || !pump(events)) return false;
    // Drain the event backlog before offering more RPC bytes. Each turn is
    // bounded to one pump per channel; RPC deadlines still apply under load.
    if (events->received && herdr_output(events->adapter, HERDR_RPC)) return true;
    return pump(&link->channels[HERDR_RPC]);
}
