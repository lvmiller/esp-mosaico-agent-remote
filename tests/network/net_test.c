// SPDX-License-Identifier: Apache-2.0
#include "net_test.h"

#include <stdio.h>
#include <string.h>
#ifdef ESP_PLATFORM
#include "esp_random.h"
#else
#include <sys/random.h>
#include <unistd.h>
#endif

enum { LOGIN_MS = 15000, STREAM_MS = 8000, TOTAL_MS = 35000 };

typedef struct {
    app_ssh_client_t *client;
    app_ssh_stream_t *stream;
    char request[38], expected[44];
    size_t sent, received;
    bool ready, invalid, closed, finishing;
} peer_t;

static bool prepare_round(peer_t peers[2], unsigned round)
{
    static const char *const names[] = {"mac", "linux"};
    for (unsigned i = 0; i < 2; ++i) {
        peer_t *p = &peers[i];
        p->sent = p->received = 0;
        p->request[0] = 0;
        if (round < 2) {
            // Generate only after the preceding barrier; neither endpoint can
            // send the next answer speculatively or replay a previous answer.
            uint8_t nonce[16];
#ifdef ESP_PLATFORM
            esp_fill_random(nonce, sizeof(nonce));
#else
            if (getentropy(nonce, sizeof(nonce)) != 0) return false;
#endif
            static const char hex[] = "0123456789abcdef";
            memcpy(p->request, round ? "two:" : "one:", 4);
            for (unsigned j = 0; j < sizeof(nonce); ++j) {
                p->request[4 + 2*j] = hex[nonce[j] >> 4];
                p->request[5 + 2*j] = hex[nonce[j] & 15];
            }
            p->request[36] = '\n';
            p->request[37] = 0;
        }
        snprintf(p->expected, sizeof(p->expected), "%s:%s", names[i], round < 2 ? p->request : "end\n");
    }
    return true;
}

static void receive(void *context, bool stderr_data, const uint8_t *bytes, size_t n)
{
    peer_t *p = context;
    // Unsolicited, duplicate, out-of-order and stderr data invalidate the proof.
    if (stderr_data || (p->request[0] ? p->sent != strlen(p->request) : !p->finishing) ||
            n > strlen(p->expected) - p->received ||
            memcmp(p->expected + p->received, bytes, n)) {
        p->invalid = true;
    } else {
        p->received += n;
    }
}

static const char *exchange(peer_t peers[2], net_result_t *r, uint32_t (*clock_ms)(void),
                            void (*pause_step)(void), uint32_t start)
{
    uint32_t together = 0;
    while (clock_ms() - start < TOTAL_MS) {
        if (r->authenticated < 2) {
            for (unsigned i = 0; i < 2; ++i) {
                peer_t *p = &peers[i];
                if (p->ready) continue;
                r->peer = i + 1;
                app_ssh_result_t state = app_ssh_connect_step(p->client);
                if (state == APP_SSH_AGAIN) continue;
                if (state != APP_SSH_READY) {
                    r->ssh_error = state;
                    return "login";
                }
                p->ready = true;
                r->login_ms[i] = clock_ms() - start;
                r->authenticated++;
            }
            if (r->authenticated == 2) {
                together = clock_ms();
                if (!prepare_round(peers, 0)) return "random";
                peers[0].stream = app_ssh_forward(peers[0].client, "127.0.0.1", 48123, STREAM_MS, receive, &peers[0]);
                peers[1].stream = app_ssh_exec(peers[1].client, APP_SSH_HERDR, STREAM_MS, receive, &peers[1]);
                if (!peers[0].stream || !peers[1].stream) {
                    r->peer = peers[0].stream ? 2 : 1;
                    return "channel";
                }
            }
        } else {
            // Hold both streams open until both receive each answer. No round
            // two request can be sent before the other host completes round one.
            bool finish = r->rounds == 2;
            bool complete = true;
            for (unsigned i = 0; i < 2; ++i) {
                peer_t *p = &peers[i];
                if (p->closed) continue;
                r->peer = i + 1;
                size_t written;
                app_ssh_result_t state = app_ssh_pump(p->stream, p->request + p->sent,
                    strlen(p->request) - p->sent, finish, &written);
                p->sent += written;
                p->finishing = finish;
                if (p->invalid) return "protocol";
                if (finish && state == APP_SSH_EOF) {
                    if (p->received != strlen(p->expected)) return "protocol";
                    p->closed = true;
                } else if (state != APP_SSH_AGAIN) {
                    r->ssh_error = state;
                    return "stream";
                }
                complete &= finish ? p->closed : p->received == strlen(p->expected);
            }
            if (complete) {
                if (finish) {
                    r->peer = 0;
                    return NULL;
                }
                if (++r->rounds == 2) r->overlap_ms = clock_ms() - together;
                if (!prepare_round(peers, r->rounds)) return "random";
            }
        }
        pause_step();
    }
    return "deadline";
}

const char *net_test_run(const net_target_t *target, app_ssh_keypair_t identities[2],
                         uint32_t (*clock_ms)(void), void (*pause_step)(void), net_result_t *result)
{
    peer_t peers[2] = {0};
    *result = (net_result_t){0};
    if (target->ports[0] == target->ports[1] || !memcmp(target->pins[0], target->pins[1], 32) ||
            !strcmp(identities[0].public_key, identities[1].public_key)) {
        app_ssh_clear_keypair(&identities[0]);
        app_ssh_clear_keypair(&identities[1]);
        return "target";
    }
    uint32_t start = clock_ms();
    for (unsigned i = 0; i < 2; ++i) {
        peers[i].client = app_ssh_start(target->address, target->ports[i], "probe", target->pins[i],
                                        identities[i].private_key, LOGIN_MS);
        app_ssh_clear_keypair(&identities[i]);
    }
    const char *error = "identity";
    if (peers[0].client && peers[1].client) error = exchange(peers, result, clock_ms, pause_step, start);
    for (unsigned i = 0; i < 2; ++i) {
        app_ssh_stream_free(peers[i].stream);
        app_ssh_free(peers[i].client);
    }
    return error;
}
