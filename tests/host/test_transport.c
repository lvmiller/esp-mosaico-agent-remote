// SPDX-License-Identifier: Apache-2.0
#include "app_ssh.h"
#include "vault_storage.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); exit(1); \
} } while (0)

enum { PAYLOAD_SIZE = 256 * 1024, NOISE_SIZE = 3 * 1024 * 1024 };

struct transfer {
    app_ssh_stream_t *stream;
    unsigned char prefix;
    uint8_t *payload;
    size_t sent;
    size_t received;
    size_t errors;
    bool short_write;
    bool short_read;
    bool complete;
};

static void receive(void *arg, bool stderr_data, const uint8_t *data, size_t size)
{
    struct transfer *t = arg;
    CHECK(t && size > 0);
    if (stderr_data) {
        CHECK(t->prefix != 'F');
        for (size_t i = 0; i < size; ++i) {
            CHECK(data[i] == '!');
        }
        t->errors += size;
        return;
    }
    for (size_t i = 0; i < size; ++i) {
        CHECK(t->received <= PAYLOAD_SIZE);
        CHECK(data[i] == (t->received ? t->payload[t->received - 1] : t->prefix));
        ++t->received;
    }
    t->short_read |= t->received < PAYLOAD_SIZE + 1;
}

static void tick(void)
{
    const struct timespec delay = { .tv_nsec = 200000 };
    nanosleep(&delay, NULL);
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool nonblocking_peer(int port)
{
    // A blocking send can defeat every deadline, even with a nonblocking SSH session.
    for (int fd = 0; fd < FD_SETSIZE; ++fd) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        if (getpeername(fd, (struct sockaddr *)&addr, &len) == 0 && addr.sin_family == AF_INET &&
                ntohs(addr.sin_port) == port) {
            int flags = fcntl(fd, F_GETFL);
            return flags >= 0 && (flags & O_NONBLOCK);
        }
    }
    return false;
}

static void drive(struct transfer *t)
{
    size_t written = 0;
    size_t remaining = PAYLOAD_SIZE - t->sent;
    app_ssh_result_t rc = app_ssh_pump(t->stream, t->payload + t->sent, remaining, true, &written);
    CHECK(written <= remaining);
    t->short_write |= written > 0 && written < remaining;
    t->sent += written;
    if (rc == APP_SSH_EOF) {
        CHECK(t->short_read && t->short_write && t->sent == PAYLOAD_SIZE);
        CHECK(t->received == PAYLOAD_SIZE + 1);
        CHECK(t->errors == (t->prefix == 'F' ? 0 : NOISE_SIZE));
        t->complete = true;
    } else if (rc != APP_SSH_AGAIN) {
        fprintf(stderr, "%c: status %d after %zu sent, %zu stdout, %zu stderr\n",
                t->prefix, rc, t->sent, t->received, t->errors);
        exit(1);
    }
}

static bool locked(void) { return false; }

static void connect_saved(void *context, const app_vault_host_t *host, const char *private_key)
{
    app_ssh_client_t **client = context;
    *client = app_ssh_start(host->address, host->port, host->user, host->pin, private_key, 5000);
}

int main(int argc, char **argv)
{
    CHECK(argc == 12);
    CHECK(app_ssh_init());
    app_vault_t *vault = NULL;
    char password[] = "loopback synthetic password";
    CHECK(app_vault_open(&vault, test_store(), true, password, sizeof(password) - 1) == APP_VAULT_OK);
    app_ssh_keypair_t keys[2] = {0};
    for (int i = 0; i < 2; ++i) {
        CHECK(app_ssh_generate(&keys[i]));
        puts(keys[i].public_key);
    }
    fflush(stdout);
    CHECK(getchar() == '+');

    app_ssh_client_t *clients[5] = {0};
    app_ssh_result_t states[5];
    uint8_t pin[32] = {0};
    CHECK(!app_ssh_start("127.0.0.1", atoi(argv[2]), "tester", pin, "invalid key", 1000));
    for (int i = 0; i < 4; ++i) {
        for (size_t j = 0; j < sizeof(pin); ++j) {
            CHECK(sscanf(argv[4 + 2 * i] + 2 * j, "%2hhx", &pin[j]) == 1);
        }
        app_vault_host_t host = {.address = "127.0.0.1", .user = "tester", .port = atoi(argv[3 + 2 * i])};
        memcpy(host.pin, pin, sizeof(pin));
        strcpy(host.public_key, keys[i % 2].public_key);
        CHECK(app_vault_put(vault, i, &host, keys[i % 2].private_key) == APP_VAULT_OK);
        CHECK(!storage_contains(keys[i % 2].private_key));
        states[i] = APP_SSH_AGAIN;
    }
    app_vault_close(&vault);
    char unlock[] = "loopback synthetic password";
    CHECK(app_vault_open(&vault, test_store(), false, unlock, sizeof(unlock) - 1) == APP_VAULT_OK);
    for (int i = 0; i < 4; ++i) {
        CHECK(app_vault_read(vault, i, connect_saved, &clients[i]) == APP_VAULT_OK);
        CHECK(clients[i]);
    }
    app_vault_close(&vault);
    while (states[0] == APP_SSH_AGAIN || states[1] == APP_SSH_AGAIN) {
        for (int i = 0; i < 4; ++i) {
            if (states[i] == APP_SSH_AGAIN) {
                states[i] = app_ssh_connect_step(clients[i]);
            }
        }
        tick();
    }
    CHECK(states[0] == APP_SSH_READY && states[1] == APP_SSH_READY);
    // A lock can land between importing an identity and the first socket pump.
    app_ssh_client_t *blocked = app_ssh_start("127.0.0.1", atoi(argv[3]), "tester", pin, keys[0].private_key, 5000);
    CHECK(blocked);
    app_ssh_set_gate(blocked, locked);
    CHECK(app_ssh_connect_step(blocked) == APP_SSH_DENIED);
    app_ssh_free(blocked);
    bool nonblocking = nonblocking_peer(atoi(argv[3])) && nonblocking_peer(atoi(argv[5]));
    uint64_t start = now_ms();
    clients[4] = app_ssh_start("127.0.0.1", atoi(argv[2]), "tester", pin, keys[0].private_key, 800);
    CHECK(clients[4]);
    states[4] = APP_SSH_AGAIN;
    for (int i = 0; i < 2; ++i) {
        app_ssh_clear_keypair(&keys[i]);
        CHECK(!keys[i].private_key);
    }
    unsigned port = atoi(argv[1]);
    struct transfer transfers[] = {{.prefix = 'A'}, {.prefix = 'B'}, {.prefix = 'F'}};
    for (int i = 0; i < 2; ++i) {
        transfers[i].stream = app_ssh_exec(clients[i], APP_SSH_HERDR, 8000, receive, &transfers[i]);
        CHECK(transfers[i].stream);
    }
    CHECK(!app_ssh_exec(clients[0], 999, 1000, receive, NULL));
    CHECK(!app_ssh_forward(clients[0], "localhost", port, 1000, receive, NULL));
    CHECK(!app_ssh_forward(clients[0], "192.0.2.1", port, 1000, receive, NULL));
    CHECK(!app_ssh_forward(clients[0], "::1", 0, 1000, receive, NULL));
    transfers[2].stream = app_ssh_forward(clients[0], "127.0.0.1", port, 8000, receive, &transfers[2]);
    CHECK(transfers[2].stream);
    app_ssh_stream_t *stalled = app_ssh_exec(clients[1], APP_SSH_TICKETS, 600, receive, NULL);
    CHECK(stalled);
    for (int i = 0; i < 3; ++i) {
        struct transfer *t = &transfers[i];
        t->payload = malloc(PAYLOAD_SIZE);
        CHECK(t->payload);
        for (uint32_t word = 0; word < PAYLOAD_SIZE / 4; ++word) {
            uint32_t value = htonl(((uint32_t)t->prefix << 24) | word);
            memcpy(t->payload + word * 4, &value, 4);
        }
    }
    app_ssh_result_t stall_state = APP_SSH_AGAIN;
    bool pending;
    do {
        pending = false;
        for (int i = 2; i < 5; ++i) {
            if (states[i] == APP_SSH_AGAIN) {
                states[i] = app_ssh_connect_step(clients[i]);
                if (i == 4 && states[i] == APP_SSH_TIMEOUT) {
                    uint64_t elapsed = now_ms() - start;
                    CHECK(elapsed >= 799 && elapsed < 3000);
                }
                pending = true;
            }
        }
        for (int i = 0; i < 3; ++i) {
            if (!transfers[i].complete) {
                drive(&transfers[i]);
                pending = true;
            }
        }
        if (stall_state == APP_SSH_AGAIN) {
            size_t written;
            stall_state = app_ssh_pump(stalled, NULL, 0, false, &written);
            CHECK(written == 0);
            if (stall_state == APP_SSH_TIMEOUT) {
                uint64_t elapsed = now_ms() - start;
                CHECK(elapsed >= 599 && elapsed < 3000);
                CHECK(transfers[0].received && transfers[1].received);
            }
            pending = true;
        }
        tick();
    } while (pending);
    CHECK(states[2] == APP_SSH_PIN_MISMATCH);
    CHECK(states[3] == APP_SSH_DENIED);
    CHECK(states[4] == APP_SSH_TIMEOUT && stall_state == APP_SSH_TIMEOUT);
    CHECK(app_ssh_connect_step(clients[2]) == APP_SSH_PIN_MISMATCH);
    size_t written;
    CHECK(app_ssh_pump(stalled, "x", 1, false, &written) == APP_SSH_TIMEOUT && !written);
    app_ssh_stream_free(stalled);
    for (int i = 0; i < 3; ++i) {
        app_ssh_stream_free(transfers[i].stream);
        free(transfers[i].payload);
    }

    app_ssh_stream_t *half = app_ssh_forward(clients[0], "127.0.0.1", atoi(argv[11]), 2000, receive, NULL);
    CHECK(half);
    app_ssh_result_t rc;
    do {
        tick();
        rc = app_ssh_pump(half, NULL, 0, false, &written);
    } while (rc == APP_SSH_AGAIN);
    CHECK(rc == APP_SSH_READ_EOF);
    const char reply[] = "after EOF";
    size_t sent = 0;
    do {
        tick();
        rc = app_ssh_pump(half, reply + sent, sizeof(reply) - 1 - sent, true, &written);
        sent += written;
    } while (rc == APP_SSH_AGAIN);
    bool half_ok = rc == APP_SSH_EOF && sent == sizeof(reply) - 1;
    app_ssh_stream_free(half);

    app_ssh_stream_t *lost = app_ssh_exec(clients[0], APP_SSH_TICKETS, 2000, receive, NULL);
    CHECK(lost);
    do {
        tick();
        rc = app_ssh_pump(lost, NULL, 0, false, &written);
    } while (rc == APP_SSH_AGAIN);
    bool loss_detected = rc == APP_SSH_ERROR && app_ssh_connect_step(clients[0]) == APP_SSH_ERROR &&
                         !app_ssh_exec(clients[0], APP_SSH_HERDR, 1000, receive, NULL);
    app_ssh_stream_free(lost);

    // An explicit refusal is settled: keep the authenticated connection usable.
    app_ssh_stream_t *refused = app_ssh_forward(clients[1], "127.0.0.1", port, 2000, receive, NULL);
    CHECK(refused);
    do {
        tick();
        rc = app_ssh_pump(refused, NULL, 0, false, &written);
    } while (rc == APP_SSH_AGAIN);
    CHECK(rc == APP_SSH_DENIED);
    app_ssh_stream_free(refused);
    CHECK(app_ssh_connect_step(clients[1]) == APP_SSH_READY);

    // An unanswered OPEN has no remote ID to close. Invalidate siblings safely.
    app_ssh_stream_t *pending_open = app_ssh_forward(clients[1], "127.0.0.1", atoi(argv[11]), 400, receive, NULL);
    app_ssh_stream_t *sibling = app_ssh_exec(clients[1], APP_SSH_HERDR, 1000, receive, NULL);
    CHECK(pending_open && sibling);
    do {
        tick();
        rc = app_ssh_pump(pending_open, NULL, 0, false, &written);
    } while (rc == APP_SSH_AGAIN);
    CHECK(rc == APP_SSH_TIMEOUT);
    app_ssh_stream_free(pending_open);
    bool cancelled = app_ssh_connect_step(clients[1]) == APP_SSH_ERROR &&
                     app_ssh_pump(sibling, NULL, 0, false, &written) == APP_SSH_ERROR;
    app_ssh_stream_free(sibling);
    fprintf(stderr, "nonblocking=%d half-close=%d disconnect=%d cancel=%d\n",
            nonblocking, half_ok, loss_detected, cancelled);
    CHECK(nonblocking && half_ok && loss_detected && cancelled);
    for (int i = 0; i < 5; ++i) {
        app_ssh_free(clients[i]);
    }
    fprintf(stderr, "3 exact payloads, 6 MiB stderr, partial reads/writes, EOF, denied key and independent deadlines OK\n");
    return 0;
}
