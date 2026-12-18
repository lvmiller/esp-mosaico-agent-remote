// SPDX-License-Identifier: Apache-2.0
#include "vpn_route.h"
#include "vpn_clock.h"
#include "vault_storage.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

enum { LOCAL = 0x64400101, PEER = 0x64400102 };
static vpn_session_t s;
static int64_t ticks, wall;
static bool up = true, present = true;
static bool carrier = true, queue_full, block_on_bind;
static vpn_request_t pending;
static unsigned requests, attempts, binds;
static int fail_bind, last_fd, actual_port, good_port;
static app_ssh_client_t *client;
static vpn_permit_t permit = {.peer = PEER, .port = 2222, .slot = 2};

int64_t vpn_uptime_ms(void) { return ticks; }
int64_t vpn_wall_utc(void) { return wall + ticks / 1000; }
bool vpn_set_wall(int64_t utc) { wall = utc; return true; }
static void *open_client(const vpn_keys_t *keys) { assert(keys); return &s; }
static bool stop(void *ctx) { assert(ctx == &s && !s.route); return true; }
static void destroy(void *ctx, vpn_keys_t *keys) { assert(ctx == &s && !keys); }
static uint32_t source(void *ctx, bool *link)
{
    assert(ctx == &s);
    *link = carrier;
    if (block_on_bind && binds) vpn_block(&s);
    return present ? LOCAL : 0;
}
static bool peer_up(void *ctx, uint32_t peer) { assert(ctx == &s && peer == PEER); return up; }
static vpn_request_t *request(void *ctx, uint32_t peer)
{
    assert(ctx == &s && peer == PEER);
    ++requests;
    if (queue_full) return NULL;
    assert(vpn_request_begin(&pending));
    return &pending;
}
static bool device(int fd) { last_fd = fd; ++binds; return fail_bind != 1; }
static bool bind_ip(int fd, uint32_t ip)
{
    assert(fd == last_fd && ip == LOCAL);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return fail_bind != 2 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0;
}
static int dial(int fd, uint32_t ip, uint16_t port)
{
    assert(fd == last_fd && ip == PEER && port == 2222 && (fcntl(fd, F_GETFL) & O_NONBLOCK));
    ++attempts;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                            .sin_port = htons(actual_port)};
    return connect(fd, (struct sockaddr *)&a, sizeof a);
}
static const vpn_network_t net = {source, peer_up, request, device, bind_ip, dial};
static const vpn_driver_t driver = {open_client, stop, destroy, &net};

static vpn_route_t *begin(void)
{
    vpn_route_t *r = vpn_route_begin(&s, &permit);
    assert(r && !vpn_route_begin(&s, &permit));
    return r;
}

static app_ssh_result_t drive(vpn_route_t *r)
{
    app_ssh_result_t rc;
    do {
        rc = vpn_route_step(r, &client);
        if (rc == APP_SSH_AGAIN) { usleep(1000); ++ticks; }
    } while (rc == APP_SSH_AGAIN);
    return rc;
}

static void assert_closed(vpn_route_t *r)
{
    assert(!s.route && fcntl(last_fd, F_GETFD) == -1 && errno == EBADF);
    int reused = open("/dev/null", O_RDONLY);
    assert(reused >= 0);
    if (reused != last_fd) {
        assert(dup2(reused, last_fd) == last_fd);
        close(reused);
    }
    vpn_route_close(r);
    assert(fcntl(last_fd, F_GETFD) >= 0);
    close(last_fd);
}

static void receive(void *ctx, bool err, const uint8_t *bytes, size_t n)
{
    assert(!err && n && bytes && ctx == &s);
    present = false; // route lost between a channel read and its next write
}

int main(int argc, char **argv)
{
    assert(argc == 6 && app_ssh_init());
    good_port = actual_port = atoi(argv[1]);
    app_ssh_keypair_t key = {0};
    assert(app_ssh_generate(&key));
    puts(key.public_key);
    fflush(stdout);
    assert(getchar() == '+');
    for (size_t i = 0; i < sizeof permit.pin; ++i)
        assert(sscanf(argv[2] + 2 * i, "%2hhx", &permit.pin[i]) == 1);
    char password[] = "isolated route fixture";
    app_vault_t *vault = NULL;
    assert(app_vault_open(&vault, test_store(), true, password, sizeof password - 1) == APP_VAULT_OK);
    app_vault_host_t host = {.address = "100.64.1.2", .user = "tester", .port = 2222};
    strcpy(host.public_key, key.public_key);
    memcpy(host.pin, permit.pin, sizeof host.pin);
    assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
    assert(vpn_unlock(&s, vault, 1, &driver));
    assert(vpn_confirm_time(&s, 1, 1800000000));
    assert(vpn_begin(&s, 1, VPN_ENROLL, &permit.ticket) == VPN_PENDING);
    assert(!vpn_route_begin(&s, &permit));
    assert(vpn_result(&s, permit.ticket, VPN_APPROVE) == VPN_AUTHORIZED);
    vpn_permit_t bad = permit;
    ++bad.port;
    assert(!vpn_route_begin(&s, &bad));
    bad = permit; ++bad.ticket;
    assert(!vpn_route_begin(&s, &bad));
    bad = permit; bad.pin[0] ^= 1;
    assert(!vpn_route_begin(&s, &bad));
    bad = permit; memset(bad.pin, 0, sizeof bad.pin);
    assert(!vpn_route_begin(&s, &bad));
    bad = permit;
    uint32_t invalid[] = {0, LOCAL, PEER+1, 0x64646464, 0xc0a80101, 0x64800000};
    for (unsigned i = 0; i < sizeof invalid/sizeof *invalid; ++i) {
        bad.peer = invalid[i];
        assert(!vpn_route_begin(&s, &bad));
    }
    const char *blocked[] = {"100.64.1.1", "100.100.100.100", "192.168.1.1", "100.128.0.0", "100.64.0.0", "100.127.255.255"};
    for (unsigned i = 0; i < sizeof blocked / sizeof *blocked; ++i) {
        struct in_addr ip;
        assert(inet_pton(AF_INET, blocked[i], &ip) == 1);
        bad.peer = ntohl(ip.s_addr);
        strcpy(host.address, blocked[i]);
        assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
        assert(!vpn_route_begin(&s, &bad));
    }
    strcpy(host.address, "100.64.1.2");
    assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
    present = false;
    assert(!vpn_route_begin(&s, &permit));
    present = true;
    up = carrier = false;
    for (int retry = 0; retry < 2; ++retry) {
        vpn_route_t *r = begin();
        assert(vpn_route_step(r, &client) == APP_SSH_AGAIN);
        ticks += 10001;
        assert(vpn_route_step(r, &client) == APP_SSH_TIMEOUT);
        vpn_route_close(r);
    }
    assert(requests == 2 && !binds && !attempts);
    queue_full = true;
    assert(!vpn_route_begin(&s, &permit));
    queue_full = false;
    unsigned stale = pending.next;
    vpn_route_t *cold = begin();
    vpn_request_complete(&pending, stale, true);
    up = carrier = true;
    assert(vpn_route_step(cold, &client) == APP_SSH_AGAIN && !binds);
    vpn_request_complete(&pending, pending.next, false);
    assert(drive(cold) == APP_SSH_DENIED && !binds);
    vpn_route_close(cold);
    up = carrier = false;
    cold = begin();
    assert(app_vault_forget(vault, permit.slot) == APP_VAULT_OK);
    vpn_request_complete(&pending, pending.next, true);
    up = carrier = true;
    assert(drive(cold) == APP_SSH_DENIED && !binds);
    vpn_route_close(cold);
    assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
    for (fail_bind = 1; fail_bind <= 2; ++fail_bind) {
        for (int retry = 0; retry < 2; ++retry) {
            vpn_route_t *r = begin();
            assert(drive(r) == APP_SSH_ERROR && !attempts);
            assert_closed(r);
        }
    }
    fail_bind = 0;
    for (int i = 0; i < 2; ++i) {
        actual_port = atoi(argv[3+i]); // refused TCP, then invalid SSH banner
        vpn_route_t *r = begin();
        assert(drive(r) == APP_SSH_ERROR);
        assert_closed(r);
    }
    actual_port = atoi(argv[5]);
    vpn_route_t *r = begin();
    assert(drive(r) == APP_SSH_PIN_MISMATCH);
    assert_closed(r);
    actual_port = good_port;
    r = begin();
    assert(vpn_route_step(r, &client) == APP_SSH_AGAIN);
    up = false;
    assert(drive(r) == APP_SSH_DENIED);
    assert_closed(r);
    up = true;
    r = begin();
    assert(vpn_route_step(r, &client) == APP_SSH_AGAIN);
    assert(app_vault_forget(vault, permit.slot) == APP_VAULT_OK);
    assert(drive(r) == APP_SSH_DENIED);
    assert_closed(r);
    assert(!vpn_route_begin(&s, &permit));
    assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
    r = begin();
    assert(vpn_route_step(r, &client) == APP_SSH_AGAIN);
    struct pollfd pfd = {.fd = last_fd, .events = POLLOUT};
    assert(poll(&pfd, 1, 3000) == 1);
    assert(vpn_route_step(r, &client) == APP_SSH_AGAIN); // fd handed off, no SSH traffic yet
    assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
    assert(drive(r) == APP_SSH_DENIED);
    assert_closed(r);

    up = carrier = false;
    r = begin();
    vpn_request_complete(&pending, pending.next, true);
    up = true;
    unsigned before = binds;
    assert(vpn_route_step(r, &client) == APP_SSH_AGAIN && binds == before);
    carrier = true;
    assert(drive(r) == APP_SSH_READY && client);
    assert(app_vault_forget(vault, permit.slot) == APP_VAULT_OK);
    assert(!app_ssh_exec(client, APP_SSH_HERDR, 3000, receive, &s));
    assert(drive(r) == APP_SSH_DENIED);
    assert_closed(r);
    assert(app_vault_put(vault, permit.slot, &host, key.private_key) == APP_VAULT_OK);
    app_ssh_clear_keypair(&key);
    r = begin();
    assert(drive(r) == APP_SSH_READY && client);
    app_ssh_stream_t *stream = app_ssh_exec(client, APP_SSH_HERDR, 3000, receive, &s);
    assert(stream);
    size_t written;
    while (present) {
        app_ssh_result_t rc = app_ssh_pump(stream, NULL, 0, false, &written);
        assert(rc == APP_SSH_AGAIN || !present);
        usleep(1000);
    }
    assert(app_ssh_pump(stream, "x", 1, false, &written) == APP_SSH_ERROR && !written);
    app_ssh_stream_free(stream);
    assert(drive(r) == APP_SSH_DENIED);
    assert_closed(r);
    present = true;
    r = begin();
    assert(drive(r) == APP_SSH_READY);
    vpn_invalidate(&s, permit.ticket);
    assert(vpn_result(&s, permit.ticket, VPN_REMOTE_REVOKED) == VPN_REVOKED);
    assert_closed(r);
    assert(attempts == 9 && !vpn_route_begin(&s, &permit));
    assert(vpn_begin(&s, 1, VPN_ENROLL, &permit.ticket) == VPN_PENDING);
    assert(vpn_result(&s, permit.ticket, VPN_APPROVE) == VPN_AUTHORIZED);
    r = begin();
    binds = 0;
    block_on_bind = true; // lock while waiting for the second tcpip callback
    assert(drive(r) == APP_SSH_DENIED && attempts == 9 && binds == 1);
    assert_closed(r);
    vpn_invalidate(&s, permit.ticket);
    assert(vpn_lock(&s) == VPN_CLOSED);
    app_vault_close(&vault);
}
