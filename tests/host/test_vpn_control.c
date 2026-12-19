// SPDX-License-Identifier: Apache-2.0
#include "vpn_control.h"
#include "time_peer.h"
#include "vpn_clock.h"
#include "vpn_live.h"
#include "vault_storage.h"
#include <assert.h>
#include <string.h>

// The cloud, radio and hardware clocks are the boundary. Exercise the real
// owner, ticket gate, UTC checks and authenticated vault on this side of it.
static vpn_session_t session;
static vpn_live_state_t event;
static vpn_keys_t keys;
static int64_t now, offset;
static unsigned generation = 1;
static unsigned challenge;
static bool delayed, held, lease, fail_start, cancel_on_acquire, lose_lease;
static int64_t read_delay;
static bool cancel_on_ready;
static int64_t ready_delay;
static const desk_vpn_port_t *port;
static const char code[] = "https://login.tailscale.com/a/fixture";
int64_t vpn_uptime_ms(void) { return now; }
int64_t vpn_wall_utc(void) { return offset + now / 1000; }
bool vpn_set_wall(int64_t utc) { offset = utc - now / 1000; return true; }
static bool acquire(void)
{
    assert(!held);
    held = true;
    if (cancel_on_acquire) vpn_control_cancel();
    return true;
}
static void release(void) { assert(held && !session.client); held = false; }
static desk_net_t ready(void)
{
    if (cancel_on_ready) vpn_control_cancel();
    now += ready_delay;
    return lease ? DESK_LOCAL : DESK_WAIT;
}
static uint32_t network(void) { return generation; }
static void detach(const char *reason) { (void)reason; assert(!session.route); }
static void *prepare(const vpn_keys_t *k) { keys = *k; return &keys; }
static bool stop(void *p) { assert(p == &keys && held); return !delayed; }
static void destroy(void *p, vpn_keys_t *save)
{
    assert(p == &keys && !delayed);
    if (save) *save = keys;
    memset(&keys, 0, sizeof keys);
}
static const vpn_driver_t driver = {prepare, stop, destroy, NULL};
static const vpn_io_t io = {acquire, release, ready, network, detach, query_time};

bool vpn_live_start(vpn_session_t *s, unsigned ticket, bool enroll)
{
    assert(held && lease && s->client && ticket == s->generation);
    event = (vpn_live_state_t){0};
    if (enroll) {
        event.challenge = ++challenge;
        strcpy(event.url, code);
    }
    return !fail_start;
}
bool vpn_live_read(vpn_session_t *s, unsigned ticket, vpn_live_state_t *out)
{
    assert(s->client && ticket == s->generation);
    *out = event;
    if (lose_lease) ++generation;
    now += read_delay;
    return true;
}
bool vpn_live_peer(vpn_session_t *s, unsigned t, uint32_t ip, uint8_t key[32])
{
    (void)s; (void)t; (void)ip; (void)key;
    return false;
}

bool vpn_live_current_code(unsigned id)
{
    return id == event.challenge && *event.url;
}

uint64_t vpn_live_binding(vpn_session_t *s, unsigned t, uint32_t source, uint32_t ip, const uint8_t key[32])
{
    uint8_t actual[32];
    return source && vpn_live_peer(s, t, ip, actual) && !memcmp(actual, key, sizeof actual);
}

static void confirm(desk_vpn_action_t act)
{
    vpn_control_arm();
    port->action(act, 0);
}

static uint64_t login(void)
{
    confirm(DV_ENROLL);
    vpn_control_poll();
    vpn_control_poll();
    desk_vpn_status_t p = port->status();
    assert(p.state == DV_LOGIN && p.qr_id && p.ticket && p.qr_deadline == (uint64_t)now + 120000);
    char url[256];
    assert(vpn_control_code(p.qr_id, url) && !strcmp(url, code));
    return p.qr_id;
}

static void approval(void)
{
    event = (vpn_live_state_t){.approved = true, .connected = true, .challenge = event.challenge};
    vpn_control_poll();
}

static void fetch(void)
{
    confirm(DV_FETCH_TIME);
    assert(held && !session.client && port->status().clock == DT_FETCHING);
    vpn_control_poll();
}

static void deliver_time(void)
{
    // UDP delivery can lag sendto even on loopback. Keep simulated time
    // fixed while waiting for the worker to consume the one datagram.
    answer(48);
    for (int i = 0; i < 100 && port->status().clock == DT_FETCHING; ++i) {
        if (i) poll(NULL, 0, 2);
        vpn_control_poll();
    }
    assert(port->status().clock != DT_FETCHING);
}

static void clock_lookup(void)
{
    lease = true;
    server = -1;
    vpn_control_arm();
    vpn_control_cancel();
    port->action(DV_FETCH_TIME, 0);
    assert(server == -1 && !held && port->status().clock == DT_IDLE);
    cancel_on_acquire = true;
    confirm(DV_FETCH_TIME);
    vpn_control_poll();
    assert(server == -1 && !held && port->status().clock == DT_IDLE);
    cancel_on_acquire = false;
    cancel_on_ready = true;
    fetch();
    assert(server == -1 && !held && port->status().clock == DT_IDLE);
    cancel_on_ready = false;
    lease = false;
    fetch();
    now += 25000;
    vpn_control_poll();
    assert(!held && port->status().clock == DT_FAILED);
    lease = true;
    fetch();
    ++generation;
    vpn_control_poll();
    assert(!held && port->status().clock == DT_FAILED);
    close(server);
    fetch();
    now += 3000;
    vpn_control_poll();
    assert(!held && port->status().clock == DT_FAILED);
    close(server);
    fetch();
    port->action(DV_CANCEL, 0);
    stamp(3944678400u);
    answer(48);
    vpn_control_poll();
    assert(!held && port->status().clock == DT_IDLE && !port->status().trusted);
    fetch();
    stamp(3944678400u);
    deliver_time();
    assert(!held && port->status().clock == DT_REVIEW && !port->status().trusted && !offset);
    now += 60000;
    port->action(DV_CONFIRM_TIME, 0);
    assert(!offset && port->status().clock == DT_FAILED && !port->status().trusted);
    fetch();
    stamp(3944678400u);
    deliver_time();
    now += 1750;
    vpn_control_poll();
    assert(port->status().suggestion == 1735689602 && !offset);
    port->action(DV_CONFIRM_TIME, 0);
    assert(vpn_wall_utc() == 1735689602 && port->status().trusted && !held && !session.client);
    fetch();
    stamp(UINT32_MAX);
    reply[1] = 0;
    deliver_time();
    assert(!held && port->status().clock == DT_FAILED && port->status().trusted);
    assert(vpn_wall_utc() == 1735689602);
    port->action(DV_CANCEL, 0);
    lease = false;
}

int main(void)
{
    app_vault_t *vault = NULL;
    char pass[] = "offline controller fixture";
    assert(app_vault_open(&vault, test_store(), true, pass, sizeof pass - 1) == APP_VAULT_OK);
    assert(vpn_unlock(&session, vault, 1, &driver));
    port = vpn_control_attach(&session, &io);
    confirm(DV_ENROLL);
    assert(!held && !session.client && !port->status().trusted);
    clock_lookup();
    port->action(DV_SET_TIME, 1800000000);
    confirm(DV_ENROLL);
    vpn_control_poll();
    assert(held && !session.client && port->status().state == DV_WIFI);
    port->action(DV_CANCEL, 0);
    assert(!held && !session.client);
    lease = true;
    fail_start = true;
    confirm(DV_ENROLL);
    vpn_control_poll();
    assert(!held && !session.client);
    fail_start = false;
    vpn_control_arm();
    vpn_control_cancel();
    port->action(DV_ENROLL, 0);
    assert(!held && !session.client);
    cancel_on_acquire = true;
    confirm(DV_ENROLL);
    vpn_control_poll();
    assert(!held && !session.client);
    cancel_on_acquire = false;

    // Copying a URL does not mean presentation succeeded.
    uint64_t unseen = login();
    approval();
    assert(!held && !session.client);
    uint64_t replaced = login();
    assert(replaced != unseen);
    event.challenge = ++challenge;
    strcpy(event.url, "https://login.tailscale.com/a/another");
    vpn_control_poll();
    vpn_control_presented(replaced);
    approval();
    assert(!held && !session.client);
    uint64_t superseded = login();
    vpn_control_presented(superseded);
    event.challenge = ++challenge; // New URL and approval between owner polls.
    assert(!vpn_control_code(superseded, NULL));
    approval();
    assert(!held && !session.client);

    vpn_control_presented(login());
    lose_lease = true;
    approval();
    lose_lease = false;
    assert(!held && !session.client);
    uint64_t lost = login();
    ++generation;
    assert(!vpn_control_code(lost, NULL));
    vpn_control_poll();
    assert(!held && !session.client);

    uint64_t first = login();
    unsigned old = session.generation;
    event.connected = true; // Generic connectivity grants nothing.
    vpn_control_poll();
    assert(!vpn_allowed(&session, old));
    vpn_control_cancel(); // Back wins before the mailbox consumes a late approval.
    assert(!vpn_control_code(first, NULL));
    approval();
    assert(!held && !session.client && !vpn_allowed(&session, old));
    uint64_t second = login();
    assert(first != second && !vpn_control_code(first, NULL));
    now += 119999;
    event.challenge = ++challenge;
    strcpy(event.url, "https://login.tailscale.com/a/another");
    vpn_control_poll();
    assert(!vpn_control_code(second, NULL));
    assert(port->status().qr_deadline == (uint64_t)now + 1);
    now++;
    assert(!vpn_control_code(port->status().qr_id, NULL));
    approval();
    assert(!session.client && !held && !port->status().qr_id);
    confirm(DV_RESUME);
    vpn_control_poll();
    assert(!held && !session.client); // Interrupted login did not persist.

    uint64_t accepted = login();
    vpn_control_presented(accepted);
    approval();
    assert(port->status().state == DV_CONNECTED && !vpn_control_code(accepted, NULL));
    assert(vpn_allowed(&session, session.generation));
    vpn_control_cancel(); // Leaving status after approval is not a logout.
    vpn_control_poll();
    assert(port->status().state == DV_CONNECTED);
    event.reconnecting = true;
    event.connected = false;
    vpn_control_poll();
    now += 59999;
    vpn_control_poll();
    assert(port->status().state == DV_RECONNECTING && held);
    read_delay = 1;
    approval(); // Connected response crossed the original reconnect deadline.
    read_delay = 0;
    assert(!held && !session.client);
    // A veto or timeout during the lease query must precede durable takeover.
    cancel_on_ready = true;
    confirm(DV_RESUME);
    vpn_control_poll();
    assert(!held && !session.client);
    cancel_on_ready = false;
    ready_delay = 25000;
    confirm(DV_RESUME);
    vpn_control_poll();
    assert(!held && !session.client);
    ready_delay = 0;
    confirm(DV_RESUME);
    vpn_control_poll();
    approval();
    assert(port->status().state == DV_CONNECTED);
    ++generation;
    vpn_control_poll();
    assert(!session.client && !held);
    confirm(DV_RESUME);
    vpn_control_poll();
    event.denied = true;
    vpn_control_poll();
    assert(port->status().state == DV_REAUTH && !held && !session.client);
    port->action(DV_FORGET, 0);
    assert(port->status().state == DV_OFF);

    vpn_control_presented(login());
    approval();
    port->action(DV_DISCONNECT, 0);
    confirm(DV_RESUME);
    vpn_control_poll();
    vpn_control_cancel();
    approval();
    assert(!session.client && !held);

    fetch();
    vpn_block(&session);
    assert(vpn_control_lock() == VPN_CLOSED && !held);
    close(server);
    assert(vpn_unlock(&session, vault, 2, &driver));
    port = vpn_control_attach(&session, &io);
    assert(port->status().clock == DT_IDLE && !port->status().suggestion);
    uint64_t locked = login();
    delayed = true;
    vpn_block(&session);
    assert(!vpn_control_code(locked, NULL));
    assert(vpn_control_lock() == VPN_DRAINING && held && !session.vault);
    app_vault_close(&vault);
    delayed = false;
    assert(vpn_control_lock() == VPN_CLOSED && !held && !session.client);
    return 0;
}
