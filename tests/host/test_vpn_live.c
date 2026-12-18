// SPDX-License-Identifier: Apache-2.0
#include "vpn_live_private.h"
#include <assert.h>
#include <string.h>

#define URL "https://login.tailscale.com/a/synthetic-0123"
#define KEY1 "nodekey:0102030405060708091011121314151617181920212223242526272829303132"
#define KEY2 "nodekey:0202030405060708091011121314151617181920212223242526272829303132"
#define PEER1 "{\"ID\":1,\"Key\":\"" KEY1 "\",\"Addresses\":[\"100.64.0.2/32\"],\"Online\":true}"
#define SELF "\"Node\":{\"Addresses\":[\"100.64.0.1/32\"]}"
#define FULL "{" SELF ",\"Peers\":[" PEER1 "]}"
#define APPROVE "{\"MachineAuthorized\":true}"
#define IP UINT32_C(0x64400002)

static int64_t now, utc;
static vpn_session_t session;
static unsigned ticket;
static vpn_live_state_t state;

int64_t vpn_uptime_ms(void) { return now; }
int64_t vpn_wall_utc(void) { return utc; }
bool vpn_clock_ready(void) { return true; }

void vpn_invalidate(vpn_session_t *s, unsigned id)
{
    atomic_compare_exchange_strong(&s->eligible, &id, 0);
}

bool vpn_allowed(const vpn_session_t *s, unsigned id)
{
    return id && atomic_load(&s->admission) == id && atomic_load(&s->eligible) == id;
}

static void prepare(bool enroll)
{
    now = 100;
    utc = 1780000000;
    session.client = &session;
    session.generation = ++ticket;
    atomic_store(&session.eligible, ticket);
    atomic_store(&session.admission, 0);
    assert(vpn_live_prepare(&session, ticket, enroll));
}

static vpn_control_reg_t reg(const char *body)
{
    char followup[256];
    return vpn_live_register(&session, ticket, body, strlen(body), followup);
}

static bool map(const char *body, bool initial, bool delivered)
{
    return vpn_live_map(&session, ticket, body, strlen(body), initial, delivered);
}

static void deny(const char *body, bool enroll)
{
    prepare(enroll);
    assert(reg(body) == VPN_CONTROL_DENIED);
    assert(atomic_load(&session.eligible) == 0);
    assert(!vpn_live_read(&session, ticket, &state));
    assert(state.denied && !state.approved && !state.connected && !state.url[0]);
    assert(reg(APPROVE) == VPN_CONTROL_DENIED);
}

static void registration(void)
{
    assert(vpn_login_url(URL));
    assert(!vpn_login_url("http://login.tailscale.com/a/test"));
    assert(!vpn_login_url("https://login.tailscale.com.attacker.invalid/a/test"));
    assert(!vpn_login_url("https://login.tailscale.com@attacker.invalid/a/test"));
    assert(!vpn_login_url("https://login.tailscale.com:443/a/test"));
    assert(!vpn_login_url("https://login.tailscale.com/a/../test"));
    assert(!vpn_login_url("https://login.tailscale.com/a/%00"));
    assert(!vpn_login_url("https://login.tailscale.com/a/test?next=elsewhere"));
    assert(!vpn_login_url("https://login.tailscale.com/a/"));

    assert(vpn_h2_success((const uint8_t[]){0x88}, 1, 4));
    assert(!vpn_h2_success((const uint8_t[]){0x8d}, 1, 4));
    assert(!vpn_h2_success((const uint8_t[]){0x88}, 1, 0));

    deny("{}", false);
    deny("{\"MachineAuthorized\":\"true\"}", false);
    deny("{\"MachineAuthorized\":true,\"Error\":\"synthetic rejection\"}", false);
    deny("{\"MachineAuthorized\":true,\"NodeKeyExpired\":true}", false);
    deny("{\"MachineAuthorized\":true,\"Node\":{\"KeyExpiry\":\"1970-01-01T00:00:00Z\"}}", false);
    deny("{\"MachineAuthorized\":true,\"MachineAuthorized\":false}", false);
    deny(APPROVE " {}", false);
    deny("{\"MachineAuthorized\":true", false);
    deny(APPROVE, true);
    deny("{\"AuthURL\":\"" URL "\"}", false);
    deny("{\"AuthURL\":\"" URL "\\u0000ignored\"}", true);
    deny("{\"MachineAuthorized\":true,\"Error\":\"\\u0xx0\"}", false);
    deny("{\"MachineAuthorized\":true,\"Error\":\"\n\"}", false);
    deny("{\"MachineAuthorized\":true,\"Error\":\"\\z\"}", false);

    prepare(true);
    assert(reg("{\"MachineAuthorized\":false,\"AuthURL\":\"" URL "\"}") == VPN_CONTROL_LOGIN);
    assert(vpn_live_read(&session, ticket, &state));
    assert(!state.approved && !state.connected && !strcmp(state.url, URL));
    assert(reg("{\"MachineAuthorized\":false}") == VPN_CONTROL_PENDING);
    unsigned first = state.challenge;
    assert(first && vpn_live_current_code(first));
    assert(reg("{\"AuthURL\":\"" URL "2\"}") == VPN_CONTROL_LOGIN);
    assert(!vpn_live_current_code(first));
    assert(reg(APPROVE) == VPN_CONTROL_APPROVED);
    assert(vpn_live_read(&session, ticket, &state));
    assert(state.approved && !state.connected && !state.url[0]);
    assert(state.challenge != first && !vpn_live_current_code(state.challenge));
    assert(reg("{\"AuthURL\":\"" URL "\"}") == VPN_CONTROL_DENIED);
    assert(atomic_load(&session.eligible) == 0);

    prepare(false);
    char ignored[256];
    assert(vpn_live_register(&session, ticket - 1, "{}", 2, ignored) == VPN_CONTROL_DENIED);
    assert(reg(APPROVE) == VPN_CONTROL_APPROVED);
    assert(vpn_live_read(&session, ticket, &state) && state.approved);
    vpn_control_t control = {.owner = &session, .ticket = ticket, .registration = vpn_live_register};
    // HPACK literal status 403 instead of the required :status 200.
    const uint8_t rejected[] = {0x08, 3, '4', '0', '3'};
    assert(!vpn_map_headers(&control, rejected, sizeof rejected, 4, ignored));
    assert(!vpn_live_read(&session, ticket, &state) && state.denied);
    assert(!atomic_load(&session.eligible));
}

static void synchronize(void)
{
    uint8_t key[32];
    prepare(false);
    assert(reg(APPROVE) == VPN_CONTROL_APPROVED);
    atomic_store(&session.admission, ticket);
    assert(map(FULL, true, true));
    assert(!vpn_live_peer(&session, ticket, IP, key));
    vpn_live_control_ready(&session, ticket);
    assert(vpn_live_peer(&session, ticket, IP, key) && key[0] == 1);
    uint64_t original = vpn_live_binding(&session, ticket, IP - 1, IP, key);
    assert(original);
    assert(!vpn_live_binding(&session, ticket, IP + 1, IP, key));
    now += 119999;
    assert(vpn_live_peer(&session, ticket, IP, key));
    now++;
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(!map("{\"KeepAlive\":true}", false, true));
    assert(!vpn_live_peer(&session, ticket, IP, key));

    vpn_live_control_lost(&session, ticket);
    assert(vpn_live_read(&session, ticket, &state) && state.approved && state.reconnecting && !state.connected);
    assert(!map(FULL, false, true));
    assert(reg(APPROVE) == VPN_CONTROL_APPROVED);
    assert(!map("{\"PeersChanged\":[" PEER1 "]}", true, true));
    assert(map(FULL, true, true));
    vpn_live_control_ready(&session, ticket);
    assert(vpn_live_peer(&session, ticket, IP, key));
    assert(vpn_live_binding(&session, ticket, IP - 1, IP, key) != original);
    now += 119999;
    assert(map("{\"KeepAlive\":true}", false, true));
    assert(vpn_live_peer(&session, ticket, IP, key));
    assert(!map("{\"PeersRemoved\":[1]}", false, false));
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(!map("{\"KeepAlive\":true}", false, true));
}

static void peer_identity(void)
{
    uint8_t key[32], old_key[32];
    prepare(false);
    assert(reg(APPROVE) == VPN_CONTROL_APPROVED);
    atomic_store(&session.admission, ticket);
    assert(map(FULL, true, true));
    vpn_live_control_ready(&session, ticket);
    assert(vpn_live_peer(&session, ticket, IP, old_key));
    uint64_t original = vpn_live_binding(&session, ticket, IP - 1, IP, old_key);
    assert(map("{\"PeersChangedPatch\":[{\"NodeID\":1,\"Key\":\"" KEY2 "\"}]}", false, true));
    assert(!vpn_live_match(&session, ticket, IP, old_key));
    assert(vpn_live_peer(&session, ticket, IP, key) && key[0] == 2);
    assert(map("{\"PeersChangedPatch\":[{\"NodeID\":1,\"Key\":\"" KEY1 "\"}]}", false, true));
    assert(vpn_live_binding(&session, ticket, IP - 1, IP, old_key) != original);
    assert(map("{\"OnlineChange\":{\"1\":false}}", false, true));
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(map("{\"OnlineChange\":{\"1\":true}}", false, true));
    assert(vpn_live_peer(&session, ticket, IP, key));
    assert(map("{\"PeersChangedPatch\":[{\"NodeID\":1,\"Expired\":true}]}", false, true));
    assert(map("{\"OnlineChange\":{\"1\":true}}", false, true));
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(map(FULL, false, true));
    assert(vpn_live_peer(&session, ticket, IP, key));
    assert(map("{\"PeersChanged\":[{\"ID\":2,\"Key\":\"" KEY2 "\",\"Addresses\":[\"100.64.0.2/32\"]}]}",
               false, true));
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(map("{\"Peers\":[]}", false, true));
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(map(FULL, false, true));
    assert(!vpn_live_peer(&session, ticket - 1, IP, key));
    // A final revocation may share a frame with END_STREAM. Loss first
    // retires the route; the buffered veto must still retire the identity.
    vpn_live_control_closing(&session, ticket);
    assert(!vpn_live_peer(&session, ticket, IP, key));
    assert(!map("{\"Node\":{\"Expired\":true}}", false, true));
    assert(!vpn_live_read(&session, ticket, &state) && state.denied);
    assert(atomic_load(&session.eligible) == 0);
}

int main(void)
{
    registration();
    synchronize();
    peer_identity();
}
