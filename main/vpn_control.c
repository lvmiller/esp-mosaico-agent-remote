// SPDX-License-Identifier: Apache-2.0
#include "vpn_control.h"
#include "vpn_clock.h"
#include "vpn_time.h"
#include "vpn_live.h"
#include "vpn_route.h"
#include <limits.h>
#include <string.h>

enum { ATTEMPT_MS = 120000, RECONNECT_MS = 60000, LEASE_MS = 25000 };
enum { IDLE, WAITING, CANCELLED };
static vpn_session_t *session;
static const vpn_io_t *io;
static desk_vpn_status_t status;
static bool radio, enroll;
static atomic_uint generation;
static int64_t deadline, retry_until;
static desk_vpn_state_t after_stop;

// One writer, one nonblocking dispatcher. Withdraw the old id before changing
// bytes. A reader racing replacement cannot return a mixed URL. No secret is
// ever queued in a panel, persisted by GSP or borrowed from a client task.
static atomic_uint pending, current, displayed, started_ms;
enum { URL_BYTES = 256 };
static atomic_uchar code[URL_BYTES];

void vpn_control_arm(void)
{
    atomic_store(&pending, WAITING);
}

void vpn_control_cancel(void)
{
    unsigned expected = WAITING;
    atomic_compare_exchange_strong(&pending, &expected, CANCELLED);
}

static bool valid(uint64_t id)
{
    return id && id == atomic_load(&current) && atomic_load(&pending) == WAITING &&
           atomic_load(&generation) == io->generation() &&
           vpn_live_current_code((unsigned)id) &&
           atomic_load(&session->admission) != UINT_MAX && atomic_load(&session->eligible) &&
           (unsigned)vpn_uptime_ms() - atomic_load(&started_ms) < ATTEMPT_MS;
}

bool vpn_control_code(uint64_t id, char out[256])
{
    if (!valid(id)) return false;
    if (!out) return true;
    for (size_t i = 0; i < URL_BYTES; ++i) out[i] = atomic_load(&code[i]);
    if (!valid(id)) {
        remote_clear(out, 256);
        return false;
    }
    return true;
}

void vpn_control_presented(uint64_t id)
{
    if (valid(id)) atomic_store(&displayed, (unsigned)id);
}

static void withdraw(void)
{
    if (!atomic_exchange(&current, 0)) return;
    for (size_t i = 0; i < URL_BYTES; ++i) atomic_store(&code[i], 0);
    status.qr_id = status.qr_deadline = 0;
}

static void publish(const char *url, unsigned challenge)
{
    if (status.qr_id == challenge) return;
    withdraw();
    for (size_t i = 0; url[i]; ++i) atomic_store(&code[i], (unsigned char)url[i]);
    status.qr_id = challenge;
    status.qr_deadline = deadline;
    atomic_store(&current, challenge);
}

static desk_vpn_status_t snapshot(void)
{
    status.trusted = vpn_clock_ready();
    return status;
}

static void release(void)
{
    if (radio) io->release();
    radio = false;
}

// The clock borrows the VPN radio lease, never the VPN client or identity.
enum { REPLY_MS = 3000, REVIEW_MS = 60000 };
static bool sent;
static int64_t sample_ms, received_ms;

static void end_query(desk_time_state_t next, const char *notice)
{
    atomic_store(&pending, IDLE);
    vpn_time_close();
    sent = false;
    release();
    status.clock = next;
    status.notice = notice;
    if (next != DT_REVIEW) {
        sample_ms = received_ms = 0;
        status.suggestion = 0;
    }
}

static bool tick_suggestion(void)
{
    int64_t age = vpn_uptime_ms() - received_ms;
    if (age >= 0 && age < REVIEW_MS) {
        status.suggestion = (sample_ms + age) / 1000;
        if (vpn_clock_sane(status.suggestion)) return true;
    }
    end_query(DT_FAILED, "Suggestion expired");
    return false;
}

// Recheck the immediate veto on both sides of potentially blocking Wi-Fi work.
static bool query_active(void)
{
    if (atomic_load(&pending) == WAITING && atomic_load(&session->admission) != UINT_MAX) return true;
    end_query(DT_IDLE, "Cancelled");
    return false;
}

static void poll_time(void)
{
    if (status.clock == DT_REVIEW) {
        tick_suggestion();
        return;
    }
    if (status.clock != DT_FETCHING || !query_active()) return;
    if (!sent) {
        unsigned lease = io->generation();
        desk_net_t net = io->ready();
        if (!query_active()) return;
        if (vpn_uptime_ms() >= deadline) end_query(DT_FAILED, "Wi-Fi timed out");
        else if (net == DESK_WAIT) return;
        else if (net != DESK_LOCAL || lease != io->generation() || !io->query_time())
            end_query(DT_FAILED, "Check saved Wi-Fi");
        else {
            generation = lease;
            sent = true;
            deadline = vpn_uptime_ms() + REPLY_MS;
        }
        return;
    }
    int64_t value = vpn_time_read();
    int64_t now = vpn_uptime_ms();
    if (generation != io->generation() || atomic_load(&session->admission) == UINT_MAX)
        end_query(DT_FAILED, "Wi-Fi changed");
    else if (now >= deadline || value < 0)
        end_query(DT_FAILED, "No valid time reply");
    else if (value > 0) {
        sample_ms = value;
        received_ms = now;
        end_query(DT_REVIEW, NULL);
        tick_suggestion();
    }
}

static void stop(desk_vpn_state_t next, const char *notice)
{
    atomic_store(&pending, IDLE);
    withdraw();
    if (next == DV_REAUTH && status.ticket) vpn_invalidate(session, status.ticket);
    io->detach("VPN disconnected");
    vpn_status_t result = vpn_logout(session, session->epoch);
    after_stop = next;
    if (result == VPN_DRAINING || result == VPN_BLOCKED) {
        status.state = DV_DRAIN;
        status.notice = notice;
        return;
    }
    release();
    status = (desk_vpn_status_t){.state = result == VPN_STORAGE ? DV_STORAGE : next,
                                .notice = result == VPN_STORAGE ? "Storage uncertain" : notice};
}

vpn_status_t vpn_control_lock(void)
{
    if (status.clock != DT_IDLE) end_query(DT_IDLE, NULL);
    atomic_store(&pending, IDLE);
    withdraw();
    io->detach(NULL);
    vpn_status_t rc = vpn_lock(session);
    if (rc != VPN_DRAINING) release();
    status = (desk_vpn_status_t){0};
    return rc;
}

static void action(desk_vpn_action_t act, int64_t utc)
{
    if (status.state == DV_DRAIN) return;
    if (act == DV_CANCEL || act == DV_DISCONNECT) {
        if (status.clock != DT_IDLE) end_query(DT_IDLE, NULL);
        else if (radio) stop(DV_OFF, act == DV_CANCEL ? "Cancelled" : "Disconnected");
        return;
    }
    if (radio || !session->vault || atomic_load(&session->admission) == UINT_MAX) return;
    if (!session->uncertain && act == DV_FETCH_TIME && (status.clock == DT_IDLE || status.clock == DT_FAILED)) {
        status.clock = DT_FETCHING;
        status.notice = NULL;
        deadline = vpn_uptime_ms() + LEASE_MS;
        if (!query_active()) return;
        radio = io->acquire();
        if (query_active() && !radio) end_query(DT_FAILED, "Check saved Wi-Fi");
        return;
    }
    if (act == DV_CONFIRM_TIME && status.clock == DT_REVIEW && tick_suggestion()) {
        int64_t suggested = status.suggestion;
        end_query(DT_IDLE, NULL);
        status.notice = vpn_confirm_time(session, session->epoch, suggested) ? "UTC confirmed" : "Check UTC";
        return;
    }
    if (status.clock != DT_IDLE) return;
    if (act == DV_FORGET) {
        bool ok = vpn_forget(session, session->epoch) == VPN_FORGOTTEN;
        status = (desk_vpn_status_t){.state = ok ? DV_OFF : DV_STORAGE,
                                     .notice = ok ? "Forgot locally" : "Storage uncertain"};
        return;
    }
    if (session->uncertain) return;
    if (act == DV_SET_TIME) {
        status.notice = vpn_confirm_time(session, session->epoch, utc) ? "UTC confirmed" : "Check UTC";
        return;
    }
    if ((act != DV_ENROLL && act != DV_RESUME) || !vpn_clock_ready()) return;
    enroll = act == DV_ENROLL;
    status = (desk_vpn_status_t){.state = DV_WIFI};
    deadline = vpn_uptime_ms() + ATTEMPT_MS;
    atomic_store(&started_ms, (unsigned)(deadline - ATTEMPT_MS));
    retry_until = 0;
    // Back may already have arrived while the command was still queued.
    if (atomic_load(&pending) == WAITING) radio = io->acquire();
    if (atomic_load(&pending) != WAITING) stop(DV_OFF, "Cancelled");
    else if (!radio) stop(DV_OFF, "Check saved Wi-Fi");
}

static void start(void)
{
    generation = io->generation();
    desk_net_t net = io->ready();
    // Resume consumes the saved identity. Check the lease result and all
    // asynchronous vetoes before crossing that storage boundary.
    if (atomic_load(&pending) != WAITING || atomic_load(&session->admission) == UINT_MAX) {
        stop(DV_OFF, "Cancelled");
        return;
    }
    if (vpn_uptime_ms() >= deadline - ATTEMPT_MS + LEASE_MS || !vpn_clock_ready()) {
        stop(DV_OFF, "Connection timed out");
        return;
    }
    if (net == DESK_WAIT) return;
    if (net != DESK_LOCAL || generation != io->generation()) {
        stop(DV_OFF, "Wi-Fi not ready");
        return;
    }
    vpn_status_t rc = vpn_begin(session, session->epoch, enroll ? VPN_ENROLL : VPN_RESUME, &status.ticket);
    if (rc != VPN_PENDING) {
        if (rc == VPN_MISSING) stop(DV_REAUTH, "No saved login");
        else if (rc == VPN_EXISTS) stop(DV_OFF, "Connect or forget first");
        else if (rc == VPN_STORAGE) stop(DV_STORAGE, "Storage uncertain");
        else stop(DV_OFF, "Cannot open VPN");
        return;
    }
    if (atomic_load(&pending) != WAITING || atomic_load(&session->admission) == UINT_MAX ||
        generation != io->generation() || !vpn_live_start(session, status.ticket, enroll)) {
        stop(DV_OFF, "VPN did not start");
        return;
    }
    status.state = DV_CONNECTING;
}

static void update(const vpn_live_state_t *event, int64_t now)
{
    if (event->denied || !atomic_load(&session->eligible)) {
        stop(DV_REAUTH, "Approval required");
        return;
    }
    if (*event->url) {
        if (!enroll || session->authorized || event->approved || !event->challenge ||
            !memchr(event->url, 0, sizeof event->url)) {
            stop(DV_REAUTH, "New login required");
            return;
        }
        publish(event->url, event->challenge);
        status.state = DV_LOGIN;
        return;
    }
    if (event->approved && !session->authorized) {
        // Linearize Back/Home against acceptance, even when the worker was
        // inside a radio operation when the button was pressed.
        unsigned expected = WAITING;
        if ((enroll && (!status.qr_id || event->challenge != status.qr_id ||
                        atomic_load(&displayed) != status.qr_id)) ||
            now >= deadline || !atomic_compare_exchange_strong(&pending, &expected, IDLE) ||
            vpn_result(session, status.ticket, VPN_APPROVE) != VPN_AUTHORIZED) {
            stop(DV_REAUTH, "Login not accepted");
            return;
        }
    }
    withdraw();
    if (session->authorized && event->connected && !event->reconnecting) {
        status.state = DV_CONNECTED;
        retry_until = 0;
    } else if (event->reconnecting || retry_until || session->authorized) {
        if (!retry_until) {
            retry_until = now + RECONNECT_MS;
            io->detach("VPN reconnecting");
        }
        status.state = session->authorized ? DV_RECONNECTING : DV_CONNECTING;
    } else status.state = DV_CONNECTING;
}

static bool current_attempt(int64_t now)
{
    const char *reason = NULL;
    if (atomic_load(&pending) == CANCELLED) reason = "Cancelled";
    else if (!vpn_clock_ready()) reason = "Confirm UTC again";
    else if ((!session->authorized && now >= deadline) || (retry_until && now >= retry_until))
        reason = "Connection timed out";
    else if (status.state != DV_WIFI && generation != io->generation()) reason = "Wi-Fi changed";
    if (reason) stop(DV_OFF, reason);
    return !reason;
}

void vpn_control_poll(void)
{
    if (status.state == DV_DRAIN) { stop(after_stop, status.notice); return; }
    if (status.clock != DT_IDLE) { poll_time(); return; }
    if (!radio || !current_attempt(vpn_uptime_ms())) return;
    if (status.state == DV_WIFI) { start(); return; }
    vpn_live_state_t event = {0};
    if (!vpn_live_read(session, status.ticket, &event)) stop(DV_REAUTH, "Check authorization");
    else {
        int64_t now = vpn_uptime_ms();
        if (current_attempt(now)) update(&event, now);
    }
    remote_clear(&event, sizeof event);
}

static bool peer(uint32_t ip, desk_vpn_peer_t *out)
{
    *out = (desk_vpn_peer_t){.ticket = status.ticket, .ip = ip};
    return status.state == DV_CONNECTED && generation == io->generation() &&
           vpn_allowed(session, status.ticket) && vpn_live_peer(session, status.ticket, ip, out->key);
}

// vpn_route_step can detach session->route on failure. Keep the owning
// reference until the desk releases its streams, including failed handoffs.
static vpn_route_t *route;
static bool open_route(const desk_vpn_peer_t *target, unsigned slot, const app_vault_host_t *host)
{
    desk_vpn_peer_t current_peer;
    if (!peer(target->ip, &current_peer) || current_peer.ticket != target->ticket ||
        memcmp(current_peer.key, target->key, sizeof target->key)) return false;
    vpn_permit_t permit = {.ticket = target->ticket, .slot = slot, .peer = target->ip, .port = host->port};
    memcpy(permit.node_key, target->key, sizeof permit.node_key);
    memcpy(permit.pin, host->pin, sizeof permit.pin);
    if (route) return false;
    route = vpn_route_begin(session, &permit);
    return route != NULL;
}

static app_ssh_result_t step(app_ssh_client_t **ssh)
{
    *ssh = NULL;
    if (!route || status.state != DV_CONNECTED || generation != io->generation()) return APP_SSH_DENIED;
    return vpn_route_step(route, ssh);
}
static void close_route(void)
{
    vpn_route_close(route);
    route = NULL;
}

const desk_vpn_port_t *vpn_control_attach(vpn_session_t *owner, const vpn_io_t *platform)
{
    static const desk_vpn_port_t port = {snapshot, action, peer, open_route, step, close_route};
    session = owner;
    io = platform;
    status = (desk_vpn_status_t){.state = owner->uncertain ? DV_STORAGE : DV_OFF};
    return &port;
}
