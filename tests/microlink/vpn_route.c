// SPDX-License-Identifier: Apache-2.0
#include "vpn_route.h"
#include "vpn_clock.h"
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "vpn_live.h"
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

struct vpn_route {
    vpn_session_t *owner;
    vpn_permit_t permit;
    uint32_t source;
    uint64_t version;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    uint64_t binding;
#endif
    vpn_request_t *request;
    int fd;
    int64_t deadline;
    app_ssh_client_t *ssh;
    bool ready, waiting, lost;
};

static bool overlay(uint32_t ip)
{
    return ip > 0x64400000 && ip < 0x647fffff && ip != 0x64646464; // exclude Quad100
}

static bool admitted(const vpn_route_t *r)
{
    const vpn_session_t *s = r->owner;
    if (!s || s->route != r || r->lost || !vpn_allowed(s, r->permit.ticket) ||
        app_vault_slot_version(s->vault, r->permit.slot) != r->version) return false;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    return vpn_live_binding(r->owner, r->permit.ticket, r->source, r->permit.peer, r->permit.node_key) == r->binding;
#else
    return true;
#endif
}

static app_ssh_result_t readiness(vpn_route_t *r)
{
    if (!admitted(r)) return APP_SSH_DENIED;
    vpn_session_t *s = r->owner;
    const vpn_network_t *net = s->driver->network;
    bool carrier;
    if (net->source(s->client, &carrier) != r->source) return APP_SSH_DENIED;
    bool up = carrier && net->peer_up(s->client, r->permit.peer);
    // The tcpip query can block while another task closes admission.
    if (!admitted(r)) return APP_SSH_DENIED;
    if (!r->ready && vpn_uptime_ms() >= r->deadline) return APP_SSH_TIMEOUT;
    if (r->request) {
        unsigned reply = atomic_load(&r->request->reply);
        if (reply == r->request->next) return APP_SSH_AGAIN;
        if (reply != (r->request->next | VPN_ACCEPTED)) return APP_SSH_DENIED;
        r->request = NULL;
    }
    if (!up) return r->waiting ? APP_SSH_AGAIN : APP_SSH_DENIED;
    r->waiting = false;
    return APP_SSH_READY;
}

static bool connected(void *ctx)
{
    vpn_route_t *r = ctx;
    if (readiness(r) != APP_SSH_READY) r->lost = true;
    return !r->lost;
}

static bool matches(const vpn_permit_t *p, const app_vault_host_t *host)
{
    struct in_addr ip;
    return host->port == p->port && inet_pton(AF_INET, host->address, &ip) == 1 &&
           ntohl(ip.s_addr) == p->peer && !memcmp(host->pin, p->pin, sizeof p->pin);
}

struct approval { const vpn_permit_t *permit; bool matched; };
static void check_host(void *ctx, const app_vault_host_t *host, const char *key)
{
    (void)key;
    struct approval *a = ctx;
    a->matched = matches(a->permit, host);
}

vpn_route_t *vpn_route_begin(vpn_session_t *s, const vpn_permit_t *p)
{
    static const uint8_t empty[32];
    if (!p || !overlay(p->peer) || !p->port || !memcmp(p->pin, empty, sizeof empty) ||
        s->route || !vpn_allowed(s, p->ticket) || !s->driver->network) return NULL;
    struct approval approval = {.permit = p};
    if (app_vault_read(s->vault, p->slot, check_host, &approval) != APP_VAULT_OK || !approval.matched) return NULL;
    const vpn_network_t *net = s->driver->network;
    bool carrier;
    uint32_t src = net->source(s->client, &carrier);
    if (!overlay(src) || src == p->peer) return NULL;
    bool up = net->peer_up(s->client, p->peer);
    if (!vpn_allowed(s, p->ticket)) return NULL;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    uint64_t binding = vpn_live_binding(s, p->ticket, src, p->peer, p->node_key);
    if (!binding) return NULL;
#endif
    vpn_route_t *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    *r = (vpn_route_t){.owner = s, .permit = *p, .source = src, .fd = -1,
                       .deadline = vpn_uptime_ms() + 10000, .waiting = !up || !carrier,
                       .version = app_vault_slot_version(s->vault, p->slot)};
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    r->binding = binding;
#endif
    if (!up) r->request = net->request(s->client, p->peer);
    if (!up && !r->request) {
        free(r);
        return NULL;
    }
    s->route = r;
    return r;
}

void vpn_route_stop(vpn_session_t *s)
{
    vpn_route_t *r = s->route;
    if (!r) return;
    s->route = NULL;
    r->owner = NULL;
    if (r->request) vpn_request_cancel(r->request);
    if (r->fd >= 0) close(r->fd);
    if (r->ssh) app_ssh_abort(r->ssh);
}

void vpn_route_close(vpn_route_t *r)
{
    if (!r) return;
    if (r->owner) vpn_route_stop(r->owner);
    app_ssh_free(r->ssh);
    free(r);
}

static void import(void *ctx, const app_vault_host_t *host, const char *key)
{
    vpn_route_t *r = ctx;
    if (!matches(&r->permit, host) || !connected(r)) return;
    r->ssh = app_ssh_start_fd(r->fd, host->address, host->port, host->user, host->pin, key, 10000, connected, r);
    if (r->ssh) r->fd = -1; // only the SSH client owns it now
}

static app_ssh_result_t advance(vpn_route_t *r)
{
    app_ssh_result_t state = readiness(r);
    if (state != APP_SSH_READY) return state;
    if (r->ssh) return app_ssh_connect_step(r->ssh);
    vpn_session_t *s = r->owner;
    const vpn_network_t *net = s->driver->network;
    if (r->fd < 0) {
        int fd = r->fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0 || fd >= FD_SETSIZE || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
            !net->bind_device(fd) || !net->bind_source(fd, r->source)) return APP_SSH_ERROR;
        if (!connected(r)) return APP_SSH_DENIED;
        if (net->dial(fd, r->permit.peer, r->permit.port) != 0 && errno != EINPROGRESS) return APP_SSH_ERROR;
        return APP_SSH_AGAIN;
    }
    fd_set set;
    FD_ZERO(&set);
    FD_SET(r->fd, &set);
    struct timeval wait = {0};
    int rc = select(r->fd + 1, NULL, &set, NULL, &wait);
    if (!rc) return APP_SSH_AGAIN;
    int error = 0;
    socklen_t size = sizeof error;
    if (rc < 0 || getsockopt(r->fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) return APP_SSH_ERROR;
    // Re-read at handoff. A removed or re-pinned host must not inherit a pending dial.
    if (app_vault_read(s->vault, r->permit.slot, import, r) != APP_VAULT_OK || !r->ssh) return APP_SSH_DENIED;
    return APP_SSH_AGAIN;
}

app_ssh_result_t vpn_route_step(vpn_route_t *r, app_ssh_client_t **ready)
{
    *ready = NULL;
    app_ssh_result_t result = advance(r);
    if (result == APP_SSH_READY) {
        r->ready = true;
        *ready = r->ssh;
    } else if (result != APP_SSH_AGAIN && r->owner) {
        vpn_route_stop(r->owner);
    }
    return result;
}
