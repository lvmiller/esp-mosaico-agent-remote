// SPDX-License-Identifier: Apache-2.0
#include "vpn_live_private.h"
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "vpn_clock.h"
#include <arpa/inet.h>
#include <limits.h>
#include <strings.h>
#include <sys/socket.h>

#ifdef ESP_PLATFORM
#include "microlink_internal.h"
#define PEER_CAPACITY ML_MAX_PEERS
static portMUX_TYPE gate_lock = portMUX_INITIALIZER_UNLOCKED;
static void lock(void) { taskENTER_CRITICAL(&gate_lock); }
static void unlock(void) { taskEXIT_CRITICAL(&gate_lock); }
#else
#define PEER_CAPACITY 16
static atomic_flag gate_lock = ATOMIC_FLAG_INIT;
static void lock(void) { while (atomic_flag_test_and_set(&gate_lock)) {} }
static void unlock(void) { atomic_flag_clear(&gate_lock); }
#endif

#define MAP_LIFETIME_MS 120000

typedef struct {
    uint64_t id, binding;
    int64_t expiry;
    uint32_t ip;
    uint8_t key[32];
    bool online, expired;
} peer_t;

typedef struct {
    size_t count;
    uint32_t self_ip;
    peer_t peers[PEER_CAPACITY];
} snapshot_t;

// One client at a time. Only its coordinator assembles snapshots; the owner
// copies a result under the same lock that publishes the finished snapshot.
static struct {
    vpn_session_t *owner;
    unsigned ticket, active, challenge;
    uint64_t serial;
    bool enroll, issued, approved, registered, ready, reconnecting, denied, complete;
    int64_t activity, expiry;
    char url[256];
    snapshot_t map[2];
} gate;

static bool current(const void *owner, unsigned ticket)
{
    return ticket && gate.owner == owner && gate.ticket == ticket;
}

static bool permitted(const vpn_session_t *s, unsigned ticket)
{
    unsigned admission = atomic_load(&s->admission);
    return (admission == 0 || admission == ticket) && atomic_load(&s->eligible) == ticket;
}

static bool fresh(int64_t now)
{
    return gate.complete && now >= gate.activity && now - gate.activity < MAP_LIFETIME_MS;
}

static void deny_locked(void)
{
    vpn_invalidate(gate.owner, gate.ticket);
    gate.denied = true;
    gate.ready = gate.registered = gate.complete = false;
    vpn_live_erase(gate.url, sizeof gate.url);
}

bool vpn_live_prepare(vpn_session_t *s, unsigned ticket, bool enroll)
{
    if (!ticket || !s->client || s->draining || ticket != s->generation ||
        !vpn_clock_ready() || !permitted(s, ticket)) return false;
    lock();
    if (current(s, ticket)) {
        unlock();
        return false;
    }
    gate.owner = s;
    gate.ticket = ticket;
    gate.active = 0;
    gate.enroll = enroll;
    gate.issued = gate.approved = gate.registered = gate.ready = false;
    gate.reconnecting = gate.denied = gate.complete = false;
    gate.expiry = 0;
    vpn_live_erase(gate.url, sizeof gate.url);
    unlock();
    return true;
}

bool vpn_login_url(const char *url)
{
    static const char origin[] = "https://login.tailscale.com/a/";
    if (!url || strncmp(url, origin, sizeof origin - 1)) return false;
    size_t i = sizeof origin - 1;
    if (!url[i]) return false;
    for (; i < sizeof gate.url; ++i) {
        unsigned char c = url[i];
        if (!c) return true;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    }
    return false;
}

// Reject duplicate security-bearing fields, not just a malformed first value.
static const cJSON *field(const cJSON *obj, const char *name, bool *valid)
{
    const cJSON *found = NULL, *item;
    cJSON_ArrayForEach(item, obj) {
        if (item->string && !strcasecmp(item->string, name)) {
            if (found || strcmp(item->string, name)) *valid = false;
            found = item;
        }
    }
    return found;
}

static int digits(const char *s, unsigned count)
{
    int n = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        n = n * 10 + s[i] - '0';
    }
    return n;
}

static bool leap(int y) { return !(y % 4) && (y % 100 || !(y % 400)); }

static bool parse_expiry(const cJSON *value, int64_t *out)
{
    if (!cJSON_IsString(value)) return false;
    const char *s = value->valuestring;
    if (strlen(s) < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':') return false;
    const char *end = s + 19;
    if (*end == '.') {
        unsigned n = 0;
        for (++end; *end >= '0' && *end <= '9'; ++end) ++n;
        if (!n || n > 9) return false;
    }
    if (strcmp(end, "Z")) return false;
    int y = digits(s, 4), m = digits(s + 5, 2), d = digits(s + 8, 2);
    int h = digits(s + 11, 2), min = digits(s + 14, 2), sec = digits(s + 17, 2);
    if (!strcmp(s, "0001-01-01T00:00:00Z")) { *out = 0; return true; }
    static const int month[] = {0,31,28,31,30,31,30,31,31,30,31,30,31};
    if (y < 1970 || m < 1 || m > 12 || d < 1 || d > month[m] + (m == 2 && leap(y)) ||
        h < 0 || h > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) return false;
    // Year is bounded by four digits. Round fractional expiry down (fail closed).
    int64_t days = d - 1;
    for (int yr = 1970; yr < y; ++yr) days += 365 + leap(yr);
    for (int i = 1; i < m; ++i) days += month[i] + (i == 2 && leap(y));
    *out = days * 86400 + h * 3600 + min * 60 + sec;
    if (!*out) *out = -1; // distinguish expired Unix epoch from Go's zero time
    return true;
}

static bool expiry_fields(const cJSON *node, int64_t *expiry, bool *expired)
{
    bool ok = cJSON_IsObject(node);
    const cJSON *flag = field(node, "Expired", &ok);
    const cJSON *time = field(node, "KeyExpiry", &ok);
    if (flag && !cJSON_IsBool(flag)) ok = false;
    if (time && !parse_expiry(time, expiry)) ok = false;
    if (flag) *expired = cJSON_IsTrue(flag);
    return ok;
}

vpn_control_reg_t vpn_live_register(void *owner, unsigned ticket, const char *body, size_t len, char url[256])
{
    cJSON *json = vpn_control_json(body, len);
    bool valid = json != NULL, expired = false;
    const cJSON *error = field(json, "Error", &valid);
    const cJSON *authorized = field(json, "MachineAuthorized", &valid);
    const cJSON *login = field(json, "AuthURL", &valid);
    const cJSON *key_expired = field(json, "NodeKeyExpired", &valid);
    const cJSON *node = field(json, "Node", &valid);
    int64_t expiry = 0;
    if (node && !expiry_fields(node, &expiry, &expired)) valid = false;
    if ((error && (!cJSON_IsString(error) || error->valuestring[0])) ||
        (authorized && !cJSON_IsBool(authorized)) ||
        (key_expired && !cJSON_IsFalse(key_expired)) || expired ||
        (expiry && expiry <= vpn_wall_utc()) || (login && !cJSON_IsString(login))) valid = false;
    const char *link = cJSON_IsString(login) && login->valuestring[0] ? login->valuestring : NULL;
    if (link && !vpn_login_url(link)) valid = false;

    vpn_control_reg_t result = VPN_CONTROL_DENIED;
    vpn_live_erase(url, sizeof gate.url);
    lock();
    if (current(owner, ticket) && !gate.denied) {
        if (valid && link && gate.enroll && !gate.approved && !cJSON_IsTrue(authorized)) {
            if (permitted(owner, ticket) && gate.challenge != UINT_MAX) {
                result = strcmp(gate.url, link) ? VPN_CONTROL_LOGIN : VPN_CONTROL_PENDING;
                if (result == VPN_CONTROL_LOGIN) ++gate.challenge;
                vpn_live_erase(gate.url, sizeof gate.url);
                memcpy(gate.url, link, strlen(link) + 1);
                memcpy(url, gate.url, strlen(link) + 1);
                gate.issued = true;
            }
        } else if (valid && !link && cJSON_IsTrue(authorized) && (!gate.enroll || gate.issued)) {
            gate.approved = gate.registered = true;
            if (expiry) gate.expiry = expiry;
            vpn_live_erase(gate.url, sizeof gate.url);
            result = VPN_CONTROL_APPROVED;
        } else if (valid && !link && cJSON_IsFalse(authorized) && gate.issued && !gate.approved) {
            memcpy(url, gate.url, strlen(gate.url) + 1);
            result = VPN_CONTROL_PENDING;
        }
        if (result == VPN_CONTROL_DENIED) deny_locked();
    }
    unlock();

    // Also erase copies made by the JSON parser, including duplicate URL fields.
    cJSON *item;
    cJSON_ArrayForEach(item, json) {
        if (cJSON_IsString(item)) vpn_live_erase(item->valuestring, strlen(item->valuestring));
    }
    cJSON_Delete(json);
    return result;
}

// END_STREAM can accompany a final complete map. Retire the route immediately,
// but keep registration valid for the coordinator to drain terminal messages.
void vpn_live_control_closing(void *owner, unsigned ticket)
{
    lock();
    if (current(owner, ticket)) gate.ready = false;
    unlock();
}

void vpn_live_control_lost(void *owner, unsigned ticket)
{
    lock();
    if (current(owner, ticket)) {
        gate.ready = gate.registered = gate.complete = false;
        gate.reconnecting = gate.approved;
    }
    unlock();
}

void vpn_live_control_ready(void *owner, unsigned ticket)
{
    int64_t now = vpn_uptime_ms();
    lock();
    if (current(owner, ticket) && gate.registered && fresh(now)) {
        gate.ready = true;
        gate.reconnecting = false;
    }
    unlock();
}

static bool control_tick(void *owner, unsigned ticket)
{
    int64_t utc = vpn_wall_utc();
    lock();
    bool ok = current(owner, ticket) && !gate.denied;
    if (ok && gate.expiry && utc >= gate.expiry) {
        deny_locked();
        ok = false;
    }
    unlock();
    return ok;
}

static int hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_key(const cJSON *item, uint8_t key[32])
{
    if (!cJSON_IsString(item) || strncmp(item->valuestring, "nodekey:", 8)) return false;
    const char *s = item->valuestring + 8;
    if (strlen(s) != 64) return false;
    unsigned nz = 0;
    for (unsigned i = 0; i < 32; ++i) {
        int hi = hex(s[2 * i]), lo = hex(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        key[i] = (uint8_t)(hi * 16 + lo);
        nz |= key[i];
    }
    return nz != 0;
}

static bool addresses(const cJSON *array, uint32_t *ip)
{
    if (!cJSON_IsArray(array)) return false;
    const cJSON *addr;
    *ip = 0;
    cJSON_ArrayForEach(addr, array) {
        if (!cJSON_IsString(addr)) return false;
        const char *text = addr->valuestring;
        size_t n = strcspn(text, "/");
        char name[INET6_ADDRSTRLEN];
        if (n >= sizeof name) return false;
        memcpy(name, text, n);
        name[n] = '\0';
        if (strchr(name, ':')) {
            struct in6_addr addr6;
            if (strcmp(text + n, "/128") || inet_pton(AF_INET6, name, &addr6) != 1) return false;
            continue;
        }
        struct in_addr addr4;
        if (*ip || strcmp(text + n, "/32") || inet_pton(AF_INET, name, &addr4) != 1) return false;
        *ip = ntohl(addr4.s_addr);
        if (*ip <= 0x64400000 || *ip >= 0x647fffff || *ip == 0x64646464) return false;
    }
    return true;
}

static uint64_t node_id(const cJSON *item)
{
    if (!cJSON_IsNumber(item) || !(item->valuedouble > 0 && item->valuedouble < 9007199254740992.0)) return 0;
    uint64_t id = (uint64_t)item->valuedouble;
    return (double)id == item->valuedouble ? id : 0;
}

static size_t find_id(const snapshot_t *snap, uint64_t id)
{
    size_t i = 0;
    while (i < snap->count && snap->peers[i].id != id) ++i;
    return i;
}

static const peer_t *unique_peer(const snapshot_t *snap, uint32_t ip)
{
    const peer_t *found = NULL;
    if (!ip || snap->self_ip == ip) return NULL;
    for (size_t i = 0; i < snap->count; ++i) {
        if (snap->peers[i].ip == ip) {
            if (found) return NULL;
            found = &snap->peers[i];
        }
    }
    // WireGuard indexes peers by public key. Reject aliasing by key as well as IP.
    if (found) for (size_t i = 0; i < snap->count; ++i) {
        const peer_t *p = &snap->peers[i];
        if (p != found && !memcmp(p->key, found->key, sizeof p->key)) return NULL;
    }
    return found;
}

static bool apply_records(snapshot_t *snap, const cJSON *records, bool full, bool patch)
{
    if (!records) return true;
    if (!cJSON_IsArray(records)) return false;
    uint64_t touched = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, records) {
        bool ok = cJSON_IsObject(item);
        uint64_t id = node_id(field(item, patch ? "NodeID" : "ID", &ok));
        const cJSON *key = field(item, "Key", &ok);
        const cJSON *ips = field(item, "Addresses", &ok);
        const cJSON *online = field(item, "Online", &ok);
        if (!ok || !id || (online && !cJSON_IsBool(online))) return false;
        size_t at = find_id(snap, id);
        if (at == snap->count) {
            if (patch || at == PEER_CAPACITY) return false;
            ++snap->count;
        } else if (full) return false;
        uint64_t bit = UINT64_C(1) << at;
        if (touched & bit) return false;
        touched |= bit;
        peer_t *p = &snap->peers[at];
        if (!patch) *p = (peer_t){.id = id};
        if ((!patch || key) && !parse_key(key, p->key)) return false;
        if ((!patch || ips) && !addresses(ips, &p->ip)) return false;
        if (online) p->online = cJSON_IsTrue(online);
        if (!expiry_fields(item, &p->expiry, &p->expired)) return false;
    }
    return true;
}

static bool apply_removals(snapshot_t *snap, const cJSON *removed)
{
    if (!removed) return true;
    if (!cJSON_IsArray(removed)) return false;
    const cJSON *item;
    cJSON_ArrayForEach(item, removed) {
        uint64_t id = node_id(item);
        if (!id) return false;
        size_t at = find_id(snap, id);
        if (at == snap->count) return false;
        snap->peers[at] = snap->peers[--snap->count];
    }
    return true;
}

static bool apply_online(snapshot_t *snap, const cJSON *online)
{
    if (!online) return true;
    if (!cJSON_IsObject(online)) return false;
    uint64_t touched = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, online) {
        uint64_t id = 0;
        for (const char *p = item->string; p && *p; ++p) {
            if (*p < '0' || *p > '9' || id > (UINT64_MAX - 9) / 10) return false;
            id = id * 10 + (*p - '0');
        }
        size_t at = find_id(snap, id);
        if (at == snap->count || !cJSON_IsBool(item)) return false;
        uint64_t bit = UINT64_C(1) << at;
        if (touched & bit) return false;
        touched |= bit;
        snap->peers[at].online = cJSON_IsTrue(item);
    }
    return true;
}

static bool control_map(void *owner, unsigned ticket, const cJSON *json, bool initial)
{
    int64_t now = vpn_uptime_ms(), utc = vpn_wall_utc();
    lock();
    bool registered = current(owner, ticket) && gate.registered;
    bool baseline = fresh(now);
    unsigned active = gate.active;
    int64_t expiry = gate.expiry;
    unlock();
    if (!registered) return false;

    bool ok = cJSON_IsObject(json), expired = false;
    const cJSON *node = field(json, "Node", &ok);
    const cJSON *full = field(json, "Peers", &ok);
    const cJSON *changed = field(json, "PeersChanged", &ok);
    const cJSON *patch = field(json, "PeersChangedPatch", &ok);
    const cJSON *removed = field(json, "PeersRemoved", &ok);
    const cJSON *online = field(json, "OnlineChange", &ok);
    const cJSON *keepalive = field(json, "KeepAlive", &ok);
    const cJSON *error = field(json, "Error", &ok);
    const cJSON *expired_key = field(json, "NodeKeyExpired", &ok);
    const cJSON *authorized = field(json, "MachineAuthorized", &ok);
    if (node) {
        if (!expiry_fields(node, &expiry, &expired)) ok = false;
        const cJSON *auth = field(node, "MachineAuthorized", &ok);
        if (auth && !cJSON_IsTrue(auth)) expired = true;
    }
    if (expired || (expiry && utc >= expiry) || (authorized && !cJSON_IsTrue(authorized)) ||
        (expired_key && !cJSON_IsFalse(expired_key)) || (error && (!cJSON_IsString(error) || error->valuestring[0]))) {
        lock();
        if (current(owner, ticket)) deny_locked();
        unlock();
        return false;
    }

    bool delta = changed || patch || removed || online;
    // Go omits an empty Peers list on the initial netmap. Only accept that
    // form with a self Node on the first response to our non-omitting request.
    bool complete = full || (initial && node && !delta);
    if (!ok || (keepalive && !cJSON_IsBool(keepalive)) || (complete && delta) ||
        (initial && (!complete || !node)) || (!initial && !complete && !baseline)) goto missed;
    if (!complete && !delta && !node) {
        if (cJSON_IsTrue(keepalive)) {
            lock();
            if (current(owner, ticket) && gate.registered && gate.complete) gate.activity = now;
            unlock();
        }
        return true;
    }

    snapshot_t *next = &gate.map[active ^ 1];
    const snapshot_t *previous = &gate.map[active];
    if (complete) {
        next->count = 0;
        next->self_ip = baseline ? previous->self_ip : 0;
    } else {
        next->count = previous->count;
        next->self_ip = previous->self_ip;
        memcpy(next->peers, previous->peers, next->count * sizeof *next->peers);
    }
    if (node) {
        const cJSON *ips = field(node, "Addresses", &ok);
        if (!ok || (ips && !addresses(ips, &next->self_ip)) || (initial && !next->self_ip)) goto missed;
    }
    if (!apply_removals(next, removed) || !apply_records(next, full, true, false) ||
        !apply_records(next, changed, false, false) || !apply_records(next, patch, false, true) ||
        !apply_online(next, online)) goto missed;

    // Preserve only a continuously unambiguous binding. A key or online
    // transition away and back must not revive an already-open SSH stream.
    for (size_t i = 0; i < next->count; ++i) {
        peer_t *p = &next->peers[i];
        const peer_t *old = NULL;
        if (baseline && !initial && previous->self_ip == next->self_ip) old = unique_peer(previous, p->ip);
        if (old && unique_peer(next, p->ip) == p && old->id == p->id && old->online && p->online &&
            !old->expired && !p->expired && (!old->expiry || utc < old->expiry) &&
            !memcmp(old->key, p->key, sizeof p->key)) p->binding = old->binding;
        else p->binding = ++gate.serial;
    }
    lock();
    if (current(owner, ticket) && gate.registered) {
        gate.activity = now;
        gate.expiry = expiry;
        gate.active = active ^ 1;
        gate.complete = true;
        unlock();
        return true;
    }
    unlock();
    return false;

missed:
    lock();
    if (current(owner, ticket)) gate.complete = false;
    unlock();
    return false;
}

bool vpn_live_current_code(unsigned id)
{
    lock();
    bool current_code = id == gate.challenge && gate.url[0];
    unlock();
    return current_code;
}

bool vpn_live_read(vpn_session_t *s, unsigned ticket, vpn_live_state_t *out)
{
    memset(out, 0, sizeof *out);
    if (!s->client || ticket != s->generation || !vpn_clock_ready()) return false;
    control_tick(s, ticket);
#ifdef ESP_PLATFORM
    microlink_t *ml = s->client;
    EventBits_t bits = xEventGroupGetBits(ml->events);
    bool transport = (bits & (ML_EVT_WG_READY | ML_EVT_COORD_REGISTERED | ML_EVT_SHUTDOWN_REQUEST)) ==
                            (ML_EVT_WG_READY | ML_EVT_COORD_REGISTERED);
#else
    const bool transport = true;
#endif
    lock();
    int64_t now = vpn_uptime_ms();
    bool ok = current(s, ticket) && !gate.denied && permitted(s, ticket);
    if (ok) {
        out->approved = gate.approved;
        out->challenge = gate.challenge;
        out->connected = transport && gate.ready && fresh(now);
        out->reconnecting = gate.reconnecting || (gate.ready && !fresh(now));
        if (!gate.approved) memcpy(out->url, gate.url, strlen(gate.url) + 1);
    } else if (current(s, ticket)) {
        out->denied = gate.denied;
    }
    unlock();
    return ok;
}

static uint64_t lookup(vpn_session_t *s, unsigned ticket, uint32_t source, uint32_t ip, uint8_t key[32])
{
    memset(key, 0, 32);
    if (!s->client || !vpn_allowed(s, ticket) || !control_tick(s, ticket)) return 0;
    int64_t utc = vpn_wall_utc();
    lock();
    // Sample under the publication lock so a just-published activity time
    // cannot spuriously appear to be in the future.
    const peer_t *peer = current(s, ticket) && gate.ready && !gate.denied && fresh(vpn_uptime_ms()) ?
        unique_peer(&gate.map[gate.active], ip) : NULL;
    uint64_t binding = 0;
    if (peer && (!source || gate.map[gate.active].self_ip == source) &&
        peer->online && !peer->expired && (!peer->expiry || utc < peer->expiry)) {
        memcpy(key, peer->key, sizeof peer->key);
        binding = peer->binding;
    }
    unlock();
    if (binding && !vpn_allowed(s, ticket)) {
        memset(key, 0, 32);
        return 0;
    }
    return binding;
}

bool vpn_live_peer(vpn_session_t *s, unsigned ticket, uint32_t ip, uint8_t key[32])
{
    return lookup(s, ticket, 0, ip, key) != 0;
}

bool vpn_live_match(vpn_session_t *s, unsigned ticket, uint32_t ip, const uint8_t key[32])
{
    uint8_t actual[32];
    return lookup(s, ticket, 0, ip, actual) && !memcmp(key, actual, sizeof actual);
}

uint64_t vpn_live_binding(vpn_session_t *s, unsigned ticket, uint32_t source, uint32_t ip, const uint8_t key[32])
{
    if (!source) return 0;
    uint8_t actual[32];
    uint64_t id = lookup(s, ticket, source, ip, actual);
    if (!id || memcmp(key, actual, sizeof actual)) return 0;
#ifdef ESP_PLATFORM
    if (!vpn_live_wg_match(s->client, ip, key)) return 0;
#endif
    return vpn_allowed(s, ticket) ? id : 0;
}

#ifdef ESP_PLATFORM
static void control_end(void *owner, unsigned ticket)
{
    if (vpn_clock_ready()) control_tick(owner, ticket);
    lock();
    if (current(owner, ticket)) vpn_live_erase(gate.url, sizeof gate.url);
    unlock();
}

bool vpn_live_start(vpn_session_t *s, unsigned ticket, bool enroll)
{
    if (!vpn_live_prepare(s, ticket, enroll)) return false;
    microlink_t *ml = s->client;
    ml->config.streaming_map_fetch = true;
    ml->vpn_control = (vpn_control_t){.owner = s, .ticket = ticket, .registration = vpn_live_register,
        .map = control_map, .ready = vpn_live_control_ready, .closing = vpn_live_control_closing,
        .lost = vpn_live_control_lost,
        .end = control_end, .tick = control_tick};
    if (microlink_start(ml) == ESP_OK) return true;
    vpn_invalidate(s, ticket);
    return false;
}
#else
bool vpn_live_map(void *owner, unsigned ticket, const char *body, size_t len, bool initial, bool delivered)
{
    cJSON *json = vpn_control_json(body, len);
    bool ok = control_map(owner, ticket, json, initial);
    cJSON_Delete(json);
    if (!delivered) vpn_live_control_lost(owner, ticket);
    return ok && delivered;
}
#endif
#endif
