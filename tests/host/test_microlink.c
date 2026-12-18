// SPDX-License-Identifier: Apache-2.0
#include "vpn_session.h"
#include "vault_storage.h"

#include <assert.h>
#include <stdio.h>

// Only the unavailable radio/FreeRTOS client is substituted. Exercise the real
// controller, vault, random source, GCM and storage readback in this process.
static vpn_session_t session;
static app_vault_t *vault;
static unsigned ticket;
static uint64_t epoch;
static bool delayed, lock_on_open, revoke_on_stop;
static struct {
    vpn_keys_t keys;
    bool allocated;
} radio;

static void *open_client(const vpn_keys_t *keys)
{
    assert(!radio.allocated);
    radio.keys = *keys;
    radio.allocated = true;
    if (lock_on_open) vpn_block(&session);
    return &radio;
}

static bool stop_client(void *client)
{
    assert(client == &radio && radio.allocated);
    // No connection, reconnect or late worker may enter while stop waits.
    assert(!vpn_allowed(&session, ticket));
    if (revoke_on_stop) vpn_invalidate(&session, ticket);
    return !delayed;
}

static void destroy_client(void *client, vpn_keys_t *save)
{
    assert(client == &radio && !delayed);
    if (save) *save = radio.keys;
    memset(&radio, 0, sizeof radio);
}

static const vpn_driver_t driver = {open_client, stop_client, destroy_client, NULL};
static int64_t utc;
int64_t vpn_uptime_ms(void) { return 0; }
int64_t vpn_wall_utc(void) { return utc; }
bool vpn_set_wall(int64_t value) { utc = value; return true; }

static void unlock(bool create)
{
    char pass[] = "synthetic offline vault";
    assert(app_vault_open(&vault, test_store(), create, pass, sizeof pass - 1) == APP_VAULT_OK);
    assert(vpn_unlock(&session, vault, ++epoch, &driver));
    assert(!vpn_allowed(&session, ticket));
}

static void lock(void)
{
    vpn_block(&session);
    assert(!vpn_allowed(&session, ticket));
    assert(vpn_lock(&session) == VPN_CLOSED);
    app_vault_close(&vault);
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_BLOCKED);
}

static void begin(vpn_action_t action)
{
    unsigned previous = ticket;
    assert(vpn_begin(&session, epoch, action, &ticket) == VPN_PENDING);
    assert(!vpn_confirm_time(&session, epoch, 1800000000));
    assert(ticket && ticket != previous && !vpn_allowed(&session, ticket));
    assert(vpn_result(&session, previous, VPN_APPROVE) == VPN_BLOCKED);
    assert(!vpn_allowed(&session, previous));
}

static void authorize(void)
{
    assert(vpn_result(&session, ticket, VPN_APPROVE) == VPN_AUTHORIZED);
    assert(vpn_allowed(&session, ticket));
    assert(!vpn_allowed(&session, 0));
}

static void check_ssh(void *ctx, const app_vault_host_t *host, const char *key)
{
    (void)ctx;
    assert(host->port == 2222 && !strcmp(key, "synthetic SSH identity"));
}

static void ciphertext_only(const vpn_keys_t *keys)
{
    for (unsigned b = 0; b < APP_VAULT_BLOCKS; ++b)
        for (size_t i = 0; i + 32 <= storage.len[b]; ++i)
            for (unsigned k = 0; k < 3; ++k)
                assert(memcmp(storage.bytes[b] + i, keys->private_key[k], 32));
}

static void clean_and_interrupted_sessions(void)
{
    assert(!vpn_confirm_time(&session, epoch, 1800000000));
    unlock(true);
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_TIME_REQUIRED);
    assert(!vpn_confirm_time(&session, epoch - 1, 1800000000));
    assert(vpn_confirm_time(&session, epoch, 1800000000));
    app_vault_host_t host = {.address="127.0.0.1", .user="test", .port=2222,
                             .public_key="ssh-ed25519 synthetic", .pin={1}};
    assert(app_vault_put(vault, 7, &host, "synthetic SSH identity") == APP_VAULT_OK);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    assert(vpn_begin(&session, epoch - 1, VPN_ENROLL, &ticket) == VPN_BLOCKED);
    begin(VPN_ENROLL);
    lock(); // pending enrollment must not survive even a clean shutdown
    unlock(false);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    begin(VPN_ENROLL);
    authorize();
    vpn_keys_t original = radio.keys;
    for (unsigned i = 0; i < 3; ++i) {
        assert(!(original.private_key[i][0] & 7));
        assert((original.private_key[i][31] & 192) == 64);
        assert(memcmp(original.private_key[i], original.private_key[(i+1)%3], 32));
    }
    lock();
    ciphertext_only(&original);
    assert(storage.len[APP_VAULT_VPN]);
    unlock(false);
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_EXISTS);
    begin(VPN_RESUME);
    assert(!memcmp(&original, &radio.keys, sizeof original));
    // No reusable identity remains on disk if the device now loses power.
    vpn_keys_t check;
    assert(app_vault_vpn_take(vault, false, &check) == APP_VAULT_MISSING);
    authorize();
    assert(vpn_logout(&session, epoch) == VPN_CLOSED);
    assert(!vpn_allowed(&session, ticket));
    assert(app_vault_read(vault, 7, check_ssh, NULL) == APP_VAULT_OK);
    begin(VPN_RESUME);
    assert(!memcmp(&original, &radio.keys, sizeof original));
    authorize();
    assert(vpn_result(&session, ticket, VPN_REJECT) == VPN_DENIED);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    begin(VPN_ENROLL);
    assert(memcmp(&original, &radio.keys, sizeof original));
    authorize();
    assert(vpn_result(&session, ticket, VPN_REMOTE_REVOKED) == VPN_REVOKED);
    assert(!vpn_allowed(&session, ticket));
    lock();
    unlock(false);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
}

static void shutdown_races(void)
{
    begin(VPN_ENROLL);
    authorize();
    revoke_on_stop = true;
    assert(vpn_logout(&session, epoch) == VPN_CLOSED);
    revoke_on_stop = false;
    assert(vpn_result(&session, ticket, VPN_REMOTE_REVOKED) == VPN_BLOCKED);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    unsigned stale = ticket;
    begin(VPN_ENROLL);
    authorize();
    vpn_invalidate(&session, stale);
    assert(vpn_allowed(&session, ticket));
    vpn_invalidate(&session, ticket);
    assert(!vpn_allowed(&session, ticket));
    lock();
    unlock(false);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    begin(VPN_ENROLL);
    vpn_invalidate(&session, ticket);
    assert(vpn_result(&session, ticket, VPN_APPROVE) == VPN_BLOCKED);
    assert(vpn_result(&session, ticket, VPN_REJECT) == VPN_DENIED);
    begin(VPN_ENROLL);
    authorize();
    delayed = true;
    vpn_block(&session);
    assert(!vpn_allowed(&session, ticket));
    assert(vpn_lock(&session) == VPN_DRAINING);
    app_vault_close(&vault);
    assert(vpn_result(&session, ticket, VPN_APPROVE) == VPN_BLOCKED);
    assert(vpn_lock(&session) == VPN_DRAINING);
    char pass[] = "synthetic offline vault";
    assert(app_vault_open(&vault, test_store(), false, pass, sizeof pass - 1) == APP_VAULT_OK);
    assert(!vpn_unlock(&session, vault, epoch + 1, &driver));
    delayed = false;
    assert(vpn_lock(&session) == VPN_CLOSED);
    assert(vpn_unlock(&session, vault, ++epoch, &driver));
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    lock_on_open = true;
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_BLOCKED);
    lock_on_open = false;
    lock();
    unlock(false);
    begin(VPN_ENROLL);
    vpn_block(&session);
    assert(vpn_result(&session, ticket, VPN_APPROVE) == VPN_BLOCKED);
    lock();
    unlock(false);
    begin(VPN_ENROLL);
    authorize();
    delayed = true;
    assert(vpn_logout(&session, epoch) == VPN_DRAINING);
    assert(!vpn_allowed(&session, ticket));
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_BLOCKED);
    delayed = false;
    assert(vpn_logout(&session, epoch) == VPN_CLOSED);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
}

static void damaged_storage(void)
{
    begin(VPN_ENROLL);
    authorize();
    storage.fault = FULL;
    assert(vpn_lock(&session) == VPN_STORAGE);
    app_vault_close(&vault);
    storage.fault = NONE;
    assert(vpn_lock(&session) == VPN_STORAGE); // repeated hard lock must not clear the fault
    unlock(false);
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_BLOCKED);
    assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
    for (int fault = TORN; fault <= FULL; ++fault) {
        if (fault == INTERRUPT) continue; // applies only to the SSH selector
        begin(VPN_ENROLL);
        authorize();
        assert(vpn_logout(&session, epoch) == VPN_CLOSED);
        storage.fault = fault;
        assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_STORAGE);
        storage.fault = NONE;
        assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_BLOCKED);
        assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
        assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    }
    begin(VPN_ENROLL);
    authorize();
    storage.fault = FULL;
    assert(vpn_logout(&session, epoch) == VPN_STORAGE);
    storage.fault = NONE;
    assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
    begin(VPN_ENROLL);
    authorize();
    assert(vpn_logout(&session, epoch) == VPN_CLOSED);
    storage.fault = FULL;
    assert(vpn_forget(&session, epoch) == VPN_STORAGE);
    storage.fault = NONE;
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_BLOCKED);
    assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
    storage.bytes[APP_VAULT_VPN][0] ^= 1;
    assert(vpn_begin(&session, epoch, VPN_ENROLL, &ticket) == VPN_STORAGE);
    assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
    begin(VPN_ENROLL);
    authorize();
    assert(vpn_forget(&session, epoch - 1) == VPN_BLOCKED);
    assert(vpn_allowed(&session, ticket));
    assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
    assert(!vpn_allowed(&session, ticket));
    lock();
    unlock(false);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_MISSING);
    assert(app_vault_read(vault, 7, check_ssh, NULL) == APP_VAULT_OK);
    begin(VPN_ENROLL);
    authorize();
    lock();
    uint8_t foreign[256];
    size_t size = storage.len[APP_VAULT_VPN];
    assert(size <= sizeof foreign);
    memcpy(foreign, storage.bytes[APP_VAULT_VPN], size);
    memset(&storage, 0, sizeof storage);
    unlock(true); // same password, different vault key
    assert(save(APP_VAULT_VPN, foreign, size) == APP_VAULT_OK);
    assert(vpn_begin(&session, epoch, VPN_RESUME, &ticket) == VPN_STORAGE);
    assert(vpn_forget(&session, epoch) == VPN_FORGOTTEN);
    lock();
}

int main(void)
{
    clean_and_interrupted_sessions();
    shutdown_races();
    damaged_storage();
    puts("MicroLink vault and offline lifecycle passed");
}
