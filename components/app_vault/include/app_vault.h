// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { APP_VAULT_CAPACITY = 8 };
typedef struct app_vault app_vault_t;

typedef enum {
    APP_VAULT_OK, APP_VAULT_MISSING, APP_VAULT_EXISTS, APP_VAULT_INVALID,
    APP_VAULT_AUTH, APP_VAULT_FULL, APP_VAULT_IO, APP_VAULT_CRYPTO
} app_vault_result_t;

typedef struct {
    char address[46];     // IPv4, computer name, or legacy IPv6; NUL terminated.
    char user[64];
    char public_key[96];  // OpenSSH Ed25519 identity for manual enrollment.
    uint8_t pin[32];      // Trusted server SHA-256, not a fingerprint from an unverified connection.
    uint16_t port;
} app_vault_host_t;

// Dashboard endpoint syntax, excluding legacy IPv6. Does not resolve names.
bool app_vault_address_valid(const char *address);

typedef enum {
    APP_VAULT_A, APP_VAULT_B, APP_VAULT_CURRENT, APP_VAULT_VPN, APP_VAULT_BLOCKS
} app_vault_block_t;

// Exact-size reads; MISSING means absent, not malformed. Save must atomically
// replace CURRENT or VPN and commit before returning. Only ciphertext and selectors cross this boundary.
typedef struct {
    app_vault_result_t (*load)(app_vault_block_t block, void *data, size_t size);
    app_vault_result_t (*save)(app_vault_block_t block, const void *data, size_t size);
} app_vault_store_t;

// Single worker, not the UI thread. Requires a NULL handle and active hardware entropy.
// Consumes and clears the mutable passphrase (12..128 bytes). Create never replaces a vault.
app_vault_result_t app_vault_open(app_vault_t **out, app_vault_store_t store, bool create,
                                  char *passphrase, size_t size);
// Destroy the volatile key and invalidate the caller's handle before lock or shutdown.
void app_vault_close(app_vault_t **vault);

// Slots 0..7. Use only a freshly generated matching pair and independently verified pin.
// Caller retains and must clear the private key. An uncertain write must not be replayed.
app_vault_result_t app_vault_put(app_vault_t *vault, unsigned slot, const app_vault_host_t *host,
                                 const char *private_key);
// Forget the local identity; this does not revoke a public key at the server.
app_vault_result_t app_vault_forget(app_vault_t *vault, unsigned slot);

// Synchronous, non-reentrant. Borrowed fields expire on return; do not log or retain them.
typedef void (*app_vault_reader_t)(void *context, const app_vault_host_t *host, const char *private_key);
app_vault_result_t app_vault_read(app_vault_t *vault, unsigned slot, app_vault_reader_t read, void *context);

#ifdef ESP_PLATFORM
// Private application NVS, after nvs_flash_init(). Never uses Vibe's sysmeta.
app_vault_store_t app_vault_nvs(void);
#endif
