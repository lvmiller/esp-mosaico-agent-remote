// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct app_ssh_client app_ssh_client_t;
typedef struct app_ssh_stream app_ssh_stream_t;

typedef struct {
    char public_key[96]; // OpenSSH ssh-ed25519 line, no comment or newline
    char *private_key;   // Unencrypted OpenSSH text; never persist or log this buffer
} app_ssh_keypair_t;

typedef enum {
    APP_SSH_AGAIN,
    APP_SSH_READY,
    APP_SSH_READ_EOF, // Peer finished sending; caller can still write or finish stdin.
    APP_SSH_EOF,
    APP_SSH_PIN_MISMATCH,
    APP_SSH_DENIED,
    APP_SSH_TIMEOUT,
    APP_SSH_ERROR,
} app_ssh_result_t;

typedef enum {
    APP_SSH_HERDR,
    APP_SSH_TICKETS,
    APP_SSH_PROBE,
    APP_SSH_ATTACH,
    APP_SSH_ATTACH_START,
    APP_SSH_CODEX,
} app_ssh_command_t;

// Synchronous, non-reentrant. Bytes are borrowed only for this call, not framed messages.
typedef void (*app_ssh_receive_fn)(void *context, bool is_stderr, const uint8_t *bytes, size_t size);

// Call once before starting any connection workers.
bool app_ssh_init(void);

// Requires a zeroed output and active hardware entropy on ESP. No files are used.
bool app_ssh_generate(app_ssh_keypair_t *pair);
void app_ssh_clear_keypair(app_ssh_keypair_t *pair);

// Import an in-memory identity and copy the numeric endpoint and raw SHA-256 pin.
// The nonzero timeout covers the entire handshake and authentication, in milliseconds.
app_ssh_client_t *app_ssh_start(const char *address, uint16_t port, const char *user,
                                const uint8_t pin[32], const char *private_key, uint32_t timeout_ms);
#ifdef AGENT_REMOTE_MICROLINK
// Takes ownership only on success. No dialing, DNS or config processing.
// The transport guard is independent of the optional dashboard write gate.
app_ssh_client_t *app_ssh_start_fd(int fd, const char *address, uint16_t port, const char *user,
                                   const uint8_t pin[32], const char *key, uint32_t timeout_ms,
                                   bool (*guard)(void *), void *context);
void app_ssh_abort(app_ssh_client_t *client);
#endif
app_ssh_result_t app_ssh_connect_step(app_ssh_client_t *client);
// Optional lock gate checked immediately before new authentication and channel writes.
void app_ssh_set_gate(app_ssh_client_t *client, bool (*permitted)(void));

// Requires READY. Each stream has an independent, nonzero inactivity timeout in ms.
app_ssh_stream_t *app_ssh_exec(app_ssh_client_t *client, app_ssh_command_t command,
                               uint32_t timeout_ms, app_ssh_receive_fn receive, void *context);
app_ssh_stream_t *app_ssh_forward(app_ssh_client_t *client, const char *loopback, uint16_t port,
                                  uint32_t timeout_ms, app_ssh_receive_fn receive, void *context);

// For command streams with revocable writes. A turn which receives stdout
// leaves stdin untouched so the owner can recheck authorization before writing.
void app_ssh_prioritize_reads(app_ssh_stream_t *stream);
// For a scoped cancellation only: revalidate the offered suffix after
// receiving stdout. Other writes still wait for a quiet read cycle.
void app_ssh_set_urgent_write(app_ssh_stream_t *stream, bool (*allowed)(void *, const void *));

// Advance open, output, stderr and stdin without blocking. Advance input by *written only.
// Repeat on AGAIN, including finish until all input is accepted. EOF is not an acknowledgement.
app_ssh_result_t app_ssh_pump(app_ssh_stream_t *stream, const void *input, size_t size,
                               bool finish, size_t *written);

// Release streams before their client, on the same worker. An unconfirmed
// open or failed close invalidates the client and its other streams.
void app_ssh_stream_free(app_ssh_stream_t *stream);
void app_ssh_free(app_ssh_client_t *client);
