// SPDX-License-Identifier: Apache-2.0
#include "app_ssh.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <libssh/libssh.h>
#ifdef AGENT_REMOTE_MICROLINK
#include <libssh/callbacks.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { IO_CHUNK = 4096 };

struct app_ssh_client {
    ssh_session session;
    ssh_key identity;
    uint8_t pin[32];
    uint64_t deadline;
    bool pinned;
    bool (*permitted)(void);
#ifdef AGENT_REMOTE_MICROLINK
    bool (*route)(void *);
    void *route_context;
    struct ssh_callbacks_struct callbacks;
    int pending_fd;
#endif
    app_ssh_result_t result;
};

struct app_ssh_stream {
    app_ssh_client_t *client;
    ssh_channel channel;
    const char *command;
    const char *loopback;
    uint16_t port;
    enum { NEW_STREAM, OPENING, REQUESTING, STREAMING } phase;
    bool stdin_closed, prioritize_reads;
    bool (*urgent_write)(void *, const void *);
    uint32_t timeout_ms;
    uint64_t deadline;
    app_ssh_receive_fn receive;
    void *context;
    app_ssh_result_t result;
    uint8_t buffer[IO_CHUNK];
};

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void wipe(void *data, size_t size)
{
    volatile uint8_t *p = data;
    while (size--) {
        *p++ = 0;
    }
}

bool app_ssh_init(void)
{
#ifdef ESP_PLATFORM
    // The port's getpwuid_r stub cannot expand libssh's implicit identity paths.
    if (!getenv("HOME") && setenv("HOME", "/nonexistent", 0) != 0) {
        return false;
    }
#endif
    return ssh_init() == SSH_OK;
}

void app_ssh_clear_keypair(app_ssh_keypair_t *pair)
{
    if (pair->private_key) {
        wipe(pair->private_key, strlen(pair->private_key));
        ssh_string_free_char(pair->private_key);
    }
    *pair = (app_ssh_keypair_t){0};
}

bool app_ssh_generate(app_ssh_keypair_t *pair)
{
    ssh_key key = NULL;
    char *encoded = NULL;
    if (!pair || pair->private_key) {
        return false;
    }
    bool ok = ssh_pki_generate_key(SSH_KEYTYPE_ED25519, NULL, &key) == SSH_OK &&
              ssh_pki_export_pubkey_base64(key, &encoded) == SSH_OK &&
              ssh_pki_export_privkey_base64(key, NULL, NULL, NULL, &pair->private_key) == SSH_OK;
    if (ok) {
        int n = snprintf(pair->public_key, sizeof(pair->public_key), "ssh-ed25519 %s", encoded);
        ok = n > 0 && (size_t)n < sizeof(pair->public_key);
    }
    SSH_STRING_FREE_CHAR(encoded);
    SSH_KEY_FREE(key);
    if (!ok) {
        app_ssh_clear_keypair(pair);
    }
    return ok;
}

#ifdef AGENT_REMOTE_MICROLINK
// Pinned libssh calls this after installing the supplied descriptor, before
// packet processing can close it. ssh_free then owns teardown, even on EOF.
static void adopted(void *ctx, float progress)
{
    (void)progress;
    app_ssh_client_t *client = ctx;
    client->pending_fd = -1;
}

void app_ssh_abort(app_ssh_client_t *client)
{
    if (!client->session) return;
    int fd = ssh_get_fd(client->session);
    if (fd >= 0) shutdown(fd, SHUT_RDWR); // no protocol traffic while freeing channels
    if (client->pending_fd >= 0 && fd != client->pending_fd) close(client->pending_fd);
    client->pending_fd = -1;
    ssh_free(client->session);
    client->session = NULL;
    SSH_KEY_FREE(client->identity);
    client->result = APP_SSH_ERROR;
}
#endif

static bool route_live(const app_ssh_client_t *client)
{
#ifdef AGENT_REMOTE_MICROLINK
    return !client->route || client->route(client->route_context);
#else
    (void)client;
    return true;
#endif
}

void app_ssh_free(app_ssh_client_t *client)
{
    if (client) {
#ifdef AGENT_REMOTE_MICROLINK
        if (client->route) app_ssh_abort(client);
#endif
        SSH_KEY_FREE(client->identity);
        if (client->session) {
            ssh_free(client->session);
        }
        free(client);
    }
}

app_ssh_client_t *app_ssh_start(const char *address, uint16_t port, const char *user,
                                const uint8_t pin[32], const char *private_key, uint32_t timeout_ms)
{
    // A synchronous DNS lookup inside ssh_connect would stall every other host.
    uint8_t ip[16];
    if (!address || !port || !user || !*user || !pin || !private_key || !timeout_ms ||
            (inet_pton(AF_INET, address, ip) != 1 && inet_pton(AF_INET6, address, ip) != 1)) {
        return NULL;
    }
    app_ssh_client_t *client = calloc(1, sizeof(*client));
    if (!client) {
        return NULL;
    }
    client->deadline = now_ms() + timeout_ms;
    memcpy(client->pin, pin, sizeof(client->pin));
    client->session = ssh_new();
    ssh_session s = client->session;
    const unsigned int ssh_port = port;
    const bool read_config = false;
    const int verbosity = SSH_LOG_NOLOG;
    if (!s || ssh_options_set(s, SSH_OPTIONS_PROCESS_CONFIG, &read_config) != SSH_OK ||
            ssh_options_set(s, SSH_OPTIONS_LOG_VERBOSITY, &verbosity) != SSH_OK ||
            ssh_options_set(s, SSH_OPTIONS_KNOWNHOSTS, "/dev/null") != SSH_OK ||
            ssh_options_set(s, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null") != SSH_OK ||
            ssh_options_set(s, SSH_OPTIONS_HOST, address) != SSH_OK ||
            ssh_options_set(s, SSH_OPTIONS_PORT, &ssh_port) != SSH_OK ||
            ssh_options_set(s, SSH_OPTIONS_USER, user) != SSH_OK ||
            ssh_pki_import_privkey_base64(private_key, "", NULL, NULL, &client->identity) != SSH_OK ||
            ssh_key_type(client->identity) != SSH_KEYTYPE_ED25519) {
        app_ssh_free(client);
        return NULL;
    }
    ssh_set_blocking(s, 0);
    return client;
}

#ifdef AGENT_REMOTE_MICROLINK
app_ssh_client_t *app_ssh_start_fd(int fd, const char *address, uint16_t port, const char *user,
                                   const uint8_t pin[32], const char *key, uint32_t timeout_ms,
                                   bool (*guard)(void *), void *context)
{
    // This libssh release stores only the low 16 bits of SSH_OPTIONS_FD.
    if (fd < 0 || fd > UINT16_MAX || !guard || !guard(context)) return NULL;
    app_ssh_client_t *client = app_ssh_start(address, port, user, pin, key, timeout_ms);
    if (!client) return NULL;
    ssh_callbacks_init(&client->callbacks);
    client->callbacks.userdata = client;
    client->callbacks.connect_status_function = adopted;
    if (ssh_set_callbacks(client->session, &client->callbacks) != SSH_OK ||
        ssh_options_set(client->session, SSH_OPTIONS_FD, &fd) != SSH_OK) {
        app_ssh_free(client);
        return NULL;
    }
    client->pending_fd = fd;
    client->route = guard;
    client->route_context = context;
    return client;
}
#endif

static app_ssh_result_t verify_server(app_ssh_client_t *client)
{
    ssh_key server = NULL;
    unsigned char *hash = NULL;
    size_t length = 0;
    app_ssh_result_t result = APP_SSH_ERROR;
    if (ssh_get_server_publickey(client->session, &server) == SSH_OK &&
            ssh_get_publickey_hash(server, SSH_PUBLICKEY_HASH_SHA256, &hash, &length) == SSH_OK) {
        client->pinned = length == sizeof(client->pin) && !memcmp(hash, client->pin, length);
        result = client->pinned ? APP_SSH_AGAIN : APP_SSH_PIN_MISMATCH;
    }
    ssh_clean_pubkey_hash(&hash);
    SSH_KEY_FREE(server);
    return result;
}

void app_ssh_set_gate(app_ssh_client_t *client, bool (*permitted)(void))
{
    client->permitted = permitted;
}

static bool permitted(const app_ssh_client_t *client)
{
    return route_live(client) && (!client->permitted || client->permitted());
}

static app_ssh_result_t advance_login(app_ssh_client_t *client)
{
    if (now_ms() >= client->deadline) {
        return APP_SSH_TIMEOUT;
    }
    if (!client->pinned) {
        if (!permitted(client)) return APP_SSH_DENIED;
        int rc = ssh_connect(client->session);
        if (!route_live(client)) return APP_SSH_DENIED;
        if (rc == SSH_ERROR) {
            return APP_SSH_ERROR;
        }
        // libssh restores blocking mode on TCP connect, independently of its
        // session poll policy. Never block a worker on a partially writable fd.
        int fd = ssh_get_fd(client->session);
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || (!(flags & O_NONBLOCK) && fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)) {
            return APP_SSH_ERROR;
        }
        return rc == SSH_AGAIN ? APP_SSH_AGAIN : verify_server(client);
    }
    if (!permitted(client)) return APP_SSH_DENIED;
    int auth = ssh_userauth_publickey(client->session, NULL, client->identity);
    if (!route_live(client)) return APP_SSH_DENIED;
    switch (auth) {
    case SSH_AUTH_AGAIN:
        return APP_SSH_AGAIN;
    case SSH_AUTH_SUCCESS:
        return APP_SSH_READY;
    case SSH_AUTH_DENIED:
    case SSH_AUTH_PARTIAL:
        return APP_SSH_DENIED;
    default:
        return APP_SSH_ERROR;
    }
}

static void discard_session(app_ssh_client_t *client)
{
#ifdef AGENT_REMOTE_MICROLINK
    if (client->route) {
        app_ssh_abort(client);
        return;
    }
#endif
    // ssh_free owns every channel. Stream handles must no longer touch them.
    ssh_free(client->session);
    client->session = NULL;
    client->result = APP_SSH_ERROR;
}

static bool live(app_ssh_client_t *client)
{
    if (client->result != APP_SSH_READY) {
        return false;
    }
    if (!route_live(client) || !ssh_is_connected(client->session) ||
            (ssh_get_status(client->session) & (SSH_CLOSED | SSH_CLOSED_ERROR))) {
        discard_session(client);
        return false;
    }
    return true;
}

app_ssh_result_t app_ssh_connect_step(app_ssh_client_t *client)
{
    if (client->result == APP_SSH_READY) {
        return live(client) ? APP_SSH_READY : APP_SSH_ERROR;
    }
    if (client->result == APP_SSH_AGAIN) {
        client->result = advance_login(client);
        if (client->result != APP_SSH_AGAIN) {
            SSH_KEY_FREE(client->identity);
            if (client->result != APP_SSH_READY) {
#ifdef AGENT_REMOTE_MICROLINK
                if (client->route) {
                    app_ssh_result_t failure = client->result;
                    app_ssh_abort(client);
                    client->result = failure;
                    return failure;
                }
#endif
                ssh_disconnect(client->session);
            }
        }
    }
    return client->result;
}

static app_ssh_stream_t *new_stream(app_ssh_client_t *client, uint32_t timeout_ms,
                                     app_ssh_receive_fn receive, void *context)
{
    if (!client || !live(client) || !timeout_ms || !receive) {
        return NULL;
    }
    app_ssh_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) {
        return NULL;
    }
    stream->client = client;
    stream->channel = ssh_channel_new(client->session);
    if (!stream->channel) {
        free(stream);
        return NULL;
    }
    stream->timeout_ms = timeout_ms;
    stream->deadline = now_ms() + timeout_ms;
    stream->receive = receive;
    stream->context = context;
    return stream;
}

app_ssh_stream_t *app_ssh_exec(app_ssh_client_t *client, app_ssh_command_t command,
                               uint32_t timeout_ms, app_ssh_receive_fn receive, void *context)
{
    const char *cmd;
    switch (command) {
    case APP_SSH_HERDR:
        cmd = "hc connect";
        break;
    case APP_SSH_TICKETS:
        cmd = "hermes gateway tickets --serve --json";
        break;
    case APP_SSH_PROBE:
        cmd = "hermes gateway tickets --probe --json";
        break;
    case APP_SSH_ATTACH:
        cmd = "hermes gateway attach --json";
        break;
    case APP_SSH_ATTACH_START:
        cmd = "hermes gateway attach --start --json";
        break;
    case APP_SSH_CODEX:
        cmd = "codex app-server --listen stdio://";
        break;
    default:
        return NULL;
    }
    app_ssh_stream_t *stream = new_stream(client, timeout_ms, receive, context);
    if (stream) {
        stream->command = cmd;
    }
    return stream;
}

app_ssh_stream_t *app_ssh_forward(app_ssh_client_t *client, const char *loopback, uint16_t port,
                                  uint32_t timeout_ms, app_ssh_receive_fn receive, void *context)
{
    if (!port || !loopback || (strcmp(loopback, "127.0.0.1") && strcmp(loopback, "::1"))) {
        return NULL;
    }
    app_ssh_stream_t *stream = new_stream(client, timeout_ms, receive, context);
    if (stream) {
        stream->loopback = loopback[0] == ':' ? "::1" : "127.0.0.1";
        stream->port = port;
    }
    return stream;
}

static int advance_open(app_ssh_stream_t *stream)
{
    int rc;
    if (stream->phase == REQUESTING) {
        rc = ssh_channel_request_exec(stream->channel, stream->command);
    } else {
        stream->phase = OPENING;
        if (stream->command) {
            rc = ssh_channel_open_session(stream->channel);
            if (rc == SSH_OK) {
                stream->phase = REQUESTING;
                stream->deadline = now_ms() + stream->timeout_ms;
                return SSH_AGAIN;
            }
        } else {
            rc = ssh_channel_open_forward(stream->channel, stream->loopback, stream->port,
                                          stream->loopback, 0);
        }
    }
    if (rc == SSH_OK) {
        stream->phase = STREAMING;
    }
    return rc;
}

void app_ssh_prioritize_reads(app_ssh_stream_t *stream)
{
    stream->prioritize_reads = true;
}

void app_ssh_set_urgent_write(app_ssh_stream_t *stream, bool (*allowed)(void *, const void *))
{
    stream->urgent_write = allowed;
}

static app_ssh_result_t advance_stream(app_ssh_stream_t *stream, const void *input, size_t size,
                                       bool finish, size_t *written)
{
    uint64_t now = now_ms();
    if (now >= stream->deadline) {
        return APP_SSH_TIMEOUT;
    }
    if ((size && !input) || (size && stream->stdin_closed)) {
        return APP_SSH_ERROR;
    }
    if (stream->phase != STREAMING) {
        if (!permitted(stream->client)) return APP_SSH_DENIED;
        int rc = advance_open(stream);
        if (rc == SSH_AGAIN) {
            return APP_SSH_AGAIN;
        }
        if (rc != SSH_OK) {
            return ssh_get_error_code(stream->client->session) == SSH_REQUEST_DENIED
                   ? APP_SSH_DENIED : APP_SSH_ERROR;
        }
        stream->deadline = now + stream->timeout_ms;
    }
    ssh_channel channel = stream->channel;
    bool defer_write = false;
    // Drain both windows on each turn, even while the peer is not reading stdin.
    for (int err = 0; err <= 1; ++err) {
        if (!route_live(stream->client)) return APP_SSH_DENIED;
        int n = ssh_channel_read_nonblocking(channel, stream->buffer, IO_CHUNK, err);
        if (n == SSH_ERROR) {
            return APP_SSH_ERROR;
        }
        if (n > 0) {
            if (!route_live(stream->client)) return APP_SSH_DENIED;
            stream->receive(stream->context, err != 0, stream->buffer, (size_t)n);
            if (!err && stream->prioritize_reads) defer_write = true;
            wipe(stream->buffer, (size_t)n);
            stream->deadline = now + stream->timeout_ms;
        }
    }
    if (!route_live(stream->client)) return APP_SSH_DENIED;
    if (ssh_channel_is_closed(channel)) {
        return !size && ssh_channel_is_eof(channel) ? APP_SSH_EOF : APP_SSH_ERROR;
    }
    if (defer_write && size && !(stream->urgent_write && stream->urgent_write(stream->context, input)))
        return APP_SSH_AGAIN;
    if (size && stream->prioritize_reads && ssh_channel_is_eof(channel)) return APP_SSH_READ_EOF;
    if (size) {
        int rc = ssh_blocking_flush(ssh_channel_get_session(channel), 0);
        if (rc != SSH_OK) {
            return rc == SSH_AGAIN ? APP_SSH_AGAIN : APP_SSH_ERROR;
        }
        uint32_t chunk = size < IO_CHUNK ? (uint32_t)size : IO_CHUNK;
        if (!permitted(stream->client)) return APP_SSH_DENIED;
        int n = ssh_channel_write(channel, input, chunk);
        if (n == SSH_ERROR) {
            return APP_SSH_ERROR;
        }
        if (n > 0) {
            *written = (size_t)n;
            stream->deadline = now + stream->timeout_ms;
        }
    }
    if (finish && *written == size && !stream->stdin_closed) {
        if (!route_live(stream->client)) return APP_SSH_DENIED;
        int rc = ssh_channel_send_eof(channel);
        if (rc == SSH_ERROR) {
            return APP_SSH_ERROR;
        }
        stream->stdin_closed = rc == SSH_OK;
    }
    // SSH EOF is directional, particularly for direct-tcpip. A reply may
    // still be due after the peer has finished sending.
    if (ssh_channel_is_eof(channel)) {
        if (stream->stdin_closed) {
            if (!route_live(stream->client)) return APP_SSH_DENIED;
            int rc = ssh_blocking_flush(stream->client->session, 0);
            if (rc != SSH_AGAIN) {
                return rc == SSH_OK ? APP_SSH_EOF : APP_SSH_ERROR;
            }
        } else if (!size && !finish) {
            return APP_SSH_READ_EOF;
        }
    }
    return APP_SSH_AGAIN;
}

app_ssh_result_t app_ssh_pump(app_ssh_stream_t *stream, const void *input, size_t size,
                               bool finish, size_t *written)
{
    *written = 0;
    if (stream->result == APP_SSH_AGAIN || stream->result == APP_SSH_READ_EOF) {
        if (!live(stream->client)) {
            return APP_SSH_ERROR;
        }
        stream->result = advance_stream(stream, input, size, finish, written);
        if (!live(stream->client)) {
            stream->result = APP_SSH_ERROR;
        }
    }
    return stream->result;
}

void app_ssh_stream_free(app_ssh_stream_t *stream)
{
    if (stream) {
        app_ssh_client_t *client = stream->client;
        if (live(client)) {
            // No remote channel id before OPEN confirmation. If we cannot
            // complete CLOSE now, do not reuse a session with orphaned work.
            bool unsettled = stream->phase == OPENING && stream->result != APP_SSH_DENIED;
            bool bound = stream->phase == REQUESTING || stream->phase == STREAMING;
            if (unsettled || (bound && ssh_channel_close(stream->channel) != SSH_OK)) {
                discard_session(client);
            } else {
                ssh_channel_free(stream->channel);
            }
        }
        wipe(stream->buffer, sizeof(stream->buffer));
        free(stream);
    }
}
