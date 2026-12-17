#include "gateway_stream.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>

#define WS_PROTOCOL "hermes-gateway-v1"
#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define MAX_TICKET 2048u
#define MAX_HTTP 8192u
#define MAX_HTTP_LINE 2048u
#define MAX_MESSAGE ((size_t)256 * 1024)
#define MAX_SEND 4096u
#define MAX_CONTROL 125u

enum phase { HTTP, OPEN, CLOSING, DEAD };
enum opcode { CONT = 0, TEXT = 1, CLOSE = 8, PING = 9, PONG = 10 };
enum header_bit { UPGRADE = 1, CONNECTION = 2, ACCEPT = 4, PROTOCOL = 8 };

struct upgrade {
    size_t total, used;
    unsigned fields;
    bool saw_cr;
    char proof[28];
    char line[MAX_HTTP_LINE];
};

struct gateway_stream {
    enum phase phase;
    unsigned status;
    bool (*on_message)(void *, char *, size_t);
    void *ctx;
    struct upgrade *http;

    size_t out_len, out_pos, pending_len;
    uint8_t out[MAX_SEND + 8];
    uint8_t pending[MAX_CONTROL + 6];

    size_t header_used, header_need, frame_left, control_used;
    uint8_t header[10], control[MAX_CONTROL];
    enum opcode opcode;
    bool fin, fragmented;
    size_t message_len, message_cap;
    char *message;
};

static void wipe(void *data, size_t len)
{
    volatile unsigned char *p = data;
    while (len--) *p++ = 0;
}

static bool digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

static bool token_octet(unsigned char c)
{
    return digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c != 0 && strchr("!#$%&'*+-.^_`|~", c));
}

static bool loopback_authority(const char *authority)
{
    const char *p;
    if (!authority) return false;
    if (strncmp(authority, "127.0.0.1:", 10) == 0) p = authority + 10;
    else if (strncmp(authority, "[::1]:", 6) == 0) p = authority + 6;
    else return false;

    unsigned port = 0;
    for (unsigned i = 0; *p; p++, i++) {
        if (i == 5 || !digit((unsigned char)*p)) return false;
        port = port * 10 + (unsigned)(*p - '0');
    }
    return port > 0 && port <= 65535;
}

/* Used only for the RFC 6455 nonce and proof (no padding line breaks). */
static void base64(const uint8_t *src, size_t n, char *dst)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    while (n) {
        unsigned a = src[0], b = n > 1 ? src[1] : 0, c = n > 2 ? src[2] : 0;
        dst[0] = alphabet[a >> 2];
        dst[1] = alphabet[((a & 3u) << 4) | (b >> 4)];
        dst[2] = n > 1 ? alphabet[((b & 15u) << 2) | (c >> 6)] : '=';
        dst[3] = n > 2 ? alphabet[c & 63u] : '=';
        if (n <= 3) break;
        src += 3;
        dst += 4;
        n -= 3;
    }
}

static void discard_upgrade(gateway_stream_t *s)
{
    if (!s->http) return;
    wipe(s->http, sizeof(*s->http));
    free(s->http);
    s->http = NULL;
}

static void discard_message(gateway_stream_t *s)
{
    if (!s->message) return;
    wipe(s->message, s->message_len + 1);
    free(s->message);
    s->message = NULL;
    s->message_len = s->message_cap = 0;
}

static bool abort_stream(gateway_stream_t *s)
{
    discard_upgrade(s);
    discard_message(s);
    wipe(s->out + s->out_pos, s->out_len - s->out_pos);
    wipe(s->pending, s->pending_len);
    wipe(s->control, s->control_used);
    s->out_pos = s->out_len = s->pending_len = s->control_used = 0;
    s->phase = DEAD;
    return false;
}

gateway_stream_t *gateway_stream_new(const char *authority, const char *ticket,
                                     bool (*on_message)(void *, char *, size_t), void *ctx)
{
    if (!loopback_authority(authority) || !ticket || !*ticket || !on_message) return NULL;
    for (size_t i = 0; ticket[i]; i++) {
        if (i == MAX_TICKET || !token_octet((unsigned char)ticket[i])) return NULL;
    }

    gateway_stream_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->http = calloc(1, sizeof(*s->http));
    if (!s->http) {
        free(s);
        return NULL;
    }
    s->on_message = on_message;
    s->ctx = ctx;
    s->header_need = 2;

    uint8_t nonce[16], digest[20];
    char challenge[24 + sizeof(WS_GUID)];
    size_t digest_len;
    int n = -1;
    if (psa_generate_random(nonce, sizeof(nonce)) == PSA_SUCCESS) {
        base64(nonce, sizeof(nonce), challenge);
        memcpy(challenge + 24, WS_GUID, sizeof(WS_GUID));
        if (psa_hash_compute(PSA_ALG_SHA_1, (const uint8_t *)challenge, sizeof(challenge) - 1,
                             digest, sizeof(digest), &digest_len) == PSA_SUCCESS &&
            digest_len == sizeof(digest)) {
            base64(digest, sizeof(digest), s->http->proof);
            n = snprintf((char *)s->out, sizeof(s->out),
                         "GET /api/ws HTTP/1.1\r\n"
                         "Host: %s\r\n"
                         "Upgrade: websocket\r\n"
                         "Connection: Upgrade\r\n"
                         "Sec-WebSocket-Key: %.24s\r\n"
                         "Sec-WebSocket-Version: 13\r\n"
                         "Sec-WebSocket-Protocol: " WS_PROTOCOL ", hermes-gateway-ticket.%s\r\n\r\n",
                         authority, challenge, ticket);
        }
    }
    wipe(nonce, sizeof(nonce));
    wipe(digest, sizeof(digest));
    wipe(challenge, sizeof(challenge));
    if (n < 0 || (size_t)n >= sizeof(s->out)) {
        gateway_stream_free(s);
        return NULL;
    }
    s->out_len = (size_t)n;
    return s;
}

void gateway_stream_free(gateway_stream_t *s)
{
    if (!s) return;
    discard_upgrade(s);
    discard_message(s);
    wipe(s, sizeof(*s));
    free(s);
}

static unsigned char lower_ascii(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool ascii_equal_ci(const char *s, size_t n, const char *literal)
{
    if (n != strlen(literal)) return false;
    for (size_t i = 0; i < n; i++) {
        if (lower_ascii((unsigned char)s[i]) != (unsigned char)literal[i]) return false;
    }
    return true;
}

static bool ows(char c)
{
    return c == ' ' || c == '\t';
}

static bool connection_upgrade(const char *p, const char *end)
{
    bool upgrade = false;
    do {
        while (p != end && ows(*p)) p++;
        const char *start = p;
        while (p != end && token_octet((unsigned char)*p)) p++;
        if (p == start) return false;
        if (ascii_equal_ci(start, (size_t)(p - start), "upgrade")) {
            if (upgrade) return false;
            upgrade = true;
        }
        while (p != end && ows(*p)) p++;
        if (p == end) return upgrade;
    } while (*p++ == ',');
    return false;
}

static bool upgrade_line(gateway_stream_t *s)
{
    struct upgrade *h = s->http;
    const char *line = h->line, *end = line + h->used;
    if (s->status == 0) {
        if (h->used < 13 || memcmp(line, "HTTP/1.", 7) != 0 ||
            (line[7] != '0' && line[7] != '1') || line[8] != ' ' ||
            line[9] < '1' || line[9] > '5' || !digit((unsigned char)line[10]) ||
            !digit((unsigned char)line[11]) || line[12] != ' ') return false;
        s->status = (unsigned)(line[9] - '0') * 100 + (unsigned)(line[10] - '0') * 10 +
                    (unsigned)(line[11] - '0');
        return s->status == 101 && line[7] == '1';
    }
    if (line == end) {
        if (h->fields != (UPGRADE | CONNECTION | ACCEPT | PROTOCOL)) return false;
        discard_upgrade(s);
        s->phase = OPEN;
        return true;
    }

    const char *colon = line;
    while (colon != end && token_octet((unsigned char)*colon)) colon++;
    if (colon == line || colon == end || *colon != ':') return false;
    size_t name_len = (size_t)(colon - line);
    const char *value = colon + 1;
    while (value != end && ows(*value)) value++;
    while (value != end && ows(end[-1])) end--;
    size_t len = (size_t)(end - value);
    unsigned field;
    if (ascii_equal_ci(line, name_len, "upgrade")) {
        if (!ascii_equal_ci(value, len, "websocket")) return false;
        field = UPGRADE;
    } else if (ascii_equal_ci(line, name_len, "connection")) {
        if (!connection_upgrade(value, end)) return false;
        field = CONNECTION;
    } else if (ascii_equal_ci(line, name_len, "sec-websocket-accept")) {
        if (len != sizeof(h->proof) || memcmp(value, h->proof, len) != 0) return false;
        field = ACCEPT;
    } else if (ascii_equal_ci(line, name_len, "sec-websocket-protocol")) {
        if (len != sizeof(WS_PROTOCOL) - 1 || memcmp(value, WS_PROTOCOL, len) != 0) return false;
        field = PROTOCOL;
    } else {
        /* A switching response has no HTTP message body, and we offer no extensions. */
        return !ascii_equal_ci(line, name_len, "sec-websocket-extensions") &&
               !ascii_equal_ci(line, name_len, "transfer-encoding") &&
               !ascii_equal_ci(line, name_len, "content-length");
    }
    if (h->fields & field) return false;
    h->fields |= field;
    return true;
}

static bool upgrade_byte(gateway_stream_t *s, uint8_t c)
{
    struct upgrade *h = s->http;
    if (++h->total > MAX_HTTP) return false;
    if (h->saw_cr) {
        if (c != '\n' || !upgrade_line(s)) return false;
        if (s->http) {
            h->used = 0;
            h->saw_cr = false;
        }
    } else if (c == '\r') {
        h->saw_cr = true;
    } else {
        if ((c < 0x20 && c != '\t') || c == 0x7f || h->used == sizeof(h->line)) return false;
        h->line[h->used++] = (char)c;
    }
    return true;
}

static bool utf8(const uint8_t *p, size_t len, bool allow_nul)
{
    while (len) {
        unsigned c = *p++;
        len--;
        if (c < 0x80) {
            if (!c && !allow_nul) return false;
            continue;
        }
        unsigned tails;
        uint32_t code, minimum;
        if (c >= 0xc2 && c <= 0xdf) {
            tails = 1; code = c & 0x1fu; minimum = 0x80;
        } else if (c >= 0xe0 && c <= 0xef) {
            tails = 2; code = c & 0x0fu; minimum = 0x800;
        } else if (c >= 0xf0 && c <= 0xf4) {
            tails = 3; code = c & 0x07u; minimum = 0x10000;
        } else return false;
        if (len < tails) return false;
        len -= tails;
        while (tails--) {
            c = *p++;
            if ((c & 0xc0) != 0x80) return false;
            code = (code << 6) | (c & 0x3fu);
        }
        if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false;
    }
    return true;
}

static bool client_frame(uint8_t *out, size_t *out_len, enum opcode opcode,
                         const uint8_t *payload, size_t len)
{
    size_t header_len = len <= 125 ? 2 : 4;
    uint8_t *mask = out + header_len;
    if (psa_generate_random(mask, 4) != PSA_SUCCESS) {
        wipe(mask, 4);
        return false;
    }
    out[0] = (uint8_t)(0x80 | opcode);
    out[1] = (uint8_t)(0x80 | (header_len == 2 ? len : 126));
    if (header_len == 4) {
        out[2] = (uint8_t)(len >> 8);
        out[3] = (uint8_t)len;
    }
    for (size_t i = 0; i < len; i++) mask[4 + i] = payload[i] ^ mask[i % 4];
    *out_len = header_len + 4 + len;
    return true;
}

static bool queue_control(gateway_stream_t *s, enum opcode opcode)
{
    if (!s->out_len) return client_frame(s->out, &s->out_len, opcode, s->control, s->control_used);
    /* Replace only unscheduled control output. An exposed frame never changes.
     * RFC 6455 permits replying only to the most recent unhandled ping. */
    wipe(s->pending, s->pending_len);
    s->pending_len = 0;
    return client_frame(s->pending, &s->pending_len, opcode, s->control, s->control_used);
}

static bool valid_close(const uint8_t *payload, size_t len)
{
    if (!len) return true;
    if (len == 1) return false;
    unsigned code = ((unsigned)payload[0] << 8) | payload[1];
    /* 1010 is only sent by clients; other unlisted reserved codes cannot appear on the wire. */
    return ((code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014 && code != 1010) ||
            (code >= 3000 && code < 5000)) && utf8(payload + 2, len - 2, true);
}

static bool finish_frame(gateway_stream_t *s)
{
    if (s->opcode >= CLOSE) {
        if (s->opcode == PING && !queue_control(s, PONG)) return false;
        if (s->opcode == CLOSE) {
            if (!valid_close(s->control, s->control_used) || !queue_control(s, CLOSE)) return false;
            discard_message(s);
            s->phase = CLOSING;
        }
        wipe(s->control, s->control_used);
        s->control_used = 0;
    } else {
        s->fragmented = !s->fin;
        if (s->fin) {
            char empty[1] = {0};
            char *data = s->message ? s->message : empty;
            size_t n = s->message_len;
            if (!utf8((const uint8_t *)data, n, false)) return false;
            data[n] = '\0';
            if (!s->on_message(s->ctx, data, n)) return false;
            if (s->message_cap > MAX_SEND) discard_message(s);
            else wipe(data, n + 1);
            s->message_len = 0;
        }
    }
    s->header_used = 0;
    s->header_need = 2;
    return true;
}

static bool start_header(gateway_stream_t *s)
{
    uint8_t op = s->header[0] & 0x0f;
    uint8_t size_code = s->header[1] & 0x7f;
    if ((s->header[0] & 0x70) || (s->header[1] & 0x80)) return false;
    s->fin = (s->header[0] & 0x80) != 0;
    switch (op) {
    case CONT:
        if (!s->fragmented) return false;
        break;
    case TEXT:
        if (s->fragmented) return false;
        break;
    case CLOSE:
    case PING:
    case PONG:
        if (!s->fin || size_code > MAX_CONTROL) return false;
        break;
    default:
        return false;
    }
    s->opcode = (enum opcode)op;
    s->header_need = size_code < 126 ? 2 : size_code == 126 ? 4 : 10;
    return true;
}

static bool start_payload(gateway_stream_t *s)
{
    uint64_t len = s->header[1] & 0x7f;
    if (s->header_need > 2) {
        len = 0;
        for (size_t i = 2; i < s->header_need; i++) len = (len << 8) | s->header[i];
        if (len < (s->header_need == 4 ? 126u : 65536u)) return false;
    }
    // The same bound rejects the RFC-forbidden high bit in 64-bit lengths.
    if (s->opcode < CLOSE && len > MAX_MESSAGE - s->message_len) return false;
    s->frame_left = (size_t)len;
    return true;
}

static bool append_message(gateway_stream_t *s, const uint8_t *bytes, size_t n)
{
    size_t needed = s->message_len + n;
    if (needed > s->message_cap) {
        size_t cap = s->message_cap ? s->message_cap : 256;
        while (cap < needed) cap *= 2;
        char *buf = malloc(cap + 1);
        if (!buf) return false;
        if (s->message_len) memcpy(buf, s->message, s->message_len);
        size_t used = s->message_len;
        discard_message(s);
        s->message = buf;
        s->message_cap = cap;
        s->message_len = used;
    }
    memcpy(s->message + s->message_len, bytes, n);
    s->message_len = needed;
    return true;
}

static bool receive_frames(gateway_stream_t *s, const uint8_t *data, size_t len)
{
    while (len && s->phase == OPEN) {
        if (s->header_used < s->header_need) {
            size_t n = s->header_need - s->header_used;
            if (n > len) n = len;
            memcpy(s->header + s->header_used, data, n);
            s->header_used += n;
            data += n;
            len -= n;
            if (s->header_used < s->header_need) continue;
            if (s->header_need == 2 && !start_header(s)) return false;
            if (s->header_used < s->header_need) continue;
            if (!start_payload(s)) return false;
        }
        size_t n = len < s->frame_left ? len : s->frame_left;
        if (n) {
            if (s->opcode >= CLOSE) {
                memcpy(s->control + s->control_used, data, n);
                s->control_used += n;
            } else if (!append_message(s, data, n)) return false;
            s->frame_left -= n;
            data += n;
            len -= n;
        }
        if (!s->frame_left && !finish_frame(s)) return false;
    }
    return true;
}

bool gateway_stream_feed(gateway_stream_t *s, const uint8_t *data, size_t len)
{
    if (s->phase == DEAD || (len && s->phase == HTTP && s->out_len)) return abort_stream(s);
    while (len && s->phase == HTTP) {
        if (!upgrade_byte(s, *data++)) return abort_stream(s);
        len--;
    }
    return receive_frames(s, data, len) || abort_stream(s);
}

bool gateway_stream_ready(const gateway_stream_t *s)
{
    return s->phase == OPEN;
}

bool gateway_stream_receiving(const gateway_stream_t *s)
{
    return s->phase == OPEN && (s->header_used || s->fragmented);
}

bool gateway_stream_closing(const gateway_stream_t *s)
{
    return s->phase == CLOSING;
}

bool gateway_stream_yield(gateway_stream_t *s)
{
    if (s->out_pos || !s->out_len || s->out[0] != (0x80 | TEXT) ||
        (!s->pending_len && !gateway_stream_receiving(s))) return false;
    return gateway_stream_written(s, s->out_len);
}

bool gateway_stream_send(gateway_stream_t *s, const char *text, size_t len)
{
    if (s->phase != OPEN || s->out_len || len > MAX_SEND ||
        !utf8((const uint8_t *)text, len, false)) return false;
    return client_frame(s->out, &s->out_len, TEXT, (const uint8_t *)text, len) || abort_stream(s);
}

const uint8_t *gateway_stream_output(const gateway_stream_t *s, size_t *remaining)
{
    *remaining = s->out_len - s->out_pos;
    return *remaining ? s->out + s->out_pos : NULL;
}

bool gateway_stream_written(gateway_stream_t *s, size_t n)
{
    if (s->phase == DEAD) return false;
    if (n > s->out_len - s->out_pos) return abort_stream(s);
    wipe(s->out + s->out_pos, n);
    s->out_pos += n;
    if (s->out_pos == s->out_len) {
        s->out_len = s->pending_len;
        s->out_pos = 0;
        if (s->pending_len) {
            memcpy(s->out, s->pending, s->pending_len);
            wipe(s->pending, s->pending_len);
            s->pending_len = 0;
        } else if (s->phase == CLOSING) return abort_stream(s);
    }
    return true;
}

unsigned gateway_stream_status(const gateway_stream_t *s)
{
    return s->status;
}
