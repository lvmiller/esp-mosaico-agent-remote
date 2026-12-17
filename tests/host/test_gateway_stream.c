#include "gateway_stream.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <psa/crypto.h>

#define PROTOCOL "hermes-gateway-v1"
#define TICKET "test-ticket_0123456789"
#define UPGRADE "Upgrade: websocket\r\n"
#define CONNECTION "Connection: keep-alive, Upgrade\r\n"
#define SUBPROTOCOL "Sec-WebSocket-Protocol: " PROTOCOL "\r\n"
#define GOOD_FIELDS UPGRADE CONNECTION SUBPROTOCOL
#define FEED(s, str) gateway_stream_feed((s), (const uint8_t *)(str), sizeof(str) - 1)

typedef struct {
    const char *expected;
    size_t len;
    unsigned calls;
    bool accept;
} messages_t;

static bool message(void *ctx, char *text, size_t len)
{
    messages_t *m = ctx;
    assert(m->calls++ == 0);
    assert(len == m->len);
    assert(text[len] == '\0');
    if (m->expected) {
        assert(memcmp(text, m->expected, len) == 0);
    } else {
        for (size_t i = 0; i < len; i++) assert(text[i] == 'x');
    }
    if (len) text[0] = '!';
    return m->accept;
}

static gateway_stream_t *start(messages_t *messages, char accept[29])
{
    gateway_stream_t *s = gateway_stream_new("127.0.0.1:4729", TICKET, message, messages);
    assert(s && !gateway_stream_ready(s));
    size_t n;
    const uint8_t *out = gateway_stream_output(s, &n);
    char request[512];
    assert(out && n < sizeof(request));
    memcpy(request, out, n);
    request[n] = '\0';
    assert(strstr(request, "GET /api/ws HTTP/1.1\r\n") == request);
    assert(strstr(request, "\r\nHost: 127.0.0.1:4729\r\n"));
    assert(!strstr(request, "Origin:"));
    assert(strstr(request, "\r\nSec-WebSocket-Protocol: " PROTOCOL
                           ", hermes-gateway-ticket." TICKET "\r\n"));

    const char *key = strstr(request, "\r\nSec-WebSocket-Key: ");
    assert(key);
    key += sizeof("\r\nSec-WebSocket-Key: ") - 1;
    assert(memcmp(key + 22, "==\r\n", 4) == 0);
    const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t proof[24 + sizeof(guid) - 1], digest[20];
    memcpy(proof, key, 24);
    memcpy(proof + 24, guid, sizeof(guid) - 1);
    size_t hash_len;
    assert(psa_hash_compute(PSA_ALG_SHA_1, proof, sizeof(proof), digest,
                            sizeof(digest), &hash_len) == PSA_SUCCESS && hash_len == sizeof(digest));
    // Encode the independent peer's proof, not the client nonce.
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < 27; i++) {
        size_t bit = i * 6;
        unsigned pair = (unsigned)digest[bit / 8] << 8;
        if (bit / 8 + 1 < sizeof(digest)) pair |= digest[bit / 8 + 1];
        accept[i] = alphabet[(pair >> (10 - bit % 8)) & 63u];
    }
    accept[27] = '=';
    accept[28] = '\0';
    assert(gateway_stream_written(s, 5));
    size_t left;
    assert(gateway_stream_output(s, &left) == out + 5);
    assert(left == n - 5 && memcmp(out + 5, request + 5, left) == 0);
    assert(gateway_stream_written(s, left));
    assert(!gateway_stream_output(s, &left) && left == 0);
    return s;
}

static bool respond(gateway_stream_t *s, const char *status, const char *fields,
                    const char *proof, bool split)
{
    char response[1024];
    int n = snprintf(response, sizeof(response), "%s\r\n%sSec-WebSocket-Accept: %s\r\n\r\n",
                     status, fields, proof);
    assert(n > 0 && (size_t)n < sizeof(response));
    if (!split) return gateway_stream_feed(s, (const uint8_t *)response, (size_t)n);
    for (int i = 0; i < n; i++) {
        if (!gateway_stream_feed(s, (const uint8_t *)response + i, 1)) return false;
        assert(gateway_stream_ready(s) == (i == n - 1));
    }
    return true;
}

static gateway_stream_t *open_stream(messages_t *messages)
{
    char proof[29];
    gateway_stream_t *s = start(messages, proof);
    assert(respond(s, "HTTP/1.1 101 Switching Protocols",
                   "uPgRaDe:\t WebSocket \t\r\ncOnNeCtIoN: keep-alive, Upgrade\r\n" SUBPROTOCOL,
                   proof, true));
    assert(gateway_stream_status(s) == 101);
    return s;
}

static void rejects_unsafe_handshakes(void)
{
    messages_t m = {0};
    assert(!gateway_stream_new("127.0.0.1:0", TICKET, message, &m));
    assert(!gateway_stream_new("127.0.0.1:65536", TICKET, message, &m));
    assert(!gateway_stream_new("127.0.0.2:4729", TICKET, message, &m));
    assert(!gateway_stream_new("[::1]:4729/other", TICKET, message, &m));
    assert(!gateway_stream_new("[::1]:4729", "one, two", message, &m));
    assert(!gateway_stream_new("[::1]:4729", "test\r\nOrigin: http://other", message, &m));

    static const struct { const char *fields; bool wrong_proof; } cases[] = {
        { GOOD_FIELDS, true },
        { GOOD_FIELDS "SEC-WEBSOCKET-ACCEPT: duplicate\r\n", false },
        { GOOD_FIELDS SUBPROTOCOL, false },
        { UPGRADE CONNECTION, false },
        { UPGRADE CONNECTION "Sec-WebSocket-Protocol: hermes-gateway-ticket." TICKET "\r\n", false },
        { UPGRADE CONNECTION "Sec-WebSocket-Protocol: " PROTOCOL ", other\r\n", false },
        { UPGRADE "Connection: notupgrade\r\n" SUBPROTOCOL, false },
        { UPGRADE "Connection: Upgrade,,keep-alive\r\n" SUBPROTOCOL, false },
        { GOOD_FIELDS "Connection: keep-alive\r\n", false },
        { GOOD_FIELDS "Sec-WebSocket-Extensions: permessage-deflate\r\n", false },
        { GOOD_FIELDS "Transfer-Encoding: chunked\r\n", false },
        { GOOD_FIELDS "Content-Length: 0\r\n", false },
        { GOOD_FIELDS "X-Other: okay\r\n folded\r\n", false },
        { GOOD_FIELDS "X-Other : before-colon\r\n", false },
        { GOOD_FIELDS "X-Other: before\nafter\r\n", false },
        { GOOD_FIELDS "X-Other: before\x01" "after\r\n", false },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char proof[29];
        gateway_stream_t *s = start(&m, proof);
        if (cases[i].wrong_proof) proof[0] = proof[0] == 'A' ? 'B' : 'A';
        assert(!respond(s, "HTTP/1.1 101 Switching Protocols", cases[i].fields, proof, false));
        assert(!gateway_stream_ready(s) && m.calls == 0);
        gateway_stream_free(s);
    }

    char proof[29];
    gateway_stream_t *s = start(&m, proof);
    assert(!respond(s, "HTTP/1.1 403 Forbidden", GOOD_FIELDS, proof, false));
    assert(gateway_stream_status(s) == 403 && !gateway_stream_ready(s));
    gateway_stream_free(s);

    s = start(&m, proof);
    assert(!respond(s, "HTTP/1.1 1010 Invalid", GOOD_FIELDS, proof, false));
    assert(gateway_stream_status(s) == 0);
    gateway_stream_free(s);

    s = start(&m, proof);
    assert(FEED(s, "HTTP/1.1 101 Switching Protocols\r\nX-Oversized: "));
    uint8_t line[1024];
    memset(line, 'a', sizeof(line));
    bool ok = true;
    for (unsigned i = 0; i < 16 && ok; i++) ok = gateway_stream_feed(s, line, sizeof(line));
    assert(!ok && !gateway_stream_ready(s));
    gateway_stream_free(s);

    s = start(&m, proof);
    assert(FEED(s, "HTTP/1.1 101 Switching Protocols\r\n" GOOD_FIELDS));
    ok = true;
    for (unsigned i = 0; i < 1024 && ok; i++) ok = FEED(s, "X-Metadata: unknown\r\n");
    assert(!ok && !gateway_stream_ready(s));
    gateway_stream_free(s);
}

static void assert_client_frame(gateway_stream_t *s, uint8_t opcode,
                                const char *expected, size_t len, bool closes)
{
    size_t n;
    const uint8_t *out = gateway_stream_output(s, &n);
    assert(out && n >= 6 && out[0] == (0x80 | opcode));
    size_t off = 2;
    if (len < 126) {
        assert(out[1] == (uint8_t)(0x80 | len));
    } else {
        assert(out[1] == 0xfe && n >= 8);
        assert(((size_t)out[2] << 8 | out[3]) == len);
        off += 2;
    }
    assert(n == off + 4 + len);
    for (size_t i = 0; i < len; i++) assert((out[off + 4 + i] ^ out[off + i % 4]) == (uint8_t)expected[i]);
    assert(gateway_stream_written(s, n) != closes);
}

static void protocol_control_can_preempt_an_unsent_action(void)
{
    messages_t m = {"ab", 2, 0, true};
    gateway_stream_t *s = open_stream(&m);
    assert(gateway_stream_send(s, "old", 3));
    assert(FEED(s, "\x01\x01" "a\x89\x01p"));
    assert(gateway_stream_receiving(s) && gateway_stream_yield(s));
    assert_client_frame(s, 10, "p", 1, false);
    assert(FEED(s, "\x80\x01" "b"));
    assert(!gateway_stream_receiving(s) && m.calls == 1);
    assert(gateway_stream_send(s, "old", 3));
    assert(FEED(s, "\x88\x00"));
    assert(gateway_stream_closing(s) && gateway_stream_yield(s));
    assert_client_frame(s, 8, "", 0, true);
    gateway_stream_free(s);
}

static void split_control_and_utf8_survive_pending_output(void)
{
    const char expected[] = "ab\xe2\x82\xac";
    messages_t m = {expected, sizeof(expected) - 1, 0, true};
    gateway_stream_t *s = open_stream(&m);
    assert(gateway_stream_send(s, "old", 3));
    assert(!gateway_stream_send(s, "new", 3));
    size_t n;
    const uint8_t *out = gateway_stream_output(s, &n);
    assert(n == 9);
    uint8_t queued[9];
    memcpy(queued, out, sizeof(queued));

    assert(FEED(s, "\x01\x03" "ab\xe2\x89"));
    assert(FEED(s, "\x02p"));
    assert(m.calls == 0);
    assert(FEED(s, "q\x89\x01r\x80\x02\x82"));
    assert(m.calls == 0);
    assert(FEED(s, "\xac"));
    assert(m.calls == 1);
    assert(gateway_stream_output(s, &n) == out && n == sizeof(queued));
    assert(memcmp(out, queued, sizeof(queued)) == 0);
    assert_client_frame(s, 1, "old", 3, false);
    assert_client_frame(s, 10, "r", 1, false);
    assert(!gateway_stream_output(s, &n) && n == 0);

    assert(FEED(s, "\x8a\x01z"));
    assert(!gateway_stream_output(s, &n));
    assert(FEED(s, "\x88\x02\x03"));
    assert(gateway_stream_ready(s));
    assert(FEED(s, "\xe8"));
    assert(!gateway_stream_ready(s) && !gateway_stream_send(s, "late", 4));
    assert_client_frame(s, 8, "\x03\xe8", 2, true);
    assert(!gateway_stream_output(s, &n));
    gateway_stream_free(s);
}

static void rejects_invalid_server_frames(void)
{
    static const struct { const char *bytes; size_t len; } cases[] = {
        {"\x81\x80", 2},                         // Servers never mask.
        {"\xc1\x00", 2},                         // No negotiated RSV bits.
        {"\x82\x00", 2},                         // Only text and control.
        {"\x80\x00", 2},                         // Unsolicited continuation.
        {"\x01\x00\x81\x00", 4},                 // New text during a fragment.
        {"\x09\x00", 2},                         // Fragmented control.
        {"\x89\x7e", 2},                         // Extended control length.
        {"\x81\x7e\x00\x7d", 4},                 // Noncanonical 16-bit length.
        {"\x81\x7f\x00\x00\x00\x00\x00\x00\x00\x7e", 10},
        {"\x81\x7f\x80\x00\x00\x00\x00\x00\x00\x00", 10},
        {"\x81\x7f\x00\x00\x00\x00\x00\x04\x00\x01", 10}, // >256 KiB.
        {"\x81\x01\x00", 3},                     // Callback consumes JSON text.
        {"\x81\x02\xc0\xaf", 4},                 // Overlong UTF-8.
        {"\x81\x03\xed\xa0\x80", 5},             // UTF-8 surrogate.
        {"\x81\x04\xf4\x90\x80\x80", 6},         // Past U+10FFFF.
        {"\x01\x01\xe2\x80\x00", 5},             // Missing UTF-8 tails at FIN.
        {"\x88\x01\x03", 3},                     // Partial close code.
        {"\x88\x02\x03\xed", 4},                 // Reserved wire code 1005.
        {"\x88\x02\x03\xf2", 4},                 // Client-only code 1010.
        {"\x88\x03\x03\xe8\xff", 5},             // Invalid UTF-8 in close reason.
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        messages_t m = {0};
        gateway_stream_t *s = open_stream(&m);
        bool ok = true;
        for (size_t j = 0; j < cases[i].len && ok; j++) {
            ok = gateway_stream_feed(s, (const uint8_t *)cases[i].bytes + j, 1);
        }
        assert(!ok && !gateway_stream_ready(s) && m.calls == 0);
        gateway_stream_free(s);
    }
}

static void bounds_and_reports_large_messages(void)
{
    const size_t limit = 256u * 1024u;
    messages_t m = {NULL, limit, 0, true};
    gateway_stream_t *s = open_stream(&m);
    char data[4097];
    memset(data, 'x', sizeof(data));
    assert(!gateway_stream_send(s, data, sizeof(data)));
    assert(!gateway_stream_send(s, "x\0y", 3));
    assert(!gateway_stream_send(s, "\xf0\x80\x80\x80", 4));
    assert(gateway_stream_send(s, data, 4096));
    assert_client_frame(s, 1, data, 4096, false);
    for (unsigned pass = 0; pass < 2; pass++) {
        assert(FEED(s, "\x01\x7f\x00\x00\x00\x00\x00\x04\x00\x00"));
        for (size_t i = 0; i < limit; i += 4096) {
            assert(gateway_stream_feed(s, (const uint8_t *)data, 4096));
        }
        assert(m.calls == 0);
        if (pass == 0) {
            assert(FEED(s, "\x80\x00"));
            assert(m.calls == 1);
            m.calls = 0;
        } else {
            assert(!FEED(s, "\x80\x01")); // Cumulative bound, not only a per-frame bound.
            assert(m.calls == 0);
        }
    }
    gateway_stream_free(s);
}

static void dispatches_coalesced_upgrade_and_frame(void)
{
    const char expected[] = "ready";
    messages_t m = {expected, sizeof(expected) - 1, 0, false};
    char proof[29];
    gateway_stream_t *s = start(&m, proof);
    char data[512];
    int n = snprintf(data, sizeof(data), "HTTP/1.1 101 Switching Protocols\r\n" GOOD_FIELDS
                                        "Sec-WebSocket-Accept: %s\r\n\r\n\x81\x05" "ready", proof);
    assert(n > 0 && (size_t)n < sizeof(data));
    assert(!gateway_stream_feed(s, (const uint8_t *)data, (size_t)n));
    assert(m.calls == 1 && !gateway_stream_ready(s));
    gateway_stream_free(s);
}

int main(void)
{
    assert(psa_crypto_init() == PSA_SUCCESS);
    rejects_unsafe_handshakes();
    split_control_and_utf8_survive_pending_output();
    protocol_control_can_preempt_an_unsent_action();
    rejects_invalid_server_frames();
    bounds_and_reports_large_messages();
    dispatches_coalesced_upgrade_and_frame();
    return 0;
}
