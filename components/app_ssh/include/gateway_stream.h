#ifndef GATEWAY_STREAM_H
#define GATEWAY_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct gateway_stream gateway_stream_t;

/* Forwarded SSH byte stream only. Caller initializes PSA Crypto and owns timeouts.
 * The callback borrows mutable, NUL-terminated UTF-8; it must not reenter the
 * stream or retain the buffer. Returning false aborts the stream. */
gateway_stream_t *gateway_stream_new(const char *authority, const char *ticket,
                                     bool (*on_message)(void *, char *, size_t), void *ctx);
void gateway_stream_free(gateway_stream_t *stream);
/* Feed arbitrary byte chunks. On a valid peer Close, stop dispatching and
 * queue the Close response; keep draining output even when no longer ready. */
bool gateway_stream_feed(gateway_stream_t *stream, const uint8_t *data, size_t len);
bool gateway_stream_ready(const gateway_stream_t *stream);
// Do not let an unsent user decision cross a partially received cancellation.
bool gateway_stream_receiving(const gateway_stream_t *stream);
bool gateway_stream_closing(const gateway_stream_t *stream);
// After a read-only pump, retract only a wholly unsent text frame when
// inbound fragments or protocol controls need priority. The owner retains it.
bool gateway_stream_yield(gateway_stream_t *stream);
/* Call only when ready and output is drained. Invalid text or a busy output
 * slot refuses the send without consuming the caller's message. */
bool gateway_stream_send(gateway_stream_t *stream, const char *text, size_t len);
/* Borrow pending bytes until acknowledged, aborted, or freed. */
const uint8_t *gateway_stream_output(const gateway_stream_t *stream, size_t *remaining);
/* False signals teardown, including when the peer's Close reply is fully sent. */
bool gateway_stream_written(gateway_stream_t *stream, size_t n);
/* Parsed HTTP status (also retained after rejection), or zero before a status. */
unsigned gateway_stream_status(const gateway_stream_t *stream);

#endif
