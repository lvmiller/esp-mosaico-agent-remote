#pragma once

#include <string.h>

/* Both sources are 64-byte fields; the destinations are 7 and 64 bytes.
 * Do not scan beyond an unterminated field or retain a previous peer's suffix. */
static inline void ml_copy_hostname(char *dest, size_t capacity, const char *source)
{
    const size_t length = strnlen(source, capacity - 1);
    memcpy(dest, source, length);
    memset(dest + length, 0, capacity - length);
}
