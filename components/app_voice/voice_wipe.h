// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stddef.h>
#include <stdint.h>

static inline void voice_wipe(void *memory, size_t bytes)
{
    volatile uint8_t *p = memory;
    while (bytes--) {
        *p++ = 0;
    }
}
