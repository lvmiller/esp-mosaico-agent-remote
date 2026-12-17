// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "voice_wipe.h"
#include <stdbool.h>
#ifdef ESP_PLATFORM
#include "esp_attr.h"
#include "esp_cache.h"
#include "esp_err.h"
#endif

enum { VOICE_BLOCKS = 6, VOICE_BLOCK_FRAMES = 240, VOICE_BLOCK_BYTES = VOICE_BLOCK_FRAMES * 4 };
typedef struct {
    void *blocks[VOICE_BLOCKS];
    unsigned count;
} voice_ring_t;

// Sole writer: RX interrupt during disconnected priming. The worker only
// reads the list with the channel stopped; no slot/format changes thereafter.
static inline __attribute__((always_inline)) void voice_ring_observe(voice_ring_t *ring, void *data, size_t size)
{
    if (!data || size != VOICE_BLOCK_BYTES || ring->count == VOICE_BLOCKS) return;
    for (unsigned i = 0; i < ring->count; ++i) if (ring->blocks[i] == data) return;
    ring->blocks[ring->count++] = data;
}

static inline bool voice_ring_complete(const voice_ring_t *ring)
{
    return ring->count == VOICE_BLOCKS;
}

static inline void voice_ring_clear(voice_ring_t *ring)
{
    while (ring->count) {
        void *block = ring->blocks[--ring->count];
        voice_wipe(block, VOICE_BLOCK_BYTES);
#ifdef ESP_PLATFORM
        if (esp_cache_get_line_size_by_addr(block)) {
            ESP_ERROR_CHECK(esp_cache_msync(block, VOICE_BLOCK_BYTES, ESP_CACHE_MSYNC_FLAG_DIR_C2M));
        }
#endif
        ring->blocks[ring->count] = NULL;
    }
}
