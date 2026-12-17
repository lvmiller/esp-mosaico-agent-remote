// SPDX-License-Identifier: Apache-2.0
#include "app_voice.h"
#include "voice_ring.h"

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <string.h>

static uint8_t wav[480044];

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int sample_at(size_t i)
{
    const uint8_t *p = wav + 44 + 2 * i;
    const int value = p[0] + 256 * p[1];
    return value >= 32768 ? value - 65536 : value;
}

static void expect_wav(voice_capture_t *capture, size_t samples)
{
    size_t bytes = 0;
    assert(voice_capture_wav(capture, &bytes) == wav);
    assert(bytes == 44 + 2 * samples);
    assert(memcmp(wav, "RIFF", 4) == 0 && le32(wav + 4) == bytes - 8);
    assert(memcmp(wav + 8, "WAVEfmt ", 8) == 0 && le32(wav + 16) == 16);
    assert(le32(wav + 20) == 0x00010001 && le32(wav + 24) == 16000);
    assert(le32(wav + 28) == 32000 && le32(wav + 32) == 0x00100002);
    assert(memcmp(wav + 36, "data", 4) == 0 && le32(wav + 40) == 2 * samples);
}

static void expect_zero(const uint8_t *memory, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i) {
        assert(memory[i] == 0);
    }
}

static mic_status_t feed_constant(voice_capture_t *capture, size_t frames, int16_t left, int16_t right)
{
    int16_t chunk[2 * 241]; // Intentionally not a multiple of the decimation factor.
    for (size_t i = 0; i < sizeof(chunk) / sizeof(chunk[0]); i += 2) {
        chunk[i] = left;
        chunk[i + 1] = right;
    }
    mic_status_t status = MIC_CAPTURING;
    while (frames && status == MIC_CAPTURING) {
        const size_t n = frames < 241 ? frames : 241;
        status = voice_capture_push(capture, chunk, n);
        frames -= n;
    }
    return status;
}

static void minimum_duration_and_silence(void)
{
    voice_capture_t capture;
    size_t bytes = 42;
    assert(voice_capture_begin(&capture, wav, sizeof(wav)));
    assert(feed_constant(&capture, 14399, 2000, -500) == MIC_CAPTURING);
    assert(!voice_capture_wav(&capture, &bytes) && bytes == 0);
    assert(voice_capture_finish(&capture) == MIC_TOO_SHORT);
    assert(!voice_capture_wav(&capture, &bytes) && bytes == 0);
    expect_zero(wav, sizeof(wav));

    assert(voice_capture_begin(&capture, wav, sizeof(wav)));
    assert(feed_constant(&capture, 14399, 0, 0) == MIC_CAPTURING);
    assert(feed_constant(&capture, 1, 0, 0) == MIC_CAPTURING);
    assert(voice_capture_finish(&capture) == MIC_READY);
    expect_wav(&capture, 4800);
    expect_zero(wav + 44, 9600);
    voice_capture_discard(&capture);
}

static void caps_at_fifteen_seconds_and_preserves_polarity(void)
{
    voice_capture_t capture;
    assert(voice_capture_begin(&capture, wav, sizeof(wav)));
    assert(feed_constant(&capture, 719999, -16000, 12000) == MIC_CAPTURING);
    const int16_t overrun[] = {-16000, 12000, 32767, 32767, 32767, 32767};
    assert(voice_capture_push(&capture, overrun, 3) == MIC_READY);
    expect_wav(&capture, 240000);
    assert(sample_at(100) == -2000 && sample_at(239999) == -2000);
    voice_capture_discard(&capture);
    expect_zero(wav, sizeof(wav));
}

static double tone_rms(double hz)
{
    voice_capture_t capture;
    assert(voice_capture_begin(&capture, wav, sizeof(wav)));
    size_t frame = 0;
    for (unsigned i = 0; i < 80; ++i) {
        int16_t chunk[2 * 211];
        for (size_t j = 0; j < 211; ++j, ++frame) {
            const double phase = 6.283185307179586 * hz * (double)frame / 48000.0;
            chunk[2 * j] = (int16_t)lround(20000 * sin(phase));
            chunk[2 * j + 1] = chunk[2 * j];
        }
        assert(voice_capture_push(&capture, chunk, 211) == MIC_CAPTURING);
    }
    assert(voice_capture_finish(&capture) == MIC_READY);
    expect_wav(&capture, 5626);
    double power = 0;
    for (size_t i = 512; i < 4512; ++i) {
        const double sample = sample_at(i);
        power += sample * sample;
    }
    voice_capture_discard(&capture);
    return sqrt(power / 4000);
}

static void rejects_aliases_without_flattening_speech(void)
{
    const double pass = tone_rms(5500);
    assert(pass > 13500 && pass < 14500);
    assert(tone_rms(8100) < pass / 1000);
    assert(tone_rms(10000) < pass / 1000);
    assert(tone_rms(19000) < pass / 1000);
}

static void discard_and_overflow_hide_and_wipe_data(void)
{
    voice_capture_t capture;
    size_t bytes = 42;
    assert(voice_capture_begin(&capture, wav, sizeof(wav)));
    assert(feed_constant(&capture, 20000, 14000, 8000) == MIC_CAPTURING);
    voice_capture_discard(&capture);
    assert(!voice_capture_wav(&capture, &bytes) && bytes == 0);
    expect_zero(wav, sizeof(wav));
    assert(voice_capture_finish(&capture) == MIC_CANCELLED);

    uint8_t short_wav[103];
    memset(short_wav, 0xe5, sizeof(short_wav));
    assert(voice_capture_begin(&capture, short_wav + 1, sizeof(short_wav) - 2));
    assert(feed_constant(&capture, 300, 2000, 2000) == MIC_ERROR);
    assert(!voice_capture_wav(&capture, &bytes) && bytes == 0);
    expect_zero(short_wav + 1, sizeof(short_wav) - 2);
    assert(short_wav[0] == 0xe5 && short_wav[sizeof(short_wav) - 1] == 0xe5);
}

static void test_dma_storage(void)
{
    uint8_t dma[VOICE_BLOCKS][VOICE_BLOCK_BYTES];
    memset(dma, 0x91, sizeof(dma));
    voice_ring_t ring = {0};
    // The input must remain disconnected until every buffer is known.
    for (unsigned i = 0; i < VOICE_BLOCKS; ++i) {
        assert(!voice_ring_complete(&ring));
        voice_ring_observe(&ring, dma[i], sizeof(dma[i]) - 1);
        assert(!voice_ring_complete(&ring));
        voice_ring_observe(&ring, dma[i], sizeof(dma[i]));
        voice_ring_observe(&ring, dma[i], sizeof(dma[i]));
    }
    assert(voice_ring_complete(&ring));
    voice_ring_clear(&ring);
    expect_zero(&dma[0][0], sizeof(dma));
    assert(!voice_ring_complete(&ring));
    voice_ring_observe(&ring, dma[0], sizeof(dma[0]));
    memset(dma[0], 0x62, sizeof(dma[0]));
    voice_ring_clear(&ring);
    expect_zero(dma[0], sizeof(dma[0]));
}

int main(void)
{
    test_dma_storage();
    minimum_duration_and_silence();
    caps_at_fifteen_seconds_and_preserves_polarity();
    rejects_aliases_without_flattening_speech();
    discard_and_overflow_hide_and_wipe_data();
    return 0;
}
