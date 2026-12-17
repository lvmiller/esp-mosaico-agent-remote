// SPDX-License-Identifier: Apache-2.0
#include "app_voice.h"
#include "voice_wipe.h"

#include <string.h>

enum {
    DECIMATION = VOICE_INPUT_HZ / VOICE_PCM_HZ,
    MIN_PCM_BYTES = 2 * VOICE_PCM_HZ * VOICE_MIN_MS / 1000,
    Q15 = 32768,
    FIR_CENTER = VOICE_FIR_TAPS / 2,
};

_Static_assert(VOICE_WAV_MAX == VOICE_WAV_HEADER + 2 * VOICE_PCM_HZ * VOICE_MAX_MS / 1000,
               "WAV capacity must match the sample limit");

// Symmetric 127-tap Blackman-windowed sinc, cutoff 6850 Hz at 48 kHz.
// Quantized coefficients sum to 32768 (unity DC gain); their absolute sum
// is 63220, so even a full-scale input and rounding fit in int32_t.
static const int16_t low_pass[FIR_CENTER + 1] = {
      0,    0,    0,     0,     0,     1,     1,    0,
     -2,   -4,   -2,     3,     7,     7,     0,  -10,
    -15,   -7,   10,    24,    21,    -1,   -30,  -41,
    -19,   25,   60,    52,    -3,   -69,   -93,  -43,
     55,  129,  111,    -4,  -141,  -189,   -89,  107,
    254,  219,   -6,  -272,  -366,  -173,   204,  489,
    426,   -8, -532,  -729,  -356,   416,  1042,  949,
     -9, -1316, -1980, -1104, 1503, 5066,  8140, 9352,
};

static int16_t filtered(const voice_capture_t *capture)
{
    unsigned oldest = capture->cursor;
    unsigned newest = oldest == 0 ? VOICE_FIR_TAPS - 1 : oldest - 1;
    int32_t sum = 0;
    for (unsigned i = 0; i < FIR_CENTER; ++i) {
        const int32_t pair = (int32_t)capture->delay[oldest] + capture->delay[newest];
        sum += pair * low_pass[i];
        if (++oldest == VOICE_FIR_TAPS) oldest = 0;
        newest = newest == 0 ? VOICE_FIR_TAPS - 1 : newest - 1;
    }
    sum += (int32_t)capture->delay[oldest] * low_pass[FIR_CENTER];
    const int32_t pcm = (sum + (sum < 0 ? -Q15 / 2 : Q15 / 2)) / Q15;
    if (pcm < INT16_MIN) return INT16_MIN;
    if (pcm > INT16_MAX) return INT16_MAX;
    return (int16_t)pcm;
}

static void put16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *out, uint32_t value)
{
    put16(out, (uint16_t)value);
    put16(out + 2, (uint16_t)(value >> 16));
}

static mic_status_t discard(voice_capture_t *capture, mic_status_t status)
{
    voice_wipe(capture->wav, capture->capacity);
    voice_wipe(capture, sizeof(*capture));
    capture->status = status;
    return status;
}

bool voice_capture_begin(voice_capture_t *capture, uint8_t *wav, size_t capacity)
{
    *capture = (voice_capture_t){ .status = MIC_ERROR };
    if (!wav || capacity < VOICE_WAV_HEADER) return false;
    capture->wav = wav;
    capture->capacity = capacity < VOICE_WAV_MAX ? capacity : VOICE_WAV_MAX;
    capture->used = VOICE_WAV_HEADER;
    capture->status = MIC_CAPTURING;
    return true;
}

mic_status_t voice_capture_push(voice_capture_t *capture, const int16_t *stereo, size_t frames)
{
    if (capture->status != MIC_CAPTURING) return capture->status;
    for (size_t i = 0; i < frames; ++i) {
        const int32_t mixed = ((int32_t)stereo[0] + stereo[1]) / 2;
        stereo += 2;
        capture->delay[capture->cursor++] = (int16_t)mixed;
        if (capture->cursor == VOICE_FIR_TAPS) capture->cursor = 0;
        if (++capture->phase != DECIMATION) continue;
        capture->phase = 0;
        if (capture->capacity - capture->used < 2) return discard(capture, MIC_ERROR);
        put16(capture->wav + capture->used, (uint16_t)filtered(capture));
        capture->used += 2;
        if (capture->used == VOICE_WAV_MAX) return voice_capture_finish(capture);
    }
    return MIC_CAPTURING;
}

mic_status_t voice_capture_finish(voice_capture_t *capture)
{
    if (capture->status != MIC_CAPTURING) return capture->status;
    const size_t pcm = capture->used - VOICE_WAV_HEADER;
    if (pcm < MIN_PCM_BYTES) return discard(capture, MIC_TOO_SHORT);

    uint8_t *wav = capture->wav;
    memcpy(wav, "RIFF", 4);
    put32(wav + 4, (uint32_t)(capture->used - 8));
    memcpy(wav + 8, "WAVEfmt ", 8);
    put32(wav + 16, 16);
    put16(wav + 20, 1); // PCM
    put16(wav + 22, 1); // mono
    put32(wav + 24, VOICE_PCM_HZ);
    put32(wav + 28, 2 * VOICE_PCM_HZ);
    put16(wav + 32, 2);
    put16(wav + 34, 16);
    memcpy(wav + 36, "data", 4);
    put32(wav + 40, (uint32_t)pcm);
    voice_wipe(capture->delay, sizeof(capture->delay));
    capture->status = MIC_READY;
    return MIC_READY;
}

void voice_capture_discard(voice_capture_t *capture)
{
    (void)discard(capture, MIC_CANCELLED);
}

const uint8_t *voice_capture_wav(const voice_capture_t *capture, size_t *bytes)
{
    const bool ready = capture->status == MIC_READY;
    if (bytes) *bytes = ready ? capture->used : 0;
    return ready ? capture->wav : NULL;
}
