// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { VOICE_MIN_MS = 300, VOICE_MAX_MS = 15000, VOICE_WAV_MAX = 480044 };
typedef enum { MIC_HOLD, MIC_RELEASE, MIC_CANCEL } mic_signal_t;
typedef enum { MIC_CAPTURING, MIC_READY, MIC_TOO_SHORT, MIC_CANCELLED, MIC_ERROR } mic_status_t;
typedef struct {
    // Begin one session. The capture worker must check signal before opening
    // the codec and before and after each chunk. No audio before MIC_HOLD.
    bool (*start)(mic_signal_t (*signal)(void));
    // Nonblocking. The buffer remains valid through reset. READY only after
    // release, or the 15s limit; the owner still confirms before upload.
    mic_status_t (*poll)(const uint8_t **wav, size_t *bytes);
    // Synchronous on the SSH worker, never on the UI thread. Cancel a pending
    // capture, wait for the microphone to close and clear all sample storage.
    void (*reset)(void);
} mic_port_t;

// No allocation, recording or codec access until start(). The owner serializes
// start/poll/reset. The signal function runs on the recorder task, so it must
// be nonblocking and synchronize with its producer. Release/cancel must remain
// visible until the owner resets.
const mic_port_t *app_voice_mic(void);

enum {
    VOICE_INPUT_HZ = 48000,
    VOICE_PCM_HZ = 16000,
    VOICE_WAV_HEADER = 44,
    VOICE_FIR_TAPS = 127,
};

// Single-owner, caller-provided storage. Initialize with voice_capture_begin;
// discard any previous recording before starting another in this object.
typedef struct {
    uint8_t *wav;
    size_t capacity;
    size_t used;
    int16_t delay[VOICE_FIR_TAPS];
    unsigned cursor;
    unsigned phase;
    mic_status_t status;
} voice_capture_t;

bool voice_capture_begin(voice_capture_t *capture, uint8_t *wav, size_t capacity);
// Input is interleaved signed 16-bit left/right. Partitions need not be a
// multiple of three frames. A chunk crossing 15 s is trimmed and seals READY.
mic_status_t voice_capture_push(voice_capture_t *capture, const int16_t *stereo, size_t frames);
mic_status_t voice_capture_finish(voice_capture_t *capture);
// Wipes the backing sample storage and filter state, including a sealed WAV.
void voice_capture_discard(voice_capture_t *capture);
// Returns NULL until READY (optional bytes set to zero).
const uint8_t *voice_capture_wav(const voice_capture_t *capture, size_t *bytes);
