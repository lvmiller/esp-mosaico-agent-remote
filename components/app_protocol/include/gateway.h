// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_ssh.h"
#include "hermes.h"

typedef struct gateway gateway_t;
typedef enum {
    GW_PROBE, GW_ATTACH, GW_SERVE, GW_MINT, GW_DIAL, GW_CONNECTED,
    GW_ABSENT, GW_DENIED, GW_INCOMPATIBLE, GW_REPLACED, GW_EXPIRED, GW_LOST, GW_BUSY
} gateway_status_t;
// Borrow a READY client with a verified server pin. The caller separately
// authorizes starting the gateway; false means attach-only on every connection.
gateway_t *gateway_open(app_ssh_client_t *client, const hm_config_t *config, bool allow_start, uint64_t now);
gateway_status_t gateway_step(gateway_t *link, uint64_t now);
hermes_t *gateway_sessions(gateway_t *link);
// Capture only non-message recovery state before closing an interrupted link.
bool gateway_checkpoint(const gateway_t *link, hm_checkpoint_t *saved);
hm_outcome_t gateway_outcome(const gateway_t *link);
void gateway_close(gateway_t *link);

typedef enum { STT_BUSY, STT_OK, STT_SILENT, STT_DENIED, STT_EXPIRED, STT_INVALID, STT_LOST, STT_TIMEOUT } stt_status_t;
typedef struct { char text[REMOTE_TEXT+1], provider[48]; } stt_result_t;
// Readiness for this exact gateway; restrict to verified/available profiles (index into hm_profile).
bool gateway_can_transcribe(gateway_t *g, unsigned profile);
// Begin one job only; WAV is borrowed until gateway_transcribe_cancel. No retries.
bool gateway_transcribe(gateway_t *g, unsigned profile, const uint8_t *wav, size_t bytes, uint64_t now);
// Progress once on same SSH worker as regular gateway_step, in addition to it.
stt_status_t gateway_transcribe_step(gateway_t *g, uint64_t now, stt_result_t *out);
// Call after success too. Idempotent. Unlink and wipe owned buffers; caller clears WAV.
void gateway_transcribe_cancel(gateway_t *g);
