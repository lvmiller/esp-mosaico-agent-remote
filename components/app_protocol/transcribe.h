// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "gateway_auth.h"

typedef struct stt_job stt_job_t;

bool stt_profile_valid(const hm_profile_t *profile);
// Borrow the verified endpoint and canonical PCM WAV until stt_free.
stt_job_t *stt_new(const gateway_auth_t *auth, const hm_profile_t *profile,
                   const uint8_t *wav, size_t bytes, uint64_t now);
bool stt_matches(const stt_job_t *job, const hm_profile_t *profile);
stt_status_t stt_step(stt_job_t *job, app_ssh_client_t *client, uint64_t now, stt_result_t *out);
void stt_free(stt_job_t *job);
