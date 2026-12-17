// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { HM_MODEL_CAPACITY=32, HM_PROVIDER_ID=65, HM_MODEL_ID=193 };
typedef enum { HM_BILL_UNKNOWN, HM_BILL_API, HM_BILL_CHATGPT, HM_BILL_GROK, HM_BILL_NOUS } hm_billing_t;
typedef enum { HM_MODEL_UNVERIFIED, HM_MODEL_READY, HM_MODEL_SIGN_IN, HM_MODEL_LIMITED, HM_MODEL_AMBIGUOUS } hm_model_state_t;
typedef enum { HM_MODELS_LOADING, HM_MODELS_READY, HM_MODELS_DENIED, HM_MODELS_INCOMPATIBLE, HM_MODELS_FAILED }
    hm_models_state_t;
typedef struct {
    char provider[HM_PROVIDER_ID], model[HM_MODEL_ID];
    hm_billing_t billing;
    hm_model_state_t state;
    // Bind discovery to preflight without retaining URLs or account labels.
    uint8_t endpoint[32], account[32];
} hm_model_t;
typedef struct {
    uint64_t revision, expires;
    unsigned count;
    hm_models_state_t state;
    bool partial;
    hm_model_t rows[HM_MODEL_CAPACITY];
} hm_models_t;

const char *hm_billing_label(hm_billing_t billing);
const char *hm_model_label(hm_model_state_t state);
