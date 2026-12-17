// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "rpc_json.h"

bool cx_workspace(const char *path);
// Return a complete JSON params object or -1. The caller generates a fresh
// profile ID per thread so other config layers cannot extend a known name.
int cx_thread_params(char *out, size_t capacity, const char *workspace, const char *model, const char *profile);
bool cx_thread_valid(const json_t *result, const char *workspace, const char *model, const char *profile);
int cx_turn_params(char *out, size_t capacity, const char *workspace, const char *model,
                   const char *thread, const char *text);
