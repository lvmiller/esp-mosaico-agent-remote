// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Vault v1 only. After PSA initialization, on the vault worker. The caller
// validates the 12..128-byte passphrase and clears both it and the result.
bool vault_derive_v1(const uint8_t *pass, size_t length, const uint8_t salt[16], uint8_t key[32]);
