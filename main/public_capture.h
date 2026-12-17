// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>

// Development only. Refuse entry while a snapshot or mirror owns the
// public screen. Once closed, capture is unavailable until reboot.
bool public_capture_close(void);
bool public_capture_closed(void);
