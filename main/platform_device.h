// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_remote.h"

// Start once after GSP and optional development capture. Lives until reboot.
const app_remote_port_t *platform_device_start(void);
