// SPDX-License-Identifier: Apache-2.0
#pragma once

// Load the port once, then let sock_utils supply its own NI_NUMERICHOST.
// AI_NUMERICHOST must keep lwIP's value for the separate getaddrinfo call.
#include "idf_compat.h"
#undef NI_NUMERICHOST
#include "netdb_macros.h"
