// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "gateway.h"
#include "rpc_json.h"

#define GATEWAY_MINT_LINE "{\"id\":1,\"purpose\":\"interactive\"}\n"
typedef struct {
    gateway_status_t state;
    app_ssh_command_t command;
    bool start, native_http;
    uint64_t expires, since;
    hm_scope_t scope;
    char authority[32], ticket[1025];
    const char *loopback;
    uint16_t port;
    json_t tokens[512];
} gateway_auth_t;
void gateway_auth_init(gateway_auth_t *a, bool start, uint64_t now);
gateway_status_t gateway_auth_line(gateway_auth_t *a, char *line, uint64_t now);
gateway_status_t gateway_auth_serve(const gateway_auth_t *a, const json_t *hello);
bool gateway_ticket_valid(const char *ticket);
