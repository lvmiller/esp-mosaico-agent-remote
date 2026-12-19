// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "vpn_time.h"
#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int server;
static struct sockaddr_in client;
static uint8_t reply[49];

static bool query_time(void)
{
    server = socket(AF_INET, SOCK_DGRAM, 0);
    assert(server >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    assert(!bind(server, (struct sockaddr *)&addr, len));
    assert(!getsockname(server, (struct sockaddr *)&addr, &len));
    assert(vpn_time_send("127.0.0.1", ntohs(addr.sin_port), UINT64_C(0x0123456789abcdef)));
    struct pollfd p = {.fd = server, .events = POLLIN};
    assert(poll(&p, 1, 1000) == 1);
    uint8_t request[49];
    assert(recvfrom(server, request, sizeof request, 0, (struct sockaddr *)&client, &len) == 48);
    assert(request[0] == 0x23 && !memcmp(request + 1, (uint8_t[39]){0}, 39));
    memset(reply, 0, sizeof reply);
    reply[0] = 0x24;
    reply[1] = 2;
    memcpy(reply + 24, request + 40, 8);
    return true;
}

static void stamp(uint32_t seconds)
{
    uint32_t wire = htonl(seconds);
    memcpy(reply + 32, &wire, 4);
    memcpy(reply + 40, &wire, 4);
    reply[36] = 0x40;
    reply[44] = 0x80;
}

static void answer(size_t length)
{
    assert(sendto(server, reply, length, 0, (struct sockaddr *)&client, sizeof client) == (ssize_t)length);
    close(server);
}
