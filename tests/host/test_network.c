// SPDX-License-Identifier: Apache-2.0
#include "net_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint32_t clock_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000);
}

static void pause_step(void)
{
    struct timespec ts = {.tv_nsec = 2000000};
    nanosleep(&ts, NULL);
}

// This driver is deliberately loopback-only, including for the VM preflight.
int main(void)
{
    if (!app_ssh_init()) return 1;
    app_ssh_keypair_t identities[2] = {0};
    net_target_t target = {.address = "127.0.0.1"};
    int rc = 1;
    for (unsigned i = 0; i < 2; i++) {
        if (!app_ssh_generate(&identities[i])) goto done;
        puts(identities[i].public_key);
    }
    fflush(stdout);
    for (unsigned i = 0; i < 2; i++) {
        unsigned port;
        if (scanf("%u", &port) != 1 || !port || port > 65535) goto done;
        target.ports[i] = (uint16_t)port;
        for (unsigned j = 0; j < 32; j++) {
            if (scanf("%2hhx", &target.pins[i][j]) != 1) goto done;
        }
    }
    net_result_t r = {0};
    const char *error = net_test_run(&target, identities, clock_ms, pause_step, &r);
    if (identities[0].private_key || identities[1].private_key) goto done;
    printf("%s %u %u %u\n", error ? error : "passed", r.authenticated, r.rounds, r.ssh_error);
    rc = error != NULL;
done:
    for (unsigned i = 0; i < 2; i++) app_ssh_clear_keypair(&identities[i]);
    return rc;
}
