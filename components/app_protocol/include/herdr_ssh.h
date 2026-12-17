// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "app_ssh.h"
#include "herdr.h"

typedef struct herdr_ssh herdr_ssh_t;
// Borrow a fresh adapter and a pinned, READY client on their owning worker.
herdr_ssh_t *herdr_ssh_open(herdr_t *adapter, app_ssh_client_t *client);
// On false, close the link. Never retry a failed stream on this connection.
bool herdr_ssh_step(herdr_ssh_t *link, uint64_t now);
// Discard all content and close both streams before freeing the client.
void herdr_ssh_close(herdr_ssh_t *link);
