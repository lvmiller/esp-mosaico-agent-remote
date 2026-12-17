// SPDX-License-Identifier: Apache-2.0
#include "app_ssh.h"
#include "ram_test.h"

#include <stdio.h>

int main(void)
{
    if (!app_ssh_init()) return 1;
    // A surviving selector or bank prevents fresh creation on the second run.
    for (int i = 0; i < 2; ++i) {
        ram_result_t r;
        const char *failure = ram_test_run(&r);
        if (failure || !r.wrong_rejected || r.imported != 2 || !r.create_us || !r.reject_us ||
                !r.unlock_us || !r.generate_us || !r.import_us) {
            fprintf(stderr, "RAM run %d failed: %s\n", i, failure ? failure : "incomplete evidence");
            return 1;
        }
    }
    puts("Two fresh encrypted vaults: incorrect passwords rejected, four Ed25519 identities reimported offline");
    return 0;
}
