#include <assert.h>
#include <string.h>

#include "ml_hostname.h"

int main(void)
{
    char peer[64];
    char update[64];
    char display[7];
    memset(update, 'x', sizeof(update)); /* No terminator in a full incoming field. */
    ml_copy_hostname(peer, sizeof(peer), update);
    assert(memcmp(peer, update, 63) == 0 && peer[63] == '\0');
    ml_copy_hostname(display, sizeof(display), peer);
    assert(memcmp(display, "xxxxxx", sizeof(display)) == 0);
    ml_copy_hostname(display, sizeof(display), "studio");
    assert(strcmp(display, "studio") == 0);
    ml_copy_hostname(peer, sizeof(peer), "mac");
    assert(strcmp(peer, "mac") == 0 && peer[4] == '\0' && peer[62] == '\0');
    ml_copy_hostname(display, sizeof(display), "");
    assert(display[0] == '\0' && display[5] == '\0');
    return 0;
}
