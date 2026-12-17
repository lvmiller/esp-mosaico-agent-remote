// SPDX-License-Identifier: Apache-2.0
#include "public_capture.h"

// Exercise the actual pinned GSP mirror and its host allocator/presenter.
// The device linker redirects the same two calls via --wrap.
#define main mirror_lifecycle
#define esp_iris_screen_register __real_esp_iris_screen_register
#include "mirror_lifecycle_test.c"
#undef esp_iris_screen_register
#undef main

int main(void)
{
    assert(mirror_lifecycle()==0);
    esp_iris_media_desc_t actual;
    uint32_t size;
    void *owner=registered_backend.user_ctx;
    assert(registered_backend.begin(NULL,&actual,&size,owner)==ESP_OK);
    // Iris hasn't published its capture.active flag yet. The admission
    // decision must already exclude private display entry at this point.
    assert(!public_capture_close() && !public_capture_closed());
    registered_backend.end(owner);
    assert(public_capture_close() && public_capture_closed());
    memset(repaint_frame,0x37,sizeof(repaint_frame));
    unsigned before=present_calls;
    assert(present_rows(0,BSP_LCD_V_RES-1)==ESP_OK && present_calls==before+1);
    assert(registered_backend.begin(NULL,&actual,&size,owner)==ESP_ERR_INVALID_STATE);
    registered_backend.end(owner); // Late cleanup must not reopen the gate.
    assert(public_capture_close() && public_capture_closed());
    assert(registered_backend.begin(NULL,&actual,&size,owner)==ESP_ERR_INVALID_STATE);
    assert(active_bytes==IDLE_BYTES);
    return 0;
}
