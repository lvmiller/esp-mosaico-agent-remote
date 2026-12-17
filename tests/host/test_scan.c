// SPDX-License-Identifier: Apache-2.0
#include <assert.h>
#include <string.h>

#include "scan_private.h"

static void test_cancel_discards_late_completion(void)
{
    scan_state_t scan = {0};
    char out[APP_SCAN_MAX + 1] = "untouched";
    assert(scan_state_begin(&scan));
    assert(!scan_state_begin(&scan));
    assert(scan_state_poll(&scan, out) == APP_SCAN_WAIT);
    scan_state_cancel(&scan);
    scan_state_cancel(&scan);
    assert(!scan_state_idle(&scan));
    assert(!scan_state_begin(&scan));

    // The worker decoded something before it saw cancellation. Its final
    // transition occurs only after returning the frame and deleting the camera.
    scan_state_finish(&scan, APP_SCAN_FOUND, "stale", 5);
    assert(scan_state_idle(&scan));
    assert(scan_state_begin(&scan));
    assert(scan_state_poll(&scan, out) == APP_SCAN_WAIT);
    assert(strcmp(out, "untouched") == 0);
    scan_state_finish(&scan, APP_SCAN_FOUND, "current", 7);
    assert(scan_state_idle(&scan));
    assert(scan_state_poll(&scan, out) == APP_SCAN_FOUND);
    assert(strcmp(out, "current") == 0);
    assert(scan_state_poll(&scan, out) == APP_SCAN_WAIT);
}

static void test_terminal_result_not_reused(void)
{
    scan_state_t scan = {0};
    char out[APP_SCAN_MAX + 1] = "untouched";
    assert(scan_state_begin(&scan));
    scan_state_finish(&scan, APP_SCAN_FOUND, "expired", 7);
    scan_state_cancel(&scan);
    assert(scan_state_idle(&scan));
    assert(scan_state_poll(&scan, out) == APP_SCAN_WAIT);
    assert(strcmp(out, "untouched") == 0);

    assert(scan_state_begin(&scan));
    scan_state_finish(&scan, APP_SCAN_INVALID, NULL, 0);
    assert(scan_state_begin(&scan));  // The prior scan is released but unpolled.
    assert(scan_state_poll(&scan, out) == APP_SCAN_WAIT);
    scan_state_finish(&scan, APP_SCAN_UNAVAILABLE, NULL, 0);
    assert(scan_state_idle(&scan));
    assert(scan_state_poll(&scan, out) == APP_SCAN_UNAVAILABLE);
    assert(scan_state_poll(&scan, out) == APP_SCAN_WAIT);
}

static void test_only_printable_ascii_within_length_limit(void)
{
    static const uint8_t embedded_nul[] = {'a', 0, 'b'};
    static const uint8_t non_ascii[] = {0x20, 0x80};
    static const uint8_t delete_byte[] = {0x7f};
    static const uint8_t control[] = {'a', '\n'};
    uint8_t payload[193];
    memset(payload, 'a', sizeof(payload));
    payload[0] = 0x20;
    payload[191] = 0x7e;
    assert(scan_payload_valid(payload, 1));
    assert(scan_payload_valid(payload, 192));
    assert(!scan_payload_valid(payload, 193));
    assert(!scan_payload_valid(payload, 0));
    assert(!scan_payload_valid(embedded_nul, sizeof(embedded_nul)));
    assert(!scan_payload_valid(non_ascii, sizeof(non_ascii)));
    assert(!scan_payload_valid(delete_byte, sizeof(delete_byte)));
    assert(!scan_payload_valid(control, sizeof(control)));
}

static void test_uyvy_uses_luma_and_stride(void)
{
    static const uint8_t uyvy[] = {
        77, 12, 88, 13, 77, 34, 88, 35, 99, 99,
        77, 14, 88, 15, 77, 36, 88, 37, 99, 99,
        77, 56, 88, 57, 77, 78, 88, 79, 99, 99,
        77, 58, 88, 59, 77, 80, 88, 81,
    };
    static const uint8_t expected[] = {12, 34, 56, 78};
    uint8_t gray[sizeof(expected)];
    assert(scan_copy_luma(gray, uyvy, sizeof(uyvy), 4, 4, 10));
    assert(memcmp(gray, expected, sizeof(expected)) == 0);
    assert(!scan_copy_luma(gray, uyvy, sizeof(uyvy) - 1, 4, 4, 10));
    assert(!scan_copy_luma(gray, uyvy, sizeof(uyvy), 4, 4, 6));
}

static void test_viewfinder_field_and_leases(void)
{
    static uint8_t luma[360][640];
    static scan_buffer_t buffers[2];
    scan_state_t scan = {0};
    assert(scan_state_begin(&scan));
    scan_buffer_t *first = &buffers[0], *second = &buffers[1];
    first->owners = second->owners = 1;

    // A clockwise-mounted sensor puts the scene's top left at raw top right.
    // Four distinct corners catch cropping, mirroring and reversed rotation.
    luma[0][0] = 255;
    luma[0][639] = 128;
    luma[359][0] = 64;
    luma[359][639] = 32;
    luma[50][539] = 192;
    scan_scale_preview(first, &luma[0][0]);
    const unsigned bottom = APP_SCAN_HEIGHT - 1, right = APP_SCAN_WIDTH - 1;
    assert(first->pixels[0][0] == 0x8410 && first->pixels[0][right] == 0x2104);
    assert(first->pixels[bottom][0] == 0xffff && first->pixels[bottom][right] == 0x4208);
    assert(first->pixels[60][30] == 0xc618);
    // The guides belong to the viewfinder, not the decoder input.
    assert(first->pixels[92][8] != 0 && luma[14][485] == 0);

    scan.pending = first;
    assert(!scan_writable(&scan, first));
    assert(scan_take(&scan) == first && !scan_take(&scan));
    assert(!scan_writable(&scan, first) && scan_writable(&scan, second));
    scan.pending = second;
    scan_state_cancel(&scan);
    assert(!scan_take(&scan) && !scan_writable(&scan, second));
    // A late renderer release cannot expose pixels to a new scan.
    assert(!scan_drop(first) && scan_drop(second));
    scan_state_finish(&scan, APP_SCAN_UNAVAILABLE, NULL, 0);
    assert(scan_state_begin(&scan) && !scan_take(&scan));
    assert(scan_drop(first));
}

int main(void)
{
    scan_state_t scan = {0};
    char out[APP_SCAN_MAX+1];
    assert(scan_state_begin(&scan));
    scan_state_fault(&scan);
    assert(scan.fault && !scan_state_idle(&scan));
    scan_state_finish(&scan, APP_SCAN_FOUND, "discard", 7);
    assert(scan_state_idle(&scan) && scan_state_poll(&scan,out)==APP_SCAN_WAIT);
    assert(!scan_state_begin(&scan));
    test_cancel_discards_late_completion();
    test_terminal_result_not_reused();
    test_only_printable_ascii_within_length_limit();
    test_uyvy_uses_luma_and_stride();
    test_viewfinder_field_and_leases();
    return 0;
}
