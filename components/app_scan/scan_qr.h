// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "quirc.h"
#include "scan_private.h"

typedef struct {
    struct quirc_code code;
    struct quirc_data data;
} scan_qr_work_t;

static inline app_scan_result_t scan_decode(const struct quirc *qr, scan_qr_work_t *work,
                                             char *payload, size_t *length)
{
    const int count = quirc_count(qr);
    if (count == 0) return APP_SCAN_WAIT;
    if (count != 1) return APP_SCAN_INVALID;
    quirc_extract(qr, 0, &work->code);
    quirc_decode_error_t err = quirc_decode(&work->code, &work->data);
    if (err == QUIRC_ERROR_DATA_ECC) {
        // Quirc's mirror retry requires a grid whose size is already valid.
        quirc_flip(&work->code);
        err = quirc_decode(&work->code, &work->data);
    }
    // A detected but optically unreadable QR may decode in another frame.
    if (err != QUIRC_SUCCESS) return APP_SCAN_WAIT;
    if (!scan_payload_valid(work->data.payload, work->data.payload_len)) return APP_SCAN_INVALID;
    *length = (size_t)work->data.payload_len;
    memcpy(payload, work->data.payload, *length);
    return APP_SCAN_FOUND;
}
