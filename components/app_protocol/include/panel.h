// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "remote.h"

// Value types shared by the GSP dispatcher and one worker. No borrowed pointers.
typedef enum { PANEL_LIST, PANEL_DETAIL, PANEL_INPUT, PANEL_REVIEW, PANEL_WAIT, PANEL_RESULT,
               PANEL_QR, PANEL_SCAN, PANEL_LOGIN_QR } panel_kind_t;
typedef enum { PANEL_PRIMARY, PANEL_SECONDARY, PANEL_BACK, PANEL_TEXT, PANEL_TAB, PANEL_PAGE, PANEL_SELECT,
               PANEL_DICTATE, PANEL_HOLD } panel_key_t;
typedef struct {
    remote_id_t id;
    uint64_t revision, updated_ms;
    remote_status_t status;
    char title[REMOTE_HOST_LABEL], origin[112];
} panel_row_t;
typedef struct {
    uint64_t epoch, token;
    unsigned online, attention;
    panel_kind_t kind;
    remote_tab_t tab;
    unsigned page, pages;
    panel_row_t rows[3];
    char heading[24], subject[56], destination[96], foot[48];
    char primary[20], secondary[20], body[3584];
    // Only reply editors offer dictation. Never a vault field, search or decision.
    char reply[512];
    bool hold;
    bool network_start, network_pending;
    bool ticking_utc;
    uint64_t recording_since;
    uint64_t qr_id, qr_deadline; // Private canvas metadata only.
} panel_t;
typedef struct {
    uint64_t epoch, token;
    panel_key_t key;
    unsigned value;
    char text[REMOTE_TEXT+1];
} panel_input_t;
