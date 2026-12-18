// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "cJSON.h"
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef enum {
    VPN_CONTROL_DENIED, VPN_CONTROL_LOGIN, VPN_CONTROL_PENDING, VPN_CONTROL_APPROVED
} vpn_control_reg_t;

typedef struct {
    // Immutable from start until the coordinator has exited.
    void *owner;
    unsigned ticket;
    vpn_control_reg_t (*registration)(void *, unsigned, const char *, size_t, char [256]);
    bool (*map)(void *, unsigned, const cJSON *, bool);
    void (*ready)(void *, unsigned);
    void (*closing)(void *, unsigned);
    void (*lost)(void *, unsigned);
    void (*end)(void *, unsigned);
    bool (*tick)(void *, unsigned);
} vpn_control_t;

static inline void vpn_live_erase(void *buf, size_t len)
{
    volatile uint8_t *p = buf;
    while (len--) *p++ = 0;
}

static inline bool vpn_json_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

// cJSON allows a suffix and decodes \u0000 to a C-string terminator. Neither
// is acceptable on the control path: validate the entire, bounded record.
static inline cJSON *vpn_control_json(const char *body, size_t len)
{
    if (!body || !len || memchr(body, 0, len)) return NULL;
    bool string = false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = body[i];
        if (ch == '"') string = !string;
        if (ch < 0x20 && (string || !vpn_json_space(ch))) return NULL;
        if (ch != '\\') continue;
        if (!string || ++i == len) return NULL;
        if (strchr("\"\\/bfnrt", body[i])) continue;
        // The pinned decoder also maps invalid hexadecimal escapes to NUL.
        if (body[i] != 'u' || len - i < 5 || !memcmp(body + i + 1, "0000", 4)) return NULL;
        for (int digit = 0; digit < 4; ++digit)
            if (!isxdigit((unsigned char)body[++i])) return NULL;
    }
    if (string) return NULL;
    const char *end;
    cJSON *json = cJSON_ParseWithLengthOpts(body, len, &end, false);
    if (json) {
        while (end < body + len && vpn_json_space(*end)) ++end;
        if (cJSON_IsObject(json) && end == body + len) return json;
        cJSON_Delete(json);
    }
    return NULL;
}

// The pinned Go control endpoint uses HPACK's static indexed :status 200.
// Accept optional table-size updates before it; unknown encodings fail closed.
static inline bool vpn_h2_success(const uint8_t *p, size_t len, uint8_t flags)
{
    if (!(flags & 0x04) || (flags & 0x28)) return false; // no continuation, padding or priority
    while (len && (*p & 0xe0) == 0x20) {
        bool more = (*p++ & 0x1f) == 0x1f;
        --len;
        for (unsigned i = 0; more; ++i) {
            if (!len || i == 5) return false;
            more = (*p++ & 0x80) != 0;
            --len;
        }
    }
    return len && *p == 0x88;
}

// A rejected or unsupported HTTP response is not a transient socket loss.
// Publish the terminal veto before returning to the coordinator's retry loop.
static inline bool vpn_map_headers(const vpn_control_t *control, const uint8_t *p, size_t len,
                                   uint8_t flags, char followup[256])
{
    if (vpn_h2_success(p, len, flags)) return !(flags & 1);
    control->registration(control->owner, control->ticket, NULL, 0, followup);
    return false;
}
#endif
