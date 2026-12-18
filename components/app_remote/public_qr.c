// SPDX-License-Identifier: Apache-2.0
#include "dashboard.h"
#include "src/libs/qrcode/qrcodegen.h"
#include <string.h>

// Version 5-M fits the 80-byte Ed25519 line. 37 modules plus a four-module
// quiet zone on each edge, six physical pixels per module, no interpolation.
enum { VERSION = 5, SCALE = 6, MARGIN = 4 };
#ifdef AGENT_REMOTE_MICROLINK_LIVE
// 12-M fits the full 255-byte login URL. Short URLs get larger modules.
enum { MAX_VERSION = 12, CANVAS = 270 };
bool login_visible(const dashboard_t *d)
{
    return d->panel.kind == PANEL_LOGIN_QR && d->state.lock == REMOTE_OPEN &&
           d->state.awake && !d->posted && d->state.now < d->panel.qr_deadline &&
           d->port->login_code && d->port->login_code(d->panel.qr_id, NULL);
}
#else
enum { MAX_VERSION = VERSION };
#endif
_Static_assert(qrcodegen_BUFFER_LEN_FOR_VERSION(MAX_VERSION) == sizeof(((dashboard_t *)0)->qr), "QR buffer size");

static void draw(const esp_gsp_canvas_surface_t *area, void *ctx)
{
    const dashboard_t *d = ctx;
    unsigned bpp = area->pixel_format == ESP_GSP_CANVAS_PIXEL_RGB565 ? 2 : 3;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    int scale = d->qr_scale, inset = d->qr_inset;
#else
    int scale = SCALE, inset = 0;
#endif
    for (unsigned row = 0; row < area->height; ++row) {
        uint8_t *dst = (uint8_t *)area->pixels + row * area->stride_bytes;
        int y = (area->y + (int)row - inset) / scale - MARGIN;
        for (int x = area->x; x < area->x + area->width;) {
            int module = (x - inset) / scale;
            int end = inset + (module + 1) * scale;
            if (end > area->x + area->width) end = area->x + area->width;
            size_t bytes = (end - x) * bpp;
            bool ink = d->qr_token && qrcodegen_getModule(d->qr, module - MARGIN, y);
            memset(dst, ink ? 0 : 255, bytes);
            dst += bytes;
            x = end;
        }
    }
}

esp_gsp_err_t dashboard_qr(dashboard_t *d, bool visible)
{
    const uint16_t bind = GSP_REMOTE_BIND_KEY_PIXELS;
    if (!visible) {
        if (!d->qr_token) return ESP_GSP_OK;
        esp_gsp_err_t rc = esp_gsp_canvas_stop(d->ui, bind);
        remote_clear(d->qr, sizeof(d->qr));
        if (rc == ESP_GSP_OK) d->qr_token = 0;
        return rc;
    }
    if (d->qr_token == d->panel.token) return ESP_GSP_OK;
    uint8_t scratch[sizeof(d->qr)];
    const char *text = d->panel.body;
    int max_version = VERSION;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    char url[256];
    if (d->panel.kind == PANEL_LOGIN_QR) {
        if (!d->port->login_code(d->panel.qr_id, url)) return dashboard_qr(d, false);
        text = url;
        max_version = MAX_VERSION;
    }
#endif
    bool ok = qrcodegen_encodeText(text, scratch, d->qr, qrcodegen_Ecc_MEDIUM,
                                   VERSION, max_version, qrcodegen_Mask_AUTO, false);
    remote_clear(scratch, sizeof(scratch));
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    remote_clear(url, sizeof url);
    if (d->panel.kind == PANEL_LOGIN_QR && !login_visible(d)) {
        remote_clear(d->qr, sizeof d->qr);
        return dashboard_qr(d, false);
    }
    if (ok) {
        unsigned size = qrcodegen_getSize(d->qr) + 2 * MARGIN;
        d->qr_scale = CANVAS / size;
        d->qr_inset = (CANVAS - d->qr_scale * size) / 2;
    }
#endif
    if (!ok) {
        remote_clear(d->qr, sizeof d->qr);
        return ESP_GSP_ERR_INVALID_ARG;
    }
    esp_gsp_err_t rc = d->qr_token ? esp_gsp_canvas_invalidate(d->ui, bind) :
                       esp_gsp_canvas_set_draw_cb(d->ui, bind, draw, d);
    if (rc == ESP_GSP_OK) d->qr_token = d->panel.token;
    else remote_clear(d->qr, sizeof d->qr);
    return rc;
}
