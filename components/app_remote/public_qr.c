// SPDX-License-Identifier: Apache-2.0
#include "dashboard.h"
#include "src/libs/qrcode/qrcodegen.h"
#include <string.h>

// Version 5-M fits the 80-byte Ed25519 line. 37 modules plus a four-module
// quiet zone on each edge, six physical pixels per module, no interpolation.
enum { VERSION = 5, SCALE = 6, MARGIN = 4 };
_Static_assert(qrcodegen_BUFFER_LEN_FOR_VERSION(VERSION) == sizeof(((dashboard_t *)0)->qr), "QR buffer size");

static void draw(const esp_gsp_canvas_surface_t *area, void *ctx)
{
    const dashboard_t *d = ctx;
    unsigned bpp = area->pixel_format == ESP_GSP_CANVAS_PIXEL_RGB565 ? 2 : 3;
    for (unsigned row = 0; row < area->height; ++row) {
        uint8_t *dst = (uint8_t *)area->pixels + row * area->stride_bytes;
        int y = (area->y + (int)row) / SCALE - MARGIN;
        for (int x = area->x; x < area->x + area->width;) {
            int end = (x / SCALE + 1) * SCALE;
            if (end > area->x + area->width) end = area->x + area->width;
            size_t bytes = (end - x) * bpp;
            bool ink = d->qr_token && qrcodegen_getModule(d->qr, x / SCALE - MARGIN, y);
            memset(dst, ink ? 0 : 255, bytes);
            dst += bytes;
            x = end;
        }
    }
}

esp_gsp_err_t public_qr(dashboard_t *d, bool visible)
{
    const uint16_t bind = GSP_REMOTE_BIND_KEY_PIXELS;
    if (!visible) {
        if (!d->qr_token) return ESP_GSP_OK;
        esp_gsp_err_t rc = esp_gsp_canvas_stop(d->ui, bind);
        if (rc == ESP_GSP_OK) {
            d->qr_token = 0;
            remote_clear(d->qr, sizeof(d->qr));
        }
        return rc;
    }
    if (d->qr_token == d->panel.token) return ESP_GSP_OK;
    uint8_t scratch[sizeof(d->qr)];
    bool ok = qrcodegen_encodeText(d->panel.body, scratch, d->qr, qrcodegen_Ecc_MEDIUM,
                                   VERSION, VERSION, qrcodegen_Mask_AUTO, false);
    remote_clear(scratch, sizeof(scratch));
    if (!ok) return ESP_GSP_ERR_INVALID_ARG;
    esp_gsp_err_t rc = d->qr_token ? esp_gsp_canvas_invalidate(d->ui, bind) :
                       esp_gsp_canvas_set_draw_cb(d->ui, bind, draw, d);
    if (rc == ESP_GSP_OK) d->qr_token = d->panel.token;
    return rc;
}
