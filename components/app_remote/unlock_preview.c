// SPDX-License-Identifier: Apache-2.0
#include "dashboard.h"
#include <string.h>

// Direct draw only: no passphrase string in a GSP bind, update queue or font
// cache. Each printable ASCII glyph has five columns, top pixel in bit 0.
// The dotted space and slashed zero make otherwise ambiguous input visible.
static const uint8_t glyphs[95][5] = {
    {0,0,8,0,0}, {0,0,95,0,0}, {0,7,0,7,0}, {20,127,20,127,20}, // space ! " #
    {36,42,127,42,18}, {35,19,8,100,98}, {54,73,85,34,80}, {0,0,7,0,0},
    {0,28,34,65,0}, {0,65,34,28,0}, {20,8,62,8,20}, {8,8,62,8,8},
    {0,80,48,0,0}, {8,8,8,8,8}, {0,96,96,0,0}, {32,16,8,4,2},
    {62,81,73,69,62}, {0,66,127,64,0}, {66,97,81,73,70}, {34,65,73,73,54}, // 0-3
    {24,20,18,127,16}, {39,69,69,69,57}, {60,74,73,73,48}, {1,113,9,5,3},
    {54,73,73,73,54}, {6,73,73,41,30}, {0,54,54,0,0}, {0,86,54,0,0},
    {8,20,34,65,0}, {20,20,20,20,20}, {0,65,34,20,8}, {2,1,81,9,6},
    {62,65,93,85,30}, {126,9,9,9,126}, {127,73,73,73,54}, {62,65,65,65,34}, // @ A B C
    {127,65,65,34,28}, {127,73,73,73,65}, {127,9,9,9,1}, {62,65,73,73,122},
    {127,8,8,8,127}, {65,65,127,65,65}, {32,64,65,63,1}, {127,8,20,34,65},
    {127,64,64,64,64}, {127,2,12,2,127}, {127,4,8,16,127}, {62,65,65,65,62},
    {127,9,9,9,6}, {62,65,81,33,94}, {127,9,25,41,70}, {38,73,73,73,50},
    {1,1,127,1,1}, {63,64,64,64,63}, {31,32,64,32,31}, {63,64,56,64,63},
    {99,20,8,20,99}, {7,8,112,8,7}, {97,81,73,69,67}, {0,127,65,65,0},
    {2,4,8,16,32}, {0,65,65,127,0}, {4,2,1,2,4}, {64,64,64,64,64},
    {0,1,2,4,0}, {32,84,84,84,120}, {127,72,68,68,56}, {56,68,68,68,32}, // ` a b c
    {56,68,68,72,127}, {56,84,84,84,24}, {8,126,9,1,2}, {12,82,82,82,62},
    {127,8,4,4,120}, {0,68,125,64,0}, {32,64,68,61,0}, {127,16,40,68,0},
    {0,1,63,64,0}, {124,4,24,4,120}, {124,8,4,4,120}, {56,68,68,68,56},
    {124,20,20,20,8}, {8,20,20,24,124}, {124,8,4,4,8}, {72,84,84,84,36},
    {4,63,68,64,32}, {60,64,64,32,124}, {28,32,64,32,28}, {60,64,48,64,60},
    {68,40,16,40,68}, {12,80,80,80,60}, {68,100,84,76,68}, {0,8,54,65,0},
    {0,0,127,0,0}, {0,65,54,8,0}, {8,4,8,16,8}
};

enum { COLUMNS = 32, CELL_W = 13, CELL_H = 18 };
_Static_assert(REMOTE_TEXT == COLUMNS * 4, "Preview must fit the entire unlock field");

// Input, timer and drawing are serialized by the render task. A repaint may
// use only a subrectangle, so index the glyph grid in canvas coordinates.
static void draw(const esp_gsp_canvas_surface_t *area, void *ctx)
{
    const dashboard_t *d = ctx;
    const char *text = d->nav.action.text;
    size_t length = d->nav.view == UNLOCK && d->state.awake && d->nav.reveal_until > d->state.now ? strlen(text) : 0;
    unsigned top = (4 - (length + COLUMNS - 1) / COLUMNS) * CELL_H / 2;
    bool rgb565 = area->pixel_format == ESP_GSP_CANVAS_PIXEL_RGB565;
    for (unsigned row = 0; row < area->height; ++row) {
        uint8_t *dst = (uint8_t *)area->pixels + row * area->stride_bytes;
        unsigned y = area->y + row;
        unsigned line = y >= top ? y - top : 4 * CELL_H;
        unsigned bit = (line % CELL_H) / 2;
        for (unsigned col = 0; col < area->width; ++col) {
            unsigned x = area->x + col, column = (x % CELL_W) / 2;
            unsigned i = line / CELL_H * COLUMNS + x / CELL_W;
            bool ink = i < length && column < 5 && (glyphs[text[i] - ' '][column] & (1U << bit));
            if (rgb565) {
                uint16_t pixel = ink ? 0xf7df : 0x1946;
                memcpy(dst, &pixel, sizeof(pixel));
                dst += sizeof(pixel);
            } else {
                *dst++ = ink ? 251 : 49;
                *dst++ = ink ? 248 : 40;
                *dst++ = ink ? 243 : 28;
            }
        }
    }
}

esp_gsp_err_t unlock_preview(dashboard_t *d, bool visible)
{
    const uint16_t bind = GSP_REMOTE_BIND_PASSWORD_PIXELS;
    if (visible && d->preview_active) return esp_gsp_canvas_invalidate(d->ui, bind);
    if (!visible && !d->preview_active) return ESP_GSP_OK;
    esp_gsp_err_t rc = visible ? esp_gsp_canvas_set_draw_cb(d->ui, bind, draw, d) : esp_gsp_canvas_stop(d->ui, bind);
    if (rc == ESP_GSP_OK) d->preview_active = visible;
    return rc;
}
