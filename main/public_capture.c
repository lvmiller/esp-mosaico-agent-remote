// SPDX-License-Identifier: Apache-2.0
#include "public_capture.h"
#include "esp_display_present.h"
#include "esp_iris.h"
#include <stdatomic.h>

// The Iris protocol task owns stream storage. Never unregister from the
// render task: begin() can be running before Iris marks the stream active.
enum { PUBLIC, CAPTURING, PRIVATE };
static atomic_int gate = PUBLIC;
static esp_iris_screen_backend_t mirror;

bool public_capture_close(void)
{
    int expected = PUBLIC;
    return atomic_compare_exchange_strong(&gate, &expected, PRIVATE) || expected == PRIVATE;
}

bool public_capture_closed(void)
{
    return atomic_load(&gate) == PRIVATE;
}

static esp_err_t begin(const esp_iris_media_desc_t *request, esp_iris_media_desc_t *actual,
                       uint32_t *size, void *ctx)
{
    int expected = PUBLIC;
    if (!atomic_compare_exchange_strong(&gate, &expected, CAPTURING)) return ESP_ERR_INVALID_STATE;
    esp_err_t rc = mirror.begin(request, actual, size, ctx);
    if (rc != ESP_OK) atomic_store(&gate, PUBLIC);
    return rc;
}

static void end(void *ctx)
{
    if (atomic_load(&gate) != CAPTURING) return;
    mirror.end(ctx);
    atomic_store(&gate, PUBLIC);
}

extern esp_err_t __real_esp_iris_screen_register(const esp_iris_screen_backend_t *backend);
esp_err_t __wrap_esp_iris_screen_register(const esp_iris_screen_backend_t *backend)
{
    // Single registration at boot, before starting the dashboard.
    if (!backend || !backend->begin || !backend->read || !backend->end) return ESP_ERR_INVALID_ARG;
    if (mirror.begin || public_capture_closed()) return ESP_ERR_INVALID_STATE;
    mirror = *backend;
    esp_iris_screen_backend_t guarded = mirror;
    guarded.begin = begin;
    guarded.end = end;
    return __real_esp_iris_screen_register(&guarded);
}

// Keep private pixels out of the mirror's PSRAM shadow as well as USB.
// The upstream observer forwards public frames to the same real presenter.
typedef esp_err_t submit_fn(esp_display_presenter_t *, const esp_display_presenter_buffer_t *,
                            const esp_display_present_area_t *, size_t);
extern submit_fn __real_esp_display_presenter_submit_buffer, public_mirror_submit;
esp_err_t __wrap_esp_display_presenter_submit_buffer(esp_display_presenter_t *presenter,
    const esp_display_presenter_buffer_t *buffer, const esp_display_present_area_t *area, size_t stride)
{
    submit_fn *submit = public_capture_closed() ? __real_esp_display_presenter_submit_buffer : public_mirror_submit;
    return submit(presenter, buffer, area, stride);
}
