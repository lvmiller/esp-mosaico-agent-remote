// SPDX-License-Identifier: Apache-2.0
#include "scan_qr.h"

#include "esp_cache.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mosaico_module_camera.h"

enum {
    CAMERA_WIDTH = 1280,
    CAMERA_HEIGHT = 720,
    FRAME_TIMEOUT_MS = 750,
    RELEASE_RETRY_MS = 250,
    WORKER_STACK_BYTES = 16 * 1024,
};

static portMUX_TYPE scan_lock = portMUX_INITIALIZER_UNLOCKED;
static scan_state_t scan;

static bool scan_requested(void)
{
    portENTER_CRITICAL(&scan_lock);
    const bool requested = scan.phase == SCAN_ACTIVE;
    portEXIT_CRITICAL(&scan_lock);
    return requested;
}

static void scan_finish(app_scan_result_t result, const char *payload, size_t length)
{
    portENTER_CRITICAL(&scan_lock);
    scan_state_finish(&scan, result, payload, length);
    portEXIT_CRITICAL(&scan_lock);
}

static void release_preview(void *ctx)
{
    scan_buffer_t *buf = ctx;
    portENTER_CRITICAL(&scan_lock);
    const bool last = scan_drop(buf);
    portEXIT_CRITICAL(&scan_lock);
    if (last) {
        memset(buf, 0, sizeof(*buf));
        __asm__ volatile ("" : : "r"(buf) : "memory");
        heap_caps_free(buf);
    }
}

bool app_scan_take_preview(app_scan_preview_t *out)
{
    portENTER_CRITICAL(&scan_lock);
    scan_buffer_t *buf = scan_take(&scan);
    portEXIT_CRITICAL(&scan_lock);
    if (!buf) return false;
    *out = (app_scan_preview_t){&buf->pixels[0][0], release_preview, buf};
    return true;
}

static void offer_preview(scan_buffer_t *buffers[2], const uint8_t *gray)
{
    // The worker is the sole producer. Do not wait for a slow display, or
    // hold the spinlock while scaling a frame.
    portENTER_CRITICAL(&scan_lock);
    scan_buffer_t *buf = scan_writable(&scan, buffers[0]) ? buffers[0] :
                         scan_writable(&scan, buffers[1]) ? buffers[1] : NULL;
    portEXIT_CRITICAL(&scan_lock);
    if (!buf) return;
    scan_scale_preview(buf, gray);
    portENTER_CRITICAL(&scan_lock);
    if (scan.phase == SCAN_ACTIVE) scan.pending = buf;
    portEXIT_CRITICAL(&scan_lock);
}

static bool copy_frame(uint8_t *gray, const mosaico_camera_frame_t *frame)
{
    if (frame->pixel_format != V4L2_PIX_FMT_UYVY || frame->width != CAMERA_WIDTH ||
        frame->height != CAMERA_HEIGHT) return false;
    // The frame is CPU-read only and cannot be filled by DMA until requeued.
    if (esp_cache_msync((void *)frame->data, frame->size, ESP_CACHE_MSYNC_FLAG_DIR_M2C |
                       ESP_CACHE_MSYNC_FLAG_INVALIDATE) != ESP_OK) return false;
    return scan_copy_luma(gray, frame->data, frame->size,
                          CAMERA_WIDTH, CAMERA_HEIGHT, frame->bytes_per_line);
}

static app_scan_result_t scan_frames(mosaico_camera_handle_t camera, struct quirc *qr,
                                     scan_qr_work_t *work, mosaico_camera_frame_t *borrowed,
                                     scan_buffer_t *buffers[2], char *payload, size_t *length)
{
    while (scan_requested()) {
        const esp_err_t err = mosaico_camera_get_frame(camera, borrowed);
        if (err == ESP_ERR_INVALID_SIZE) {
            // The BSP already requeued the invalid frame. Try the next one.
            vTaskDelay(1);
            continue;
        }
        if (err != ESP_OK) break;

        uint8_t *gray = quirc_begin(qr, NULL, NULL);
        const bool copied = scan_requested() && copy_frame(gray, borrowed);
        if (mosaico_camera_return_frame(camera, borrowed) != ESP_OK) break;
        borrowed->data = NULL;
        if (!copied || !scan_requested()) break;

        offer_preview(buffers, gray);
        // Quirc uses only its private luminance buffer, not the DMA frame.
        quirc_end(qr);
        if (!scan_requested()) break;
        const app_scan_result_t result = scan_decode(qr, work, payload, length);
        if (result != APP_SCAN_WAIT) return result;
        vTaskDelay(1);
    }
    return APP_SCAN_UNAVAILABLE;
}

static void release_failed(unsigned *attempts)
{
    // The BSP cannot stop DMA until every frame is returned. Retain ownership
    // and keep trying, but never strand the user behind "Locking...".
    if (*attempts < 4 && ++*attempts == 4) {
        portENTER_CRITICAL(&scan_lock);
        scan_state_fault(&scan);
        portEXIT_CRITICAL(&scan_lock);
    }
    vTaskDelay(pdMS_TO_TICKS(*attempts >= 4 ? 1000 : RELEASE_RETRY_MS) + 1);
}

static void scan_worker(void *arg)
{
    (void)arg;
    mosaico_camera_handle_t camera = NULL;
    mosaico_camera_frame_t borrowed = {0};
    struct quirc *qr = NULL;
    scan_qr_work_t *work = NULL;
    scan_buffer_t *buffers[2] = {NULL, NULL};
    char payload[APP_SCAN_MAX];
    unsigned attempts = 0;
    size_t length = 0;
    app_scan_result_t result = APP_SCAN_UNAVAILABLE;

    // The two BSP-supported sensors share this UYVY mode. Require a genuine
    // camera-board descriptor: do not drive DVP pins on unidentified modules.
    mosaico_camera_config_t config = MOSAICO_CAMERA_DEFAULT_CONFIG();
    config.slot = MOSAICO_MODULE_MGR_SLOT_LEFT;
    config.width = CAMERA_WIDTH;
    config.height = CAMERA_HEIGHT;
    config.frame_timeout_ms = FRAME_TIMEOUT_MS;
    if (!scan_requested() || mosaico_camera_new(&config, &camera) != ESP_OK) goto close;
    if (!scan_requested() || mosaico_camera_open(camera) != ESP_OK) goto close;
    if (!scan_requested()) goto close;

    // IDF malloc prefers PSRAM for Quirc's 640x360 image. Also keep the code
    // and payload work area off the internal task stack.
    qr = quirc_new();
    if (!qr || quirc_resize(qr, CAMERA_WIDTH / 2, CAMERA_HEIGHT / 2) != 0) goto close;
    work = heap_caps_malloc(sizeof(*work), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!work) goto close;
    for (unsigned i = 0; i < 2; ++i) {
        buffers[i] = heap_caps_malloc(sizeof(scan_buffer_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!buffers[i]) goto close;
        buffers[i]->owners = 1;
    }
    if (!scan_requested() || mosaico_camera_start_stream(camera) != ESP_OK) goto close;
    result = scan_frames(camera, qr, work, &borrowed, buffers, payload, &length);

close:
    portENTER_CRITICAL(&scan_lock);
    scan.pending = NULL;
    portEXIT_CRITICAL(&scan_lock);
    for (unsigned i = 0; i < 2; ++i) {
        if (buffers[i]) release_preview(buffers[i]);
    }
    if (qr) quirc_destroy(qr);
    heap_caps_free(work);
    // The BSP retains ownership on return/delete failure. Wait and retry
    // teardown rather than advertising idle while DMA or the lease is live.
    if (borrowed.data) {
        while (mosaico_camera_return_frame(camera, &borrowed) != ESP_OK) {
            release_failed(&attempts);
        }
    }
    if (camera) {
        while (mosaico_camera_del(camera) != ESP_OK) {
            result = APP_SCAN_UNAVAILABLE;
            release_failed(&attempts);
        }
    }
    scan_finish(result, payload, length);
    vTaskDelete(NULL);
}

bool app_scan_begin(void)
{
    portENTER_CRITICAL(&scan_lock);
    const bool admitted = scan_state_begin(&scan);
    portEXIT_CRITICAL(&scan_lock);
    if (!admitted) return false;
    // Keep setup and teardown of the camera interrupt on the same core.
    if (xTaskCreatePinnedToCore(scan_worker, "qr_scan", WORKER_STACK_BYTES, NULL,
                                tskIDLE_PRIORITY + 1, NULL, xPortGetCoreID()) != pdPASS) {
        scan_finish(APP_SCAN_UNAVAILABLE, NULL, 0);
    }
    return true;
}

app_scan_result_t app_scan_poll(char out[APP_SCAN_MAX + 1])
{
    portENTER_CRITICAL(&scan_lock);
    const app_scan_result_t result = scan_state_poll(&scan, out);
    portEXIT_CRITICAL(&scan_lock);
    return result;
}

void app_scan_cancel(void)
{
    portENTER_CRITICAL(&scan_lock);
    scan_state_cancel(&scan);
    portEXIT_CRITICAL(&scan_lock);
}

bool app_scan_fault(void)
{
    portENTER_CRITICAL(&scan_lock);
    const bool fault = scan.fault;
    portEXIT_CRITICAL(&scan_lock);
    return fault;
}

bool app_scan_idle(void)
{
    portENTER_CRITICAL(&scan_lock);
    const bool idle = scan_state_idle(&scan);
    portEXIT_CRITICAL(&scan_lock);
    return idle;
}
