// SPDX-License-Identifier: Apache-2.0
#include "app_voice.h"
#include "voice_ring.h"

#include <stdatomic.h>
#include "bsp/esp_mosaico.h"
#include "esp_codec_dev_defaults.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

enum {
    READ_LIMIT_MS = 25,
    WORKER_STACK_BYTES = 6144,
};

_Static_assert(BSP_AUDIO_DEFAULT_SAMPLE_RATE == VOICE_INPUT_HZ &&
               BSP_AUDIO_DEFAULT_CHANNELS == 2 && BSP_AUDIO_DEFAULT_BITS_PER_SAMPLE == 16,
               "The recorder requires the BSP's 48 kHz signed 16-bit stereo stream");

static TaskHandle_t worker;
static SemaphoreHandle_t done;
static StaticSemaphore_t done_storage;

// One owner, which hands off the job parameters by notification. That owner
// cannot change them or free the WAV before the worker gives done.
static mic_signal_t (*read_signal)(void);
static int64_t capture_until;
static atomic_bool cancel;
static atomic_int published;
static voice_capture_t capture;
static uint8_t *wav;

// The BSP's shared duplex initializer enables RX before returning a codec
// and hides its DMA storage. Use the same board pins, power, I2C and ES8311
// with a private, fixed-format RX channel. Only the recorder owns its lifetime.
typedef struct {
    audio_codec_data_if_t data;
    i2s_chan_handle_t rx;
    voice_ring_t ring;
    const audio_codec_ctrl_if_t *ctrl;
    const audio_codec_if_t *codec;
    esp_codec_dev_handle_t device;
    bool powered, running;
} microphone_t;

static bool IRAM_ATTR observe_dma(i2s_chan_handle_t channel, i2s_event_data_t *event, void *ctx)
{
    (void)channel;
    voice_ring_observe(ctx, event->dma_buf, event->size);
    return false;
}

static int read_pcm(const audio_codec_data_if_t *data, uint8_t *dst, int size)
{
    const microphone_t *mic = (const microphone_t *)data;
    size_t got = 0;
    esp_err_t rc = i2s_channel_read(mic->rx, dst, size, &got, READ_LIMIT_MS);
    return rc == ESP_OK && got == (size_t)size ? ESP_CODEC_DEV_OK : ESP_CODEC_DEV_DRV_ERR;
}

static int mode(const audio_codec_data_if_t *data, esp_codec_dev_i2s_mode_t *in, esp_codec_dev_i2s_mode_t *out)
{
    (void)data;
    *in = ESP_CODEC_DEV_I2S_MODE_STD_PHILIPS;
    *out = ESP_CODEC_DEV_I2S_MODE_NONE;
    return ESP_CODEC_DEV_OK;
}

// MIC_READY here means stop collecting and attempt to seal the completed PCM.
static mic_status_t capture_requested(void)
{
    if (atomic_load_explicit(&cancel, memory_order_acquire)) return MIC_CANCELLED;
    switch (read_signal()) {
        case MIC_HOLD:
            return esp_timer_get_time() < capture_until ? MIC_CAPTURING : MIC_READY;
        case MIC_RELEASE:
            return MIC_READY;
        case MIC_CANCEL:
        default:
            return MIC_CANCELLED;
    }
}

static bool prepare_rx(microphone_t *mic, int16_t *chunk)
{
    i2s_chan_config_t config = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    config.dma_desc_num = VOICE_BLOCKS;
    config.dma_frame_num = VOICE_BLOCK_FRAMES;
    i2s_std_config_t format = {
        .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(VOICE_INPUT_HZ),
        .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO),
        .gpio_cfg = { .mclk = I2S_GPIO_UNUSED, .bclk = I2S_GPIO_UNUSED, .ws = I2S_GPIO_UNUSED,
                      .dout = I2S_GPIO_UNUSED, .din = I2S_GPIO_UNUSED },
    };
    format.clk_cfg.mclk_multiple = I2S_MCLK_MULTIPLE_256;
    const i2s_event_callbacks_t callbacks = { .on_recv = observe_dma };
    if (i2s_new_channel(&config, NULL, &mic->rx) != ESP_OK ||
        i2s_channel_init_std_mode(mic->rx, &format) != ESP_OK ||
        i2s_channel_register_event_callback(mic->rx, &callbacks, &mic->ring) != ESP_OK ||
        i2s_channel_enable(mic->rx) != ESP_OK) return false;

    // One disconnected revolution identifies even the block that will be
    // partially filled if the user locks mid-read. GPIO changes preserve the ring.
    mic->running = true;
    for (unsigned i = 0; i < VOICE_BLOCKS; ++i) {
        if (capture_requested() != MIC_CAPTURING ||
            read_pcm(&mic->data, (uint8_t *)chunk, VOICE_BLOCK_BYTES) != ESP_CODEC_DEV_OK) return false;
    }
    ESP_ERROR_CHECK(i2s_channel_disable(mic->rx));
    mic->running = false;
    if (!voice_ring_complete(&mic->ring) ||
        i2s_channel_register_event_callback(mic->rx, &(i2s_event_callbacks_t){0}, NULL) != ESP_OK) return false;
    const i2s_std_gpio_config_t pins = {
        .mclk = BSP_AUDIO_I2S_MCLK, .bclk = BSP_AUDIO_I2S_SCLK, .ws = BSP_AUDIO_I2S_LRCLK,
        .dout = I2S_GPIO_UNUSED, .din = BSP_AUDIO_I2S_DSIN,
    };
    return i2s_channel_reconfig_std_gpio(mic->rx, &pins) == ESP_OK;
}

static bool open_microphone(microphone_t *mic)
{
    if (bsp_i2c_init() != ESP_OK || bsp_power_set_vcc_3v3(true) != ESP_OK ||
        bsp_power_set_codec_3v3(true) != ESP_OK) return false;
    mic->powered = true;
    vTaskDelay(pdMS_TO_TICKS(10));
    if (capture_requested() != MIC_CAPTURING) return false;
    audio_codec_i2c_cfg_t bus = { .addr = BSP_AUDIO_CODEC_I2C_ADDR, .bus_handle = bsp_i2c_get_handle() };
    mic->ctrl = audio_codec_new_i2c_ctrl(&bus);
    if (!mic->ctrl) return false;
    es8311_codec_cfg_t chip = {
        .ctrl_if = mic->ctrl, .pa_cfg.pa_pin = GPIO_NUM_NC,
        .dac_cfg = { .ref_dac_ch = -1, .real_adc_data_ch = -1 },
    };
    mic->codec = es8311_codec_new(&chip);
    if (!mic->codec || capture_requested() != MIC_CAPTURING) return false;
    esp_codec_dev_cfg_t device = {
        .dev_type = ESP_CODEC_DEV_TYPE_IN, .codec_if = mic->codec, .data_if = &mic->data,
    };
    mic->device = esp_codec_dev_new(&device);
    esp_codec_dev_sample_info_t format = {
        .sample_rate = VOICE_INPUT_HZ, .bits_per_sample = 16, .channel = 2, .mclk_multiple = 256,
    };
    if (!mic->device || esp_codec_dev_open(mic->device, &format) != ESP_CODEC_DEV_OK ||
        esp_codec_dev_set_in_gain(mic->device, 30.0f) != ESP_CODEC_DEV_OK ||
        capture_requested() != MIC_CAPTURING || i2s_channel_enable(mic->rx) != ESP_OK) return false;
    mic->running = true;
    return true;
}

static bool close_microphone(microphone_t *mic)
{
    // Never clear/free DMA storage while the peripheral can still write it.
    // A running channel that cannot stop is a fatal driver invariant failure.
    if (mic->running) ESP_ERROR_CHECK(i2s_channel_disable(mic->rx));
    voice_ring_clear(&mic->ring);
    bool ok = true;
    if (mic->codec && mic->codec->adc_if->ops.enable(mic->codec, false) != ESP_CODEC_DEV_OK) ok = false;
    if (mic->device) esp_codec_dev_delete(mic->device);
    if (mic->codec && audio_codec_delete_codec_if(mic->codec) != ESP_CODEC_DEV_OK) ok = false;
    if (mic->ctrl && audio_codec_delete_ctrl_if(mic->ctrl) != ESP_CODEC_DEV_OK) ok = false;
    if (mic->rx) ESP_ERROR_CHECK(i2s_del_channel(mic->rx));
    if (mic->powered && bsp_power_set_codec_3v3(false) != ESP_OK) ok = false;
    return ok;
}

static mic_status_t record(void)
{
    microphone_t mic = { .data = { .read = read_pcm, .get_mode = mode } };
    int16_t chunk[2 * VOICE_BLOCK_FRAMES];
    mic_status_t status = capture_requested();
    if (status != MIC_CAPTURING) goto close;

    wav = heap_caps_malloc(VOICE_WAV_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!wav) {
        status = MIC_ERROR;
        goto close;
    }
    (void)voice_capture_begin(&capture, wav, VOICE_WAV_MAX);
    status = capture_requested();
    if (status != MIC_CAPTURING) goto close;

    if (!prepare_rx(&mic, chunk) || capture_requested() != MIC_CAPTURING || !open_microphone(&mic)) {
        status = capture_requested() == MIC_READY ? MIC_TOO_SHORT : MIC_ERROR;
        goto close;
    }

    do {
        status = capture_requested();
        if (status != MIC_CAPTURING) break;

        const int64_t now = esp_timer_get_time();
        const int64_t remaining = capture_until - now;
        if (remaining < (1000000 + VOICE_INPUT_HZ - 1) / VOICE_INPUT_HZ) {
            status = MIC_READY;
            break;
        }
        const size_t frames = remaining < VOICE_BLOCK_FRAMES * 1000000 / VOICE_INPUT_HZ
                            ? (size_t)remaining * VOICE_INPUT_HZ / 1000000 : VOICE_BLOCK_FRAMES;
        const int io = esp_codec_dev_read(mic.device, chunk, (int)(2 * frames * sizeof(chunk[0])));

        // Drop an in-flight chunk if the operator stopped or the hard clock
        // limit elapsed while the driver was reading (even on driver success).
        status = capture_requested();
        if (status == MIC_CAPTURING) {
            status = io == ESP_CODEC_DEV_OK ? voice_capture_push(&capture, chunk, frames) : MIC_ERROR;
        }
        voice_wipe(chunk, 2 * frames * sizeof(chunk[0]));
    } while (status == MIC_CAPTURING);

close:
    if (!close_microphone(&mic)) status = MIC_ERROR;
    voice_wipe(chunk, sizeof(chunk));

    // A lock can arrive during open/close or just after the last chunk.
    if (capture_requested() == MIC_CANCELLED) status = MIC_CANCELLED;
    if (status == MIC_READY) status = wav ? voice_capture_finish(&capture) : MIC_TOO_SHORT;
    if (status != MIC_READY) {
        voice_capture_discard(&capture);
        heap_caps_free(wav);
        wav = NULL;
    }
    return status;
}

static void capture_worker(void *arg)
{
    (void)arg;
    for (;;) {
        if (!ulTaskNotifyTake(pdTRUE, portMAX_DELAY)) continue;
        const mic_status_t status = record();
        atomic_store_explicit(&published, status, memory_order_release);
        xSemaphoreGive(done);
    }
}

static bool begin(mic_signal_t (*signal)(void))
{
    if (!signal || read_signal) return false;
    const int64_t limit = esp_timer_get_time() + INT64_C(1000) * VOICE_MAX_MS;
    if (!worker) {
        done = xSemaphoreCreateBinaryStatic(&done_storage);
        // Allocate, stop and release the I2S interrupt on the same core.
        if (xTaskCreatePinnedToCore(capture_worker, "voice", WORKER_STACK_BYTES, NULL,
                                    tskIDLE_PRIORITY + 2, &worker, xPortGetCoreID()) != pdPASS) return false;
    }
    read_signal = signal;
    capture_until = limit;
    atomic_store_explicit(&cancel, false, memory_order_release);
    atomic_store_explicit(&published, MIC_CAPTURING, memory_order_relaxed);
    xTaskNotifyGive(worker);
    return true;
}

static mic_status_t poll(const uint8_t **output, size_t *bytes)
{
    const mic_status_t status = read_signal ? atomic_load_explicit(&published, memory_order_acquire)
                                           : MIC_CANCELLED;
    size_t len = 0;
    const uint8_t *ready = status == MIC_READY ? voice_capture_wav(&capture, &len) : NULL;
    if (output) *output = ready;
    if (bytes) *bytes = len;
    return status;
}

static void reset(void)
{
    if (!read_signal) return;
    atomic_store_explicit(&cancel, true, memory_order_release);
    // Each I2S wait is bounded. Let the sole owner finish cleanup even for
    // cancellation during codec startup, before publishing the locked state.
    while (xSemaphoreTake(done, portMAX_DELAY) != pdTRUE) {}
    voice_capture_discard(&capture);
    heap_caps_free(wav);
    wav = NULL;
    read_signal = NULL;
}

const mic_port_t *app_voice_mic(void)
{
    static const mic_port_t port = { .start = begin, .poll = poll, .reset = reset };
    return &port;
}
