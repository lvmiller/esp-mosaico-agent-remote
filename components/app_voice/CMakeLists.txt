idf_component_register(SRCS "app_voice.c" "voice_device.c"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES esp-mosaico-bsp espressif__esp_codec_dev esp_driver_i2s esp_mm esp_timer freertos heap)
