idf_component_register(SRCS "app_wifi.c" "wifi_dns.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES esp_wifi esp_event esp_netif esp_timer esp_hw_support freertos lwip mbedtls)
