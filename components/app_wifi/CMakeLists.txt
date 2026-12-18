idf_component_register(SRCS "app_wifi.c" "wifi_dns.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES esp_wifi esp_event esp_netif esp_timer esp_hw_support freertos lwip mbedtls)

idf_build_get_property(microlink AGENT_REMOTE_MICROLINK)
if(microlink)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE AGENT_REMOTE_MICROLINK=1)
endif()
