idf_component_register(SRCS "app_vault.c" "vault_kdf.c" "vault_nvs.c"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES mbedtls nvs_flash lwip)

idf_build_get_property(microlink AGENT_REMOTE_MICROLINK)
if(microlink)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE AGENT_REMOTE_MICROLINK=1)
endif()

idf_build_get_property(nvs_test_id AGENT_REMOTE_NVS_TEST_ID)
if(NOT "${nvs_test_id}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE AGENT_REMOTE_NVS_TEST_ID="${nvs_test_id}")
endif()

# Exercise the real storage and crypto link before the touchscreen enrollment stage.
foreach(entry open close put read forget nvs)
    target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--require-defined=app_vault_${entry}")
endforeach()
