cmake_minimum_required(VERSION 3.16)
set(AGENT_REMOTE_PROFILE "production" CACHE STRING "Agent Remote firmware profile")
set_property(CACHE AGENT_REMOTE_PROFILE PROPERTY STRINGS production development)
if(NOT AGENT_REMOTE_PROFILE STREQUAL "production" AND NOT AGENT_REMOTE_PROFILE STREQUAL "development")
    message(FATAL_ERROR "AGENT_REMOTE_PROFILE must be production or development")
endif()
if(DEFINED AGENT_REMOTE_BUILD_PROFILE AND NOT AGENT_REMOTE_BUILD_PROFILE STREQUAL AGENT_REMOTE_PROFILE)
    message(FATAL_ERROR "Use a separate build directory for each Agent Remote profile")
endif()
# Existing build directories from before the flash diagnostic were NVS-off.
if(DEFINED AGENT_REMOTE_BUILD_PROFILE AND NOT DEFINED AGENT_REMOTE_BUILD_NVS_TEST)
    set(AGENT_REMOTE_BUILD_NVS_TEST OFF CACHE INTERNAL "Legacy build without NVS diagnostic")
endif()
if(DEFINED AGENT_REMOTE_BUILD_PROFILE AND NOT DEFINED AGENT_REMOTE_BUILD_NET_TEST)
    set(AGENT_REMOTE_BUILD_NET_TEST OFF CACHE INTERNAL "Legacy build without network diagnostic")
endif()
# idf.py removes CMakeCache.txt after a configure error. Do not let a retry
# convert a surviving probe tree to a normal build, or vice versa.
if(NOT DEFINED AGENT_REMOTE_BUILD_MICROLINK)
    if(EXISTS "${CMAKE_BINARY_DIR}/stage-a")
        set(AGENT_REMOTE_BUILD_MICROLINK ON CACHE INTERNAL "Existing MicroLink build")
    elseif(DEFINED AGENT_REMOTE_BUILD_PROFILE OR EXISTS "${CMAKE_BINARY_DIR}/project_description.json")
        set(AGENT_REMOTE_BUILD_MICROLINK OFF CACHE INTERNAL "Existing build without MicroLink")
    endif()
endif()
# The marker survives idf.py deleting CMakeCache.txt on failed reconfigure.
option(AGENT_REMOTE_MICROLINK_LIVE "Enable user-initiated MicroLink in a separate development build" OFF)
set(ml_live_marker "${CMAKE_BINARY_DIR}/microlink-live.enabled")
if(AGENT_REMOTE_MICROLINK_LIVE)
    if(NOT AGENT_REMOTE_MICROLINK OR NOT AGENT_REMOTE_PROFILE STREQUAL "development")
        message(FATAL_ERROR "Interactive MicroLink requires development and AGENT_REMOTE_MICROLINK=ON")
    endif()
    if(NOT EXISTS "${ml_live_marker}" AND (DEFINED AGENT_REMOTE_BUILD_PROFILE OR
       EXISTS "${CMAKE_BINARY_DIR}/stage-a" OR EXISTS "${CMAKE_BINARY_DIR}/project_description.json"))
        message(FATAL_ERROR "Use a fresh build directory for interactive MicroLink")
    endif()
    if(NOT EXISTS "${ml_live_marker}")
        file(WRITE "${ml_live_marker}" "Interactive development only\n")
    endif()
elseif(EXISTS "${ml_live_marker}")
    message(FATAL_ERROR "Never reuse an interactive MicroLink build directory")
endif()
set(AGENT_REMOTE_BUILD_PROFILE "${AGENT_REMOTE_PROFILE}" CACHE INTERNAL "Profile of this build directory")
option(AGENT_REMOTE_RAM_TEST "Run the offline S31 vault test once per boot" OFF)
if(AGENT_REMOTE_RAM_TEST AND NOT AGENT_REMOTE_PROFILE STREQUAL "development")
    message(FATAL_ERROR "The RAM test requires the development profile")
endif()
if(DEFINED AGENT_REMOTE_BUILD_RAM_TEST AND NOT AGENT_REMOTE_BUILD_RAM_TEST STREQUAL AGENT_REMOTE_RAM_TEST)
    message(FATAL_ERROR "Use a separate build directory for the RAM test")
endif()
set(AGENT_REMOTE_BUILD_RAM_TEST "${AGENT_REMOTE_RAM_TEST}" CACHE INTERNAL "RAM test selection")
option(AGENT_REMOTE_NVS_TEST "Run a disposable multi-boot NVS diagnostic" OFF)
if(AGENT_REMOTE_NVS_TEST AND (AGENT_REMOTE_RAM_TEST OR NOT AGENT_REMOTE_PROFILE STREQUAL "development"))
    message(FATAL_ERROR "The NVS test requires development without the RAM test")
endif()
if(DEFINED AGENT_REMOTE_BUILD_NVS_TEST AND NOT AGENT_REMOTE_BUILD_NVS_TEST STREQUAL AGENT_REMOTE_NVS_TEST)
    message(FATAL_ERROR "Use a separate build directory for the NVS test")
endif()
set(AGENT_REMOTE_BUILD_NVS_TEST "${AGENT_REMOTE_NVS_TEST}" CACHE INTERNAL "NVS test selection")
option(AGENT_REMOTE_NET_TEST "Enable the one-shot USB-triggered two-peer lab test" OFF)
if(DEFINED AGENT_REMOTE_BUILD_NET_TEST AND NOT AGENT_REMOTE_BUILD_NET_TEST STREQUAL AGENT_REMOTE_NET_TEST)
    message(FATAL_ERROR "Use a separate build directory for the network test")
endif()
set(AGENT_REMOTE_BUILD_NET_TEST "${AGENT_REMOTE_NET_TEST}" CACHE INTERNAL "Network test selection")
option(AGENT_REMOTE_MICROLINK "Include MicroLink (offline unless separately opted in)" OFF)
if(DEFINED AGENT_REMOTE_BUILD_MICROLINK AND NOT AGENT_REMOTE_BUILD_MICROLINK STREQUAL AGENT_REMOTE_MICROLINK)
    message(FATAL_ERROR "Use a separate build directory for MicroLink")
endif()
set(AGENT_REMOTE_BUILD_MICROLINK "${AGENT_REMOTE_MICROLINK}" CACHE INTERNAL "MicroLink probe selection")
if(AGENT_REMOTE_MICROLINK)
    if(NOT AGENT_REMOTE_PROFILE STREQUAL "development" OR AGENT_REMOTE_RAM_TEST OR AGENT_REMOTE_NVS_TEST OR AGENT_REMOTE_NET_TEST)
        message(FATAL_ERROR "MicroLink requires development without other diagnostics")
    endif()
    if(AGENT_REMOTE_MICROLINK_LIVE)
        set(PROJECT_VER "1.5.2-ml-live-development")
    else()
        set(PROJECT_VER "1.5.2-ml-development")
    endif()
elseif(AGENT_REMOTE_NET_TEST)
    if(AGENT_REMOTE_RAM_TEST OR AGENT_REMOTE_NVS_TEST OR NOT AGENT_REMOTE_PROFILE STREQUAL "development")
        message(FATAL_ERROR "The network test requires development without other diagnostics")
    endif()
    if(NOT IS_ABSOLUTE "${AGENT_REMOTE_NET_PEERS}" OR NOT EXISTS "${AGENT_REMOTE_NET_PEERS}")
        message(FATAL_ERROR "Provide an absolute path to private lab metadata with AGENT_REMOTE_NET_PEERS")
    endif()
    set(PROJECT_VER "1.1.0-net-development")
elseif(AGENT_REMOTE_NVS_TEST)
    # Reserve one namespace per fresh diagnostic build, never per boot.
    if(NOT DEFINED AGENT_REMOTE_NVS_ID)
        string(RANDOM LENGTH 10 ALPHABET 0123456789abcdef test_id)
        set(AGENT_REMOTE_NVS_ID "${test_id}" CACHE INTERNAL "Disposable NVS fixture ID")
    endif()
    string(LENGTH "${AGENT_REMOTE_NVS_ID}" id_length)
    if(NOT id_length EQUAL 10 OR NOT AGENT_REMOTE_NVS_ID MATCHES "^[0-9a-f]+$")
        message(FATAL_ERROR "Invalid NVS fixture ID")
    endif()
    set(PROJECT_VER "1.1.0-nvs-development")
elseif(AGENT_REMOTE_RAM_TEST)
    set(PROJECT_VER "1.1.0-ram-development")
else()
    set(PROJECT_VER "1.5.2-${AGENT_REMOTE_PROFILE}")
endif()

set(VIBE_SUBMODULES "${CMAKE_CURRENT_LIST_DIR}/../esp-mosaico-vibe/submodule")
set(MOSAICO_UTILS_ROOT "${VIBE_SUBMODULES}/esp-mosaico-utils")
set(MOSAICO_BSP_ROOT "${VIBE_SUBMODULES}/esp-mosaico-bsp")
set(MOSAICO_ESP_IRIS_ROOT "${MOSAICO_UTILS_ROOT}/ESP-Iris")
if(NOT SDKCONFIG)
    set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig")
endif()
if(NOT SDKCONFIG_DEFAULTS)
    set(SDKCONFIG_DEFAULTS "sdkconfig.defaults;sdkconfig.application.defaults")
endif()
if(AGENT_REMOTE_MICROLINK)
    list(APPEND SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/tests/microlink/sdkconfig.defaults")
endif()
include("${MOSAICO_UTILS_ROOT}/mosaico-tools/cmake/gsp_compiler.cmake")
list(APPEND EXTRA_COMPONENT_DIRS
    "${MOSAICO_ESP_IRIS_ROOT}/components/esp_iris"
    "${MOSAICO_UTILS_ROOT}/mosaico-tools/components/esp_mosaico_app_recovery"
    "${MOSAICO_UTILS_ROOT}/mosaico-tools/components/esp_mosaico_gsp_bundle")
if(AGENT_REMOTE_PROFILE STREQUAL "development")
    list(APPEND EXTRA_COMPONENT_DIRS
        "${MOSAICO_UTILS_ROOT}/mosaico-tools/components/esp_mosaico_gsp_iris")
endif()
include("${MOSAICO_UTILS_ROOT}/mosaico-tools/cmake/mosaico_idf_project.cmake")
# IDF also evaluates main's dependencies in a separate early CMake pass.
idf_build_set_property(AGENT_REMOTE_PROFILE "${AGENT_REMOTE_PROFILE}")
idf_build_set_property(AGENT_REMOTE_RAM_TEST "${AGENT_REMOTE_RAM_TEST}")
idf_build_set_property(AGENT_REMOTE_NET_TEST "${AGENT_REMOTE_NET_TEST}")
idf_build_set_property(AGENT_REMOTE_MICROLINK "${AGENT_REMOTE_MICROLINK}")
idf_build_set_property(AGENT_REMOTE_MICROLINK_LIVE "${AGENT_REMOTE_MICROLINK_LIVE}")
if(AGENT_REMOTE_MICROLINK)
    set(ml_dir "${CMAKE_BINARY_DIR}/stage-a")
    set(ml_tool "${CMAKE_CURRENT_LIST_DIR}/tools/microlink.py")
    idf_build_get_property(ml_python PYTHON)
    execute_process(COMMAND "${ml_python}" "${ml_tool}" --stage "${ml_dir}" RESULT_VARIABLE ml_result)
    if(NOT ml_result STREQUAL "0")
        message(FATAL_ERROR "MicroLink source verification failed")
    endif()
    file(GLOB_RECURSE ml_inputs CONFIGURE_DEPENDS "${ml_dir}/*" "${CMAKE_CURRENT_LIST_DIR}/tests/microlink/*"
         "${CMAKE_CURRENT_LIST_DIR}/.cache/microlink/*.zip")
    set(ml_wrapper "${CMAKE_CURRENT_LIST_DIR}/tools/microlink_idf.py")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${ml_tool}" "${ml_wrapper}"
        "${CMAKE_CURRENT_LIST_DIR}/dependencies.lock" "${CMAKE_BINARY_DIR}/dependencies.lock" ${ml_inputs})
    if(DEFINED ENV{IDF_COMPONENT_WRAPPER} AND NOT "$ENV{IDF_COMPONENT_WRAPPER}" STREQUAL "")
        message(FATAL_ERROR "MicroLink requires its own IDF component verification wrapper")
    endif()
    set(ENV{IDF_COMPONENT_WRAPPER} "${ml_wrapper}")
    set(ENV{IDF_COMPONENT_CONSTRAINT_FILES} "${ml_dir}/constraints.txt")
    list(APPEND EXTRA_COMPONENT_DIRS "${ml_dir}/components/microlink_port")
endif()
if(AGENT_REMOTE_NET_TEST)
    set(compiler "${CMAKE_CURRENT_LIST_DIR}/tests/network/configure.py")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${compiler}" "${AGENT_REMOTE_NET_PEERS}")
    idf_build_get_property(python PYTHON)
    execute_process(COMMAND "${python}" "${compiler}" "${AGENT_REMOTE_NET_PEERS}" "${CMAKE_BINARY_DIR}/net_target.h"
        RESULT_VARIABLE net_config_result)
    if(NOT net_config_result STREQUAL "0")
        message(FATAL_ERROR "Invalid network test metadata")
    endif()
endif()
if(AGENT_REMOTE_NVS_TEST)
    idf_build_set_property(AGENT_REMOTE_NVS_TEST_ID "${AGENT_REMOTE_NVS_ID}")
endif()
if(AGENT_REMOTE_PROFILE STREQUAL "development")
    # The mirror adds a component manifest even though its GSP pin is shared.
    # Seed a build-local lock so IDF never rewrites the production lock for it.
    set(dev_lock "${CMAKE_BINARY_DIR}/dependencies.lock")
    if("${CMAKE_CURRENT_LIST_DIR}/dependencies.lock" IS_NEWER_THAN "${dev_lock}")
        configure_file(dependencies.lock "${dev_lock}" COPYONLY)
    endif()
    idf_build_set_property(DEPENDENCIES_LOCK "${dev_lock}")
endif()
project(agent_remote)

if(AGENT_REMOTE_MICROLINK_LIVE)
    foreach(component main app_remote app_protocol app_wifi microlink microlink_port)
        idf_component_get_property(live_lib ${component} COMPONENT_LIB)
        target_compile_definitions(${live_lib} PRIVATE AGENT_REMOTE_MICROLINK_LIVE=1)
    endforeach()
endif()

if(AGENT_REMOTE_MICROLINK)
    idf_build_get_property(ml_manager IDF_COMPONENT_MANAGER)
    if(NOT ml_manager OR NOT CONFIG_IDF_TARGET_ESP32S31 OR NOT CONFIG_ML_CTRL_TLS OR NOT CONFIG_ML_CTRL_TLS_VERIFY_CERT OR
       NOT CONFIG_ML_DERP_VERIFY_CERT OR NOT CONFIG_ML_PACKET_FILTER_ENFORCE OR NOT CONFIG_ML_LOG_LEVEL_DEFAULT OR
       NOT CONFIG_MBEDTLS_HAVE_TIME OR NOT CONFIG_MBEDTLS_HAVE_TIME_DATE OR NOT CONFIG_MBEDTLS_CERTIFICATE_BUNDLE OR
       CONFIG_ML_ROUTER_IPV6 OR CONFIG_ML_ZERO_COPY_WG OR
       CONFIG_ML_ENABLE_CONFIG_HTTPD OR CONFIG_ML_ENABLE_CELLULAR OR CONFIG_ML_SUBNET_ROUTER OR CONFIG_ML_OTA_ROLLBACK OR
       NOT "${CONFIG_ML_TAILSCALE_AUTH_KEY}${CONFIG_ML_WIFI_PASSWORD}${CONFIG_ML_WIFI_SSID}${CONFIG_ML_PRIORITY_PEER_IP}" STREQUAL "")
        message(FATAL_ERROR "Unsafe MicroLink probe settings; use a fresh directory without credentials")
    endif()
endif()

if(AGENT_REMOTE_PROFILE STREQUAL "development")
    # Keep the existing presenter wrap, with our privacy gate in front of the
    # upstream observer. No edits to the shared Espressif component.
    idf_component_get_property(mirror_lib esp_mosaico_gsp_iris COMPONENT_LIB)
    target_compile_definitions(${mirror_lib} PRIVATE
        __wrap_esp_display_presenter_submit_buffer=public_mirror_submit)
endif()

# The ESP libssh port aliases NI_NUMERICHOST to the unrelated getaddrinfo
# flag AI_NUMERICHOST. Use the actual getnameinfo provider's definitions.
idf_component_get_property(ssh_lib david-cermak__libssh COMPONENT_LIB)
idf_component_get_property(ssh_dir david-cermak__libssh COMPONENT_DIR)
set_property(SOURCE "${ssh_dir}/libssh-mirror/src/connect.c" "${ssh_dir}/libssh-mirror/src/config.c"
    TARGET_DIRECTORY "${ssh_lib}" APPEND PROPERTY COMPILE_OPTIONS
    "-include${CMAKE_CURRENT_LIST_DIR}/components/app_ssh/idf_netdb.h")

# A previous sdkconfig wins over defaults. Both profiles require USB-only
# recovery and a version that identifies the actual build profile.
if(CONFIG_APP_PROJECT_VER_FROM_CONFIG OR NOT CONFIG_ESP_IRIS_DATA_LINK OR
   NOT CONFIG_ESP_IRIS_TRANSPORT_USB OR CONFIG_ESP_IRIS_TRANSPORT_TCP OR
   NOT CONFIG_ESP_IRIS_NVS_PARTITION_NAME STREQUAL "sysmeta" OR
   NOT CONFIG_ESP_CONSOLE_SECONDARY_NONE OR CONFIG_USJ_ENABLE_USB_SERIAL_JTAG OR
   CONFIG_ESP_IRIS_TRANSPORT_UART OR CONFIG_ESP_IRIS_TRANSPORT_USB_SERIAL_JTAG OR
   CONFIG_ESP_IRIS_USB_AUTO_DOWNLOAD OR CONFIG_ESP_IRIS_REDIRECT_STDIO OR
   CONFIG_ESP_IRIS_USB_EARLY_LOGS OR CONFIG_ESP_IRIS_SYSTEM_UPDATE OR
   NOT CONFIG_ESP_COREDUMP_ENABLE_TO_NONE OR NOT CONFIG_ESP_CONSOLE_NONE OR
   NOT CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT OR CONFIG_LOG_DEFAULT_LEVEL GREATER 1)
    message(FATAL_ERROR "Unsafe Agent Remote configuration. Use a fresh build directory with project defaults.")
endif()

# The pinned Iris USB driver compiles its wait helper even without stdio
# redirection. Kconfig omits the timeout in that profile; never wait for a console.
idf_component_get_property(iris_lib esp_iris COMPONENT_LIB)
target_compile_definitions(${iris_lib} PRIVATE CONFIG_ESP_IRIS_USB_CONSOLE_HOST_WAIT_MS=0)
# The bundle generator uses PROJECT_VERSION, whereas IDF embeds PROJECT_VER.
set(PROJECT_VERSION "${PROJECT_VER}")
include("${MOSAICO_UTILS_ROOT}/mosaico-tools/cmake/system_update.cmake")
