cmake_minimum_required(VERSION 3.20)
project(remote_backend LANGUAGES C)

if(NOT ESP_GSP_COMPONENT_DIR AND DEFINED ENV{ESP_GSP_COMPONENT_DIR})
    set(ESP_GSP_COMPONENT_DIR "$ENV{ESP_GSP_COMPONENT_DIR}")
endif()
if(NOT ESP_GSP_COMPONENT_DIR)
    foreach(candidate IN ITEMS
            "${CMAKE_CURRENT_LIST_DIR}/../../../managed_components/espressif__esp-gsp")
        get_filename_component(candidate "${candidate}" ABSOLUTE)
        if(EXISTS "${candidate}/tools/sim_bridge/CMakeLists.txt")
            set(ESP_GSP_COMPONENT_DIR "${candidate}")
            break()
        endif()
    endforeach()
endif()
if(NOT EXISTS "${ESP_GSP_COMPONENT_DIR}/tools/sim_bridge/CMakeLists.txt")
    message(FATAL_ERROR
        "Install espressif/esp-gsp first, or set ESP_GSP_COMPONENT_DIR")
endif()

add_subdirectory("${ESP_GSP_COMPONENT_DIR}/tools/sim_bridge" sim_bridge)
set(LVGL_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../managed_components/lvgl__lvgl" CACHE PATH "LVGL source directory")
if("$ENV{AGENT_REMOTE_SIM}" STREQUAL "login")
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    add_subdirectory(../../../tests/host portable EXCLUDE_FROM_ALL)
    set(backend_sources login_pc.c)
else()
    set(backend_sources ../../app_protocol/remote.c platform_pc.c)
endif()
gsp_add_backend(remote_backend
    SOURCES ../app_remote.c ../render.c ../unlock_preview.c ../public_qr.c ${backend_sources}
        "${LVGL_DIR}/src/libs/qrcode/qrcodegen.c"
    INCLUDE_DIRECTORIES ../include ../../app_protocol/include ../../app_voice/include ../../app_scan/include
    SCENES ../ui/main.json)
foreach(target remote_backend remote_backend_module)
    if(TARGET desk_vpn)
        target_link_libraries(${target} PRIVATE desk_vpn)
        target_include_directories(${target} PRIVATE ../../../tests/host)
    endif()
    target_include_directories(${target} PRIVATE "${LVGL_DIR}")
    target_compile_definitions(${target} PRIVATE LV_CONF_SKIP=1 LV_USE_QRCODE=1)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror)
endforeach()
