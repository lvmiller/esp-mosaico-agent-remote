cmake_minimum_required(VERSION 3.16)
project(microlink_dates C)
enable_testing()
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
# Independent from the deliberately reduced vault-only PSA configuration.
set(ENABLE_PROGRAMS OFF CACHE BOOL "")
set(ENABLE_TESTING OFF CACHE BOOL "")
set(GEN_FILES OFF CACHE BOOL "")
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "")
add_subdirectory("$ENV{IDF_PATH}/components/mbedtls/mbedtls" mbedtls EXCLUDE_FROM_ALL)
# Espressif's built-in driver also includes the old public header names.
# Use the same portable definitions without pulling in sdkconfig or ESP HAL.
foreach(name bignum ecp)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/portable/mbedtls/${name}.h"
         CONTENT "#include <mbedtls/private/${name}.h>\n")
endforeach()
target_include_directories(builtin PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/portable")
add_executable(test_dates test_dates.c)
target_link_libraries(test_dates PRIVATE mbedx509)
target_compile_options(test_dates PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME vpn_certificates COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_LIST_DIR}/dates.py" "$<TARGET_FILE:test_dates>")
