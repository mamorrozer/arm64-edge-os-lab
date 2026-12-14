cmake_minimum_required(VERSION 3.16)

project(arm64_edge_os_lab
    VERSION 1.0.0
    DESCRIPTION "ARM64 Edge OS Hardening, Dual-Slot A/B OTA, and Kernel/Runtime Debug Lab"
    LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(EGA_WERROR "Treat compiler warnings as errors" ON)

set(EGA_WARN_FLAGS
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Wformat=2
    -Wstrict-prototypes
    -Wold-style-definition
    -Wnull-dereference
    -Wundef)

if(EGA_WERROR)
    list(APPEND EGA_WARN_FLAGS -Werror)
endif()

add_compile_definitions(_POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)

add_library(ega_core STATIC
    gateway/src/metrics.c
    gateway/src/modbus_rtu.c
    gateway/src/transport_posix.c
    gateway/src/rtu_bus.c
    gateway/src/runtime.c
    gateway/src/scheduler.c)

target_include_directories(ega_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/gateway/include)
target_compile_options(ega_core PRIVATE ${EGA_WARN_FLAGS})

add_executable(ega-gateway
    gateway/src/main.c)
target_link_libraries(ega-gateway PRIVATE ega_core)
target_compile_options(ega-gateway PRIVATE ${EGA_WARN_FLAGS})

add_executable(ota-ctl
    guest/ota/ota_ctl.c
    guest/ota/crypto_sha256.c)
target_include_directories(ota-ctl PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/guest/ota)
target_compile_options(ota-ctl PRIVATE ${EGA_WARN_FLAGS})

enable_testing()

add_executable(test_modbus_rtu gateway/tests/test_modbus_rtu.c)
target_link_libraries(test_modbus_rtu PRIVATE ega_core)
target_compile_options(test_modbus_rtu PRIVATE ${EGA_WARN_FLAGS})
add_test(NAME unit_modbus_rtu COMMAND test_modbus_rtu)

add_executable(test_rtu_bus gateway/tests/test_rtu_bus.c)
target_link_libraries(test_rtu_bus PRIVATE ega_core)
target_compile_options(test_rtu_bus PRIVATE ${EGA_WARN_FLAGS})
add_test(NAME unit_rtu_bus COMMAND test_rtu_bus)

add_executable(test_runtime gateway/tests/test_runtime.c)
target_link_libraries(test_runtime PRIVATE ega_core)
target_compile_options(test_runtime PRIVATE ${EGA_WARN_FLAGS})
add_test(NAME unit_runtime COMMAND test_runtime)

add_executable(test_transport gateway/tests/test_transport.c)
target_link_libraries(test_transport PRIVATE ega_core)
target_compile_options(test_transport PRIVATE ${EGA_WARN_FLAGS})
add_test(NAME unit_transport COMMAND test_transport)

add_executable(test_scheduler gateway/tests/test_scheduler.c)
target_link_libraries(test_scheduler PRIVATE ega_core)
target_compile_options(test_scheduler PRIVATE ${EGA_WARN_FLAGS})
add_test(NAME unit_scheduler COMMAND test_scheduler)

add_executable(test_ota_crypto
    guest/ota/test_ota_crypto.c
    guest/ota/crypto_sha256.c)
target_include_directories(test_ota_crypto PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/guest/ota)
target_compile_options(test_ota_crypto PRIVATE ${EGA_WARN_FLAGS})
add_test(NAME unit_ota_crypto COMMAND test_ota_crypto)
