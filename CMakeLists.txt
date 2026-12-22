# CMakeLists.txt
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfMQTT
#
# Usage:
# $ mkdir build
# $ cd build
# $ cmake ..
# $ cmake --build .
#
# To build with debugging use:
# $ cmake .. -DCMAKE_BUILD_TYPE=Debug
#
# See "CMake" in README.md for more.

####################################################
# Project
####################################################

cmake_minimum_required(VERSION 3.16)

project(wolfMQTT VERSION 2.2.0 LANGUAGES C)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/functions.cmake)

set(MQTT_SOURCES
    src/mqtt_client.c
    src/mqtt_packet.c
    src/mqtt_socket.c
    src/mqtt_sn_client.c
    src/mqtt_sn_packet.c
    )

# default to build shared library
option(BUILD_SHARED_LIBS "Build shared libraries (.dll/.so) instead of static ones (.lib/.a)" ON)
add_library(wolfmqtt ${MQTT_SOURCES})



set(WOLFMQTT_EXAMPLES "yes" CACHE BOOL
    "Build examples")

target_compile_definitions(wolfmqtt PRIVATE
    "BUILDING_WOLFMQTT"
    )

    # Tell mqtt_types.h we are using a ./configure like output / options.h
target_compile_definitions(wolfmqtt PRIVATE
    "BUILDING_CMAKE"
    )

add_option(WOLFMQTT_TLS
           "Enable TLS support with wolfSSL"
           "yes" "yes;no")
if (WOLFMQTT_TLS)
    if (WITH_WOLFSSL)
        target_link_libraries(wolfmqtt PUBLIC wolfssl)
        target_include_directories(wolfmqtt PUBLIC ${WITH_WOLFSSL}/include)
        target_link_directories(wolfmqtt PUBLIC ${WITH_WOLFSSL}/lib)
        list(APPEND WOLFMQTT_DEFINITIONS "-DENABLE_MQTT_TLS")
    elseif (WITH_WOLFSSL_TREE)
        set(WOLFSSL_EXAMPLES "no" CACHE STRING "")
        set(WOLFSSL_CRYPT_TESTS "no" CACHE STRING "")
    
        add_subdirectory(${WITH_WOLFSSL_TREE} wolfssl)
        target_link_libraries(wolfmqtt PUBLIC wolfssl)
        list(APPEND WOLFMQTT_DEFINITIONS "-DENABLE_MQTT_TLS")
    else()
        find_package(PkgConfig)
        pkg_check_modules(WOLFSSL wolfssl)
    
        if (WOLFSSL_FOUND)
            list(APPEND WOLFMQTT_DEFINITIONS "-DENABLE_MQTT_TLS")
            target_link_libraries(wolfmqtt PUBLIC ${WOLFSSL_LIBRARIES})
            target_include_directories(wolfmqtt PUBLIC ${WOLFSSL_INCLUDE_DIRS})
            target_link_directories(wolfmqtt PUBLIC ${WOLFSSL_LIBRARY_DIRS})
            target_compile_options(wolfmqtt PUBLIC ${WOLFSSL_CFLAGS_OTHER})
        else()
            # For support with vcpkg
            find_package(wolfssl CONFIG REQUIRED)
            if (wolfssl_FOUND)
                list(APPEND WOLFMQTT_DEFINITIONS "-DENABLE_MQTT_TLS")
                target_link_libraries(wolfmqtt PUBLIC wolfssl::wolfssl)
            endif()
        endif()
    endif()

    list(APPEND WOLFMQTT_DEFINITIONS "-DENABLE_MQTT_TLS")
endif()

add_option("WOLFMQTT_SN"
           "Enable MQTT-SN support"
           "no" "yes;no")
if (WOLFMQTT_SN)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_SN")
endif()

add_option("WOLFMQTT_NONBLOCK"
           "Enable non-blocking support"
           "no" "yes;no")
if (WOLFMQTT_NONBLOCK)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_NONBLOCK")
endif()

add_option(WOLFMQTT_TIMEOUT
           "Enable timeout support"
           "yes" "yes;no")
if (NOT WOLFMQTT_TIMEOUT)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_NO_TIMEOUT")
endif()
           
add_option(WOLFMQTT_ERRORSTRINGS
           "Enable error strings"
           "yes" "yes;no")
if (NOT WOLFMQTT_ERRORSTRINGS)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_NO_ERROR_STRINGS")
endif()

add_option(WOLFMQTT_STDINCAP
           "Enable examples STDIN capture"
           "yes" "yes;no")
if (NOT WOLFMQTT_STDINCAP)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_NO_STDIN_CAP")
endif()

add_option("WOLFMQTT_V5"
           "Enable MQTT v5.0 support"
           "no" "yes;no")
if (WOLFMQTT_V5)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_V5")
endif()

add_option(WOLFMQTT_DISCB
           "Enable disconnect callback"
           "yes" "yes;no")

# Maximum QoS supported (compile-time cap for both client and broker).
# Default 2 = full QoS support. 1 or 0 compiles out the broker's QoS 2
# state machine and the client's initial max_qos clamp, and causes the
# broker to advertise v5 MQTT_PROP_MAX_QOS in CONNACK.
set(WOLFMQTT_MAX_QOS "2" CACHE STRING
    "Maximum QoS supported by client and broker (0, 1, or 2)")
set_property(CACHE WOLFMQTT_MAX_QOS PROPERTY STRINGS "0;1;2")
if (NOT WOLFMQTT_MAX_QOS MATCHES "^[012]$")
    message(SEND_ERROR
        "WOLFMQTT_MAX_QOS must be 0, 1, or 2 (got: ${WOLFMQTT_MAX_QOS})")
endif()
list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_MAX_QOS=${WOLFMQTT_MAX_QOS}")
if (WOLFMQTT_DISCB)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_DISCONNECT_CB")
endif()

add_option(WOLFMQTT_MT
           "Enable multiple thread support"
           "no" "yes;no")
if (WOLFMQTT_MT)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_MULTITHREAD")
    find_package(Threads REQUIRED)
endif()

add_option(WOLFMQTT_CURL
           "Enable curl easy socket backend"
           "no" "yes;no")
if (WOLFMQTT_CURL)
    list(APPEND WOLFMQTT_DEFINITIONS "-DENABLE_MQTT_CURL")
endif()

# WebSocket
option(ENABLE_WEBSOCKET "Enable WebSocket support" OFF)
if(ENABLE_WEBSOCKET)
    # Add define
    add_definitions(-DENABLE_MQTT_WEBSOCKET)
    
    # Find libwebsockets
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(LIBWEBSOCKETS libwebsockets>=2.0.0)
    endif()
    
    if(LIBWEBSOCKETS_FOUND)
        include_directories(${LIBWEBSOCKETS_INCLUDE_DIRS})
        list(APPEND LIBS ${LIBWEBSOCKETS_LIBRARIES})
    else()
        # Try to find libwebsockets without pkg-config
        find_path(LIBWEBSOCKETS_INCLUDE_DIR libwebsockets.h)
        find_library(LIBWEBSOCKETS_LIBRARY websockets)
        
        if(LIBWEBSOCKETS_INCLUDE_DIR AND LIBWEBSOCKETS_LIBRARY)
            include_directories(${LIBWEBSOCKETS_INCLUDE_DIR})
            list(APPEND LIBS ${LIBWEBSOCKETS_LIBRARY})
        else()
            message(FATAL_ERROR "libwebsockets not found. Install libwebsockets or disable WebSocket support with -DENABLE_WEBSOCKET=OFF")
        endif()
    endif()
endif()

# Broker
add_option(WOLFMQTT_BROKER
           "Enable lightweight broker support"
           "no" "yes;no")
if (WOLFMQTT_BROKER)
    list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER")

    add_option(WOLFMQTT_BROKER_RETAINED
               "Enable broker retained message support"
               "yes" "yes;no")
    if (NOT WOLFMQTT_BROKER_RETAINED)
        list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER_NO_RETAINED")
    endif()

    add_option(WOLFMQTT_BROKER_WILL
               "Enable broker Last Will and Testament support"
               "yes" "yes;no")
    if (NOT WOLFMQTT_BROKER_WILL)
        list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER_NO_WILL")
    endif()

    add_option(WOLFMQTT_BROKER_WILDCARDS
               "Enable broker wildcard topic matching"
               "yes" "yes;no")
    if (NOT WOLFMQTT_BROKER_WILDCARDS)
        list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER_NO_WILDCARDS")
    endif()

    add_option(WOLFMQTT_BROKER_AUTH
               "Enable broker username/password authentication"
               "yes" "yes;no")
    if (NOT WOLFMQTT_BROKER_AUTH)
        list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER_NO_AUTH")
    endif()

    add_option(WOLFMQTT_BROKER_LOG
               "Enable broker logging"
               "yes" "yes;no")
    if (NOT WOLFMQTT_BROKER_LOG)
        list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER_NO_LOG")
    endif()

    add_option(WOLFMQTT_BROKER_INSECURE
               "Enable broker plain-text (non-TLS) listener"
               "yes" "yes;no")
    if (NOT WOLFMQTT_BROKER_INSECURE)
        list(APPEND WOLFMQTT_DEFINITIONS "-DWOLFMQTT_BROKER_NO_INSECURE")
    endif()
endif()

# Note: not adding stress option to cmake build as of yet. stress is for
# testing only and requires the scripts/ dir to be useful.


# generate options file
message("Generating user options header...")
if (${CMAKE_DISABLE_SOURCE_CHANGES})
    set(WOLFMQTT_BUILD_OUT_OF_TREE_DEFAULT "${CMAKE_DISABLE_SOURCE_CHANGES}")
else()
    set(WOLFMQTT_BUILD_OUT_OF_TREE_DEFAULT "no")
endif()

set(WOLFMQTT_BUILD_OUT_OF_TREE "${WOLFMQTT_BUILD_OUT_OF_TREE_DEFAULT}" CACHE STRING
    "Don't generate files in the source tree (default: ${WOLFMQTT_BUILD_OUT_OF_TREE_DEFAULT})")
set_property(CACHE WOLFMQTT_BUILD_OUT_OF_TREE
    PROPERTY STRINGS "yes;no")

if (${WOLFMQTT_BUILD_OUT_OF_TREE})
   set(WOLFMQTT_OUTPUT_BASE ${CMAKE_CURRENT_BINARY_DIR})
else()
   set(WOLFMQTT_OUTPUT_BASE ${CMAKE_CURRENT_SOURCE_DIR})
endif()
set(OPTION_FILE "${WOLFMQTT_OUTPUT_BASE}/wolfmqtt/options.h")

file(REMOVE ${OPTION_FILE})

file(APPEND ${OPTION_FILE} "/* wolfmqtt options.h\n")
file(APPEND ${OPTION_FILE} " * generated from cmake configure options\n")
file(APPEND ${OPTION_FILE} " *\n")
file(APPEND ${OPTION_FILE} " * Copyright (C) 2006-2024 wolfSSL Inc.\n")
file(APPEND ${OPTION_FILE} " *\n")
file(APPEND ${OPTION_FILE} " * This file is part of wolfSSL.\n")
file(APPEND ${OPTION_FILE} " *\n")
file(APPEND ${OPTION_FILE} " */\n\n")
file(APPEND ${OPTION_FILE} "#ifndef WOLFMQTT_OPTIONS_H\n")
file(APPEND ${OPTION_FILE} "#define WOLFMQTT_OPTIONS_H\n\n\n")
file(APPEND ${OPTION_FILE} "#ifdef __cplusplus\n")
file(APPEND ${OPTION_FILE} "extern \"C\" {\n")
file(APPEND ${OPTION_FILE} "#endif\n\n")

add_to_options_file("${WOLFMQTT_DEFINITIONS}" "${OPTION_FILE}")
# CMAKE_C_FLAGS is just a string of space-separated flags to pass to the C
# compiler. We need to replace those spaces with semicolons in order to treat it
# as a CMake list.
string(REPLACE " " ";" CMAKE_C_FLAGS_LIST "${CMAKE_C_FLAGS}")
add_to_options_file("${CMAKE_C_FLAGS_LIST}" "${OPTION_FILE}")

file(APPEND ${OPTION_FILE} "\n#ifdef __cplusplus\n")
file(APPEND ${OPTION_FILE} "}\n")
file(APPEND ${OPTION_FILE} "#endif\n\n\n")
file(APPEND ${OPTION_FILE} "#endif /* WOLFMQTT_OPTIONS_H */\n\n")

if(WIN32)
    target_compile_definitions(wolfmqtt PRIVATE
        "_WINDLL"
        )
endif(WIN32)

target_include_directories(wolfmqtt
    PUBLIC
    $<INSTALL_INTERFACE:include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    )


if (WOLFMQTT_EXAMPLES)
    add_library(mqtt_test_lib STATIC
        examples/mqttexample.c
        examples/mqttnet.c
        )
    if (WOLFMQTT_MT)
        target_link_libraries(mqtt_test_lib wolfmqtt pthread)
    else()
        target_link_libraries(mqtt_test_lib wolfmqtt)
    endif()

    function(add_mqtt_example name src)
        add_executable(${name}
            examples/${src}
            )
        target_link_libraries(${name} wolfmqtt mqtt_test_lib)
    endfunction()


    add_mqtt_example(mqttclient mqttclient/mqttclient.c)
    add_mqtt_example(mqttsimple mqttsimple/mqttsimple.c)
    add_mqtt_example(nbclient nbclient/nbclient.c)
    #add_mqtt_example(mqttuart mqttuart.c)
    add_mqtt_example(multithread multithread/multithread.c)
    add_mqtt_example(sn-client sn-client/sn-client.c)
    add_mqtt_example(sn-client_qos-1 sn-client/sn-client_qos-1.c)
    add_mqtt_example(sn-multithread sn-client/sn-multithread.c)
    add_mqtt_example(awsiot aws/awsiot.c)
    add_mqtt_example(wiot wiot/wiot.c)
    add_mqtt_example(azureiothub azure/azureiothub.c)
    add_mqtt_example(fwpush firmware/fwpush.c)
    add_mqtt_example(fwclient firmware/fwclient.c)
    add_mqtt_example(mqtt-pub pub-sub/mqtt-pub.c)
    add_mqtt_example(mqtt-sub pub-sub/mqtt-sub.c)
endif()

if (WOLFMQTT_BROKER)
    add_executable(mqtt_broker src/mqtt_broker.c)
    target_link_libraries(mqtt_broker wolfmqtt)
    target_include_directories(mqtt_broker PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>)
endif()

add_option("WOLFMQTT_UNIT_TESTS"
           "Build unit tests (only when wolfMQTT is the top-level project)"
           "yes" "yes;no")
# Only build tests when wolfMQTT is the top-level project, to avoid adding
# a test target to parent projects that consume wolfMQTT via add_subdirectory.
if(WOLFMQTT_UNIT_TESTS AND CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    enable_testing()
    add_executable(wolfmqtt_unit_tests
        tests/unit_test.c
        tests/test_framework.c
        tests/test_mqtt_packet.c
        tests/test_mqtt_client.c
    )
    target_include_directories(wolfmqtt_unit_tests BEFORE PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(wolfmqtt_unit_tests wolfmqtt)
    add_test(NAME wolfmqtt_unit_tests COMMAND wolfmqtt_unit_tests)

    if(UNIX AND WOLFMQTT_TLS)
        find_package(Threads REQUIRED)
        add_executable(wolfmqtt_tls_host_tests tests/test_mqtt_tls_host.c
            examples/mqttexample.c examples/mqttnet.c examples/mqttport.c)
        target_include_directories(wolfmqtt_tls_host_tests BEFORE PRIVATE
            ${CMAKE_CURRENT_BINARY_DIR})
        target_compile_definitions(wolfmqtt_tls_host_tests PRIVATE
            WOLFMQTT_TEST_CERT_DIR="${CMAKE_CURRENT_SOURCE_DIR}/certs")
        target_link_libraries(wolfmqtt_tls_host_tests wolfmqtt Threads::Threads)
        add_test(NAME wolfmqtt_tls_host_tests COMMAND wolfmqtt_tls_host_tests)
        set_tests_properties(wolfmqtt_tls_host_tests PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endif()

####################################################
# Installation
####################################################

include(GNUInstallDirs)

install(TARGETS wolfmqtt
        EXPORT  wolfmqtt-targets
        LIBRARY DESTINATION lib
        ARCHIVE DESTINATION lib
        RUNTIME DESTINATION bin
        )

# Install the export set
install(EXPORT wolfmqtt-targets
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/wolfmqtt
        FILE wolfmqtt-config.cmake)

# Install the headers
install(DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/wolfmqtt/
        DESTINATION include/wolfmqtt
        FILES_MATCHING PATTERN "*.h")
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/wolfmqtt/
        DESTINATION include/wolfmqtt
        FILES_MATCHING PATTERN "*.h")

# Print configuration
message("-----------------------------------------------")
message("wolfMQTT Configuration:")
message("\tBuild Version:       ${VERSION}")
message("\tDebug Build:         ${DEBUG_WOLFMQTT}")
message("\tNon-Blocking:        ${ENABLE_NONBLOCK}")
message("\tMQTT-SN:             ${ENABLE_MQTT_SN}")
message("\tMQTT v5:             ${ENABLE_MQTT_V5}")
message("\tTLS:                 ${ENABLE_TLS}")
message("\tWebSocket:           ${ENABLE_WEBSOCKET}")
message("\tExamples:            ${ENABLE_EXAMPLES}")
message("\tFirmware Examples:   ${ENABLE_FIRMWARE_EXAMPLES}")
message("\tMultithread:         ${ENABLE_MULTITHREAD}")
message("\tCurl:                ${ENABLE_CURL}")
message("\tBroker:              ${WOLFMQTT_BROKER}")
message("-----------------------------------------------")

####################################################
# SBOM
####################################################
# Same generator as `make sbom`. Hashes the installed wolfmqtt library
# and reads the generated wolfmqtt/options.h.
#   cmake -B build -DWOLFMQTT_TLS=no -DWOLFSSL_DIR=/path/to/wolfssl
#   cmake --build build --target sbom
# The toolkit is not in this tree. Read it from WOLFSSL_DIR/tools/sbom,
# or from SBOM_TOOLKIT, a wolfssl-compliance-tooling checkout whose files
# live under share/. SBOM_TOOLKIT is the override. A build with neither
# gets no sbom target. See docs/SBOM.md.
# A parent project keeps its own sbom target. A build with install rules
# disabled cannot stage the library, so it has no sbom target either.
# The curl backend defines ENABLE_MQTT_TLS and links libcurl. It does not
# reference a wolfSSL symbol.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
        AND NOT CMAKE_SKIP_INSTALL_RULES)
set(SBOM_TOOLKIT "" CACHE PATH
    "wolfssl-compliance-tooling checkout for the sbom target; overrides WOLFSSL_DIR")
set(_wolfmqtt_sbom_build "")
if(SBOM_TOOLKIT)
    set(_wolfmqtt_sbom_build "${SBOM_TOOLKIT}/share/build")
elseif(WOLFSSL_DIR AND EXISTS "${WOLFSSL_DIR}/tools/sbom/build/sbom.cmake")
    set(_wolfmqtt_sbom_build "${WOLFSSL_DIR}/tools/sbom/build")
endif()
if(_wolfmqtt_sbom_build AND NOT EXISTS "${_wolfmqtt_sbom_build}/sbom.cmake")
    message(FATAL_ERROR
        "sbom: ${_wolfmqtt_sbom_build}/sbom.cmake does not exist. "
        "See docs/SBOM.md.")
endif()
if(NOT _wolfmqtt_sbom_build)
    message(STATUS
        "sbom: no target. Set WOLFSSL_DIR to a wolfSSL tree with "
        "tools/sbom, or SBOM_TOOLKIT to a wolfssl-compliance-tooling "
        "checkout. See docs/SBOM.md.")
else()
if(WOLFMQTT_TLS AND NOT WOLFMQTT_CURL)
    set(_WOLFMQTT_SBOM_DEP_WOLFSSL yes)
else()
    set(_WOLFMQTT_SBOM_DEP_WOLFSSL no)
endif()
set(WOLFMQTT_SBOM_LICENSE "GPL-3.0-or-later" CACHE STRING
    "SPDX licence expression recorded in the SBOM")
set(WOLFMQTT_SBOM_LICENSE_TEXT "" CACHE FILEPATH
    "Licence text for a LicenseRef-* value of WOLFMQTT_SBOM_LICENSE")
include(${_wolfmqtt_sbom_build}/sbom.cmake)
set(_wolfmqtt_sbom_args
    NAME wolfmqtt
    VERSION_FILE ${CMAKE_CURRENT_SOURCE_DIR}/wolfmqtt/version.h
    VERSION_MACRO LIBWOLFMQTT_VERSION_STRING
    STAGE_TARGET wolfmqtt
    VALIDATE
    OPTIONS_H ${OPTION_FILE}
    LICENSE ${CMAKE_CURRENT_SOURCE_DIR}/LICENSE
    LICENSE_OVERRIDE ${WOLFMQTT_SBOM_LICENSE}
    ROOT ${CMAKE_CURRENT_SOURCE_DIR}
    DEP_WOLFSSL ${_WOLFMQTT_SBOM_DEP_WOLFSSL})
if(NOT WOLFMQTT_SBOM_LICENSE_TEXT STREQUAL "")
    list(APPEND _wolfmqtt_sbom_args LICENSE_TEXT ${WOLFMQTT_SBOM_LICENSE_TEXT})
endif()
# Record the wolfSSL version when this build points at a source tree or
# an install prefix. pkg-config supplies WOLFSSL_VERSION for the other path.
if(_WOLFMQTT_SBOM_DEP_WOLFSSL STREQUAL "yes")
    set(_WOLFMQTT_WOLFSSL_VERSION_H "")
    if(WITH_WOLFSSL AND EXISTS "${WITH_WOLFSSL}/include/wolfssl/version.h")
        set(_WOLFMQTT_WOLFSSL_VERSION_H "${WITH_WOLFSSL}/include/wolfssl/version.h")
    elseif(WITH_WOLFSSL AND EXISTS "${WITH_WOLFSSL}/wolfssl/version.h")
        set(_WOLFMQTT_WOLFSSL_VERSION_H "${WITH_WOLFSSL}/wolfssl/version.h")
    elseif(WITH_WOLFSSL_TREE AND EXISTS "${WITH_WOLFSSL_TREE}/wolfssl/version.h")
        set(_WOLFMQTT_WOLFSSL_VERSION_H "${WITH_WOLFSSL_TREE}/wolfssl/version.h")
    elseif(NOT wolfssl_VERSION AND NOT WOLFSSL_VERSION AND WOLFSSL_DIR
            AND EXISTS "${WOLFSSL_DIR}/wolfssl/version.h")
        set(_WOLFMQTT_WOLFSSL_VERSION_H "${WOLFSSL_DIR}/wolfssl/version.h")
    endif()
    if(_WOLFMQTT_WOLFSSL_VERSION_H)
        file(STRINGS "${_WOLFMQTT_WOLFSSL_VERSION_H}" _WOLFMQTT_WOLFSSL_VERSION_LINE
            REGEX "^#define[ \t]+LIBWOLFSSL_VERSION_STRING[ \t]+\"")
        if(_WOLFMQTT_WOLFSSL_VERSION_LINE MATCHES "\"([^\"]+)\"")
            list(APPEND _wolfmqtt_sbom_args DEP_VERSION "wolfssl=${CMAKE_MATCH_1}")
        endif()
    elseif(wolfssl_VERSION)
        # vcpkg find_package(wolfssl CONFIG) sets wolfssl_VERSION.
        list(APPEND _wolfmqtt_sbom_args DEP_VERSION "wolfssl=${wolfssl_VERSION}")
    elseif(WOLFSSL_VERSION)
        list(APPEND _wolfmqtt_sbom_args DEP_VERSION "wolfssl=${WOLFSSL_VERSION}")
    endif()
endif()
wolfssl_compliance_tooling_add_sbom(${_wolfmqtt_sbom_args})
endif()
endif()
