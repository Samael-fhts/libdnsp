# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)

project(libdnsp VERSION 0.0.1 LANGUAGES C)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "Use an out-of-source build: cmake -S . -B build")
endif()

include(GNUInstallDirs)
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(DNSP_BUILD_LIBRARY "Build the library with the Samba 4.22 SDK" ON)
option(DNSP_BUILD_TESTS "Build local and opt-in live C/C++ tests" OFF)

# Normal builds use the checked-in generated sources. Regeneration is explicit.
find_package(PIDL QUIET)
if(PIDL_FOUND)
    add_custom_target(regenerate-ndr
        COMMAND "${CMAKE_COMMAND}"
            "-DPIDL_EXECUTABLE=${PIDL_EXECUTABLE}"
            "-DDNSP_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DDNSP_OUTPUT_DIR=${CMAKE_CURRENT_SOURCE_DIR}/generated/gen_ndr"
            "-DDNSP_STAGE_DIR=${CMAKE_CURRENT_BINARY_DIR}/pidl-stage"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/GenerateNdr.cmake"
        COMMENT "Regenerating private DNS NDR codecs and RPC client"
        VERBATIM
    )
endif()

if(DNSP_BUILD_LIBRARY)
    add_subdirectory(src)
endif()

if(DNSP_BUILD_TESTS)
    if(NOT DNSP_BUILD_LIBRARY)
        message(FATAL_ERROR "DNSP_BUILD_TESTS requires DNSP_BUILD_LIBRARY")
    endif()

    # CMake and CTest can be packaged separately. Building tests does not
    # require the runner, but tell the user before they try to execute them.
    if(NOT EXISTS "${CMAKE_CTEST_COMMAND}")
        message(WARNING
            "CTest executable is unavailable: ${CMAKE_CTEST_COMMAND}. "
            "Tests can be built, but install CTest to run them (ALT: package ctest).")
    endif()

    enable_language(CXX)
    enable_testing()
    add_subdirectory(tests)
endif()
