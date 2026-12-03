# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)

project(libdnsp VERSION 0.0.1 LANGUAGES C)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "Use an out-of-source build: cmake -S . -B build")
endif()

include(GNUInstallDirs)
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(DNSP_BUILD_LIBRARY "Build the library with the Samba SDK" ON)
option(DNSP_BUILD_TESTS "Build local and opt-in live C/C++ tests" OFF)

if(DNSP_BUILD_LIBRARY)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SAMBA REQUIRED IMPORTED_TARGET GLOBAL
        ndr>=3.0.1 ndr_nbt dcerpc samba-credentials samba-hostconfig
        samba-util tevent talloc)

    # Public .pc versions (e.g. samba-util=0.0.1) are not Samba's version.
    # Read the header belonging to the SDK selected by pkg-config, never the
    # version of a possibly unrelated samba executable or the remote DC.
    find_file(DNSP_SAMBA_VERSION_HEADER samba/version.h
        PATHS ${SAMBA_INCLUDE_DIRS} NO_DEFAULT_PATH REQUIRED)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${DNSP_SAMBA_VERSION_HEADER}")
    file(STRINGS "${DNSP_SAMBA_VERSION_HEADER}" samba_version_defines
        REGEX "^#define SAMBA_VERSION_(MAJOR|MINOR|RELEASE)[ \t]+[0-9]+")
    foreach(part MAJOR MINOR RELEASE)
        string(REGEX MATCH "SAMBA_VERSION_${part}[ \t]+([0-9]+)" match "${samba_version_defines}")
        if(NOT match)
            message(FATAL_ERROR "Cannot read Samba ${part} from ${DNSP_SAMBA_VERSION_HEADER}")
        endif()
        set(samba_${part} "${CMAKE_MATCH_1}")
    endforeach()
    set(DNSP_SAMBA_VERSION "${samba_MAJOR}.${samba_MINOR}.${samba_RELEASE}")
    if(DNSP_SAMBA_VERSION VERSION_LESS 4.19)
        message(FATAL_ERROR "Samba ${DNSP_SAMBA_VERSION}: SDK 4.19 or newer is required")
    endif()

    set(DNSP_IDL_VARIANT AUTO CACHE STRING "IDL snapshot: AUTO, 4.19, 4.21 or 4.22 (override for compatibility checks)")
    set_property(CACHE DNSP_IDL_VARIANT PROPERTY STRINGS AUTO 4.19 4.21 4.22)
    if(DNSP_IDL_VARIANT STREQUAL "AUTO")
        if(DNSP_SAMBA_VERSION VERSION_LESS 4.21)
            set(idl_variant 4.19)
        elseif(DNSP_SAMBA_VERSION VERSION_LESS 4.22)
            set(idl_variant 4.21)
        else()
            set(idl_variant 4.22)
        endif()
    elseif(DNSP_IDL_VARIANT STREQUAL "4.19" OR DNSP_IDL_VARIANT STREQUAL "4.21" OR DNSP_IDL_VARIANT STREQUAL "4.22")
        set(idl_variant "${DNSP_IDL_VARIANT}")
    else()
        message(FATAL_ERROR "Invalid DNSP_IDL_VARIANT: ${DNSP_IDL_VARIANT}; use AUTO, 4.19, 4.21 or 4.22")
    endif()
    set(DNSP_IDL_DIR "${PROJECT_SOURCE_DIR}/samba/idl/${idl_variant}")
    message(STATUS "Samba SDK ${DNSP_SAMBA_VERSION}: using IDL ${idl_variant} (${DNSP_IDL_VARIANT})")

    find_package(PIDL REQUIRED)
    dnsp_check_pidl("${DNSP_IDL_DIR}" "${DNSP_SAMBA_VERSION}")
    set(DNSP_GENERATED_DIR "${PROJECT_BINARY_DIR}/generated")
    # PIDL 4.19 writes 'int ndr_flags'; newer generators use ndr_flags_type.
    # Match the selected SDK's declaration, independently of the IDL snapshot
    # and generator version. This only adapts C signatures, not the wire format.
    include(CheckCSourceCompiles)
    set(CMAKE_REQUIRED_LIBRARIES PkgConfig::SAMBA)
    check_c_source_compiles("#include <ndr.h>\nint main(void) { ndr_flags_type flags = NDR_SCALARS; (void)flags; return 0; }"
        DNSP_HAVE_NDR_FLAGS_TYPE)
    unset(CMAKE_REQUIRED_LIBRARIES)
    if(DNSP_HAVE_NDR_FLAGS_TYPE)
        set(DNSP_NDR_FLAGS_TYPE ndr_flags_type)
    else()
        set(DNSP_NDR_FLAGS_TYPE int)
    endif()
    configure_file("${PROJECT_SOURCE_DIR}/cmake/dnsp_ndr_compat.h.in"
        "${DNSP_GENERATED_DIR}/dnsp_ndr_compat.h" @ONLY)
    # Changing the selected snapshot or generator must invalidate Makefile
    # outputs too, even when both sets of IDL inputs predate those outputs.
    file(CONFIGURE OUTPUT "${PROJECT_BINARY_DIR}/ndr-config.txt"
        CONTENT "SDK=@DNSP_SAMBA_VERSION@\nIDL=@DNSP_IDL_DIR@\nPIDL=@PIDL_EXECUTABLE@\nFLAGS=@DNSP_NDR_FLAGS_TYPE@\n" @ONLY)
    set(ndr_outputs)
    foreach(name dnsp.h ndr_dnsp.h ndr_dnsp.c dnsserver.h ndr_dnsserver.h
            ndr_dnsserver.c ndr_dnsserver_c.h ndr_dnsserver_c.c)
        list(APPEND ndr_outputs "${DNSP_GENERATED_DIR}/gen_ndr/${name}")
    endforeach()
    add_custom_command(OUTPUT ${ndr_outputs}
        COMMAND "${CMAKE_COMMAND}"
            "-DPIDL_EXECUTABLE=${PIDL_EXECUTABLE}"
            "-DDNSP_IDL_DIR=${DNSP_IDL_DIR}"
            "-DDNSP_NDR_FLAGS_TYPE=${DNSP_NDR_FLAGS_TYPE}"
            "-DDNSP_OUTPUT_DIR=${DNSP_GENERATED_DIR}/gen_ndr"
            "-DDNSP_STAGE_DIR=${PROJECT_BINARY_DIR}/pidl-stage"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/GenerateNdr.cmake"
        DEPENDS "${PIDL_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/cmake/GenerateNdr.cmake"
            "${PROJECT_BINARY_DIR}/ndr-config.txt"
            "${DNSP_IDL_DIR}/dnsp.idl" "${DNSP_IDL_DIR}/dnsserver.idl"
            "${DNSP_IDL_DIR}/misc.idl" "${DNSP_IDL_DIR}/idl_types.h"
        COMMENT "Generating DNS NDR codecs and RPC client from IDL ${idl_variant}"
        VERBATIM
    )
    add_custom_target(generate-ndr DEPENDS ${ndr_outputs})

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
