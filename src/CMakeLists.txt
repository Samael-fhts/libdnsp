# SPDX-License-Identifier: GPL-3.0-or-later
find_library(DNSP_TEVENT_UTIL_LIBRARY NAMES tevent-util
    HINTS ${SAMBA_LIBRARY_DIRS} REQUIRED)
find_library(DNSP_SAMBA_ERRORS_LIBRARY NAMES samba-errors
    HINTS ${SAMBA_LIBRARY_DIRS} REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(KRB5 REQUIRED IMPORTED_TARGET GLOBAL krb5)

# Samba exports this loader but some SDKs omit its declaration from param.h.
# Refuse an unavailable implementation instead of publishing global settings.
include(CheckCSourceCompiles)
include(CMakePushCheckState)
cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_LIBRARIES PkgConfig::SAMBA)
check_c_source_compiles("
#include <stdbool.h>
#include <param.h>
extern bool lpcfg_load_no_global(struct loadparm_context *, const char *);
int main(void) { return lpcfg_load_no_global(0, \"\"); }
" DNSP_HAVE_LOAD_NO_GLOBAL)
cmake_pop_check_state()
if(NOT DNSP_HAVE_LOAD_NO_GLOBAL)
    message(FATAL_ERROR "The Samba SDK must provide lpcfg_load_no_global for isolated client configuration")
endif()

add_library(dnsp SHARED
    "${PROJECT_SOURCE_DIR}/include/libdnsp/dnsp.h"
    "${PROJECT_SOURCE_DIR}/include/libdnsp/error.h"
    "${PROJECT_SOURCE_DIR}/include/libdnsp/types.h"

    dnsp_private.h
    dnsp_client.c
    dnsp_zone.c
    dnsp_node.c
    dnsp_record.c
    dnsp_record_convert.c
    dnsp_result.c
    dnsp_name.c
    dnsp_error.c
    dnsp_rpc.c
    libdnsp.map
    "${DNSP_NDR_HELPERS_DIR}/ndr_dnsserver.c"
    "${DNSP_GENERATED_DIR}/gen_ndr/ndr_dnsp.c"
    "${DNSP_GENERATED_DIR}/gen_ndr/ndr_dnsserver.c"
    "${DNSP_GENERATED_DIR}/gen_ndr/ndr_dnsserver_c.c"
)

# Keep headers outside src/ in an explicit IDE group, not <Other Locations>.
source_group("Header Files\\Public API" FILES
    "${PROJECT_SOURCE_DIR}/include/libdnsp/dnsp.h"
    "${PROJECT_SOURCE_DIR}/include/libdnsp/error.h"
    "${PROJECT_SOURCE_DIR}/include/libdnsp/types.h"
)

add_dependencies(dnsp generate-ndr)

# The release major version identifies the compatible ABI line.
set_target_properties(dnsp PROPERTIES
    VERSION "${PROJECT_VERSION}"
    SOVERSION "${PROJECT_VERSION_MAJOR}"
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS YES
)

target_include_directories(dnsp
    PUBLIC
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${PROJECT_SOURCE_DIR}"
        "${DNSP_GENERATED_DIR}"
)
target_link_libraries(dnsp PRIVATE
    PkgConfig::SAMBA
    PkgConfig::KRB5
    "${DNSP_TEVENT_UTIL_LIBRARY}"
    "${DNSP_SAMBA_ERRORS_LIBRARY}"
    Threads::Threads
)
target_link_options(dnsp PRIVATE "LINKER:--no-undefined")
target_link_options(dnsp PRIVATE
    "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/libdnsp.map")
set_property(TARGET dnsp APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/libdnsp.map")

install(TARGETS dnsp EXPORT LibDnspTargets
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(FILES
    "${PROJECT_SOURCE_DIR}/include/libdnsp/dnsp.h"
    "${PROJECT_SOURCE_DIR}/include/libdnsp/error.h"
    "${PROJECT_SOURCE_DIR}/include/libdnsp/types.h"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/libdnsp"
)

include(CMakePackageConfigHelpers)
set(config_destination "${CMAKE_INSTALL_LIBDIR}/cmake/LibDnsp")
configure_package_config_file(
    "${PROJECT_SOURCE_DIR}/cmake/LibDnspConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/LibDnspConfig.cmake"
    INSTALL_DESTINATION "${config_destination}"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/LibDnspConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)
install(EXPORT LibDnspTargets
    FILE LibDnspTargets.cmake
    NAMESPACE LibDnsp::
    DESTINATION "${config_destination}"
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/LibDnspConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/LibDnspConfigVersion.cmake"
    DESTINATION "${config_destination}"
)

configure_file("${PROJECT_SOURCE_DIR}/cmake/libdnsp.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/libdnsp.pc" @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/libdnsp.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)
