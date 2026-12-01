# SPDX-License-Identifier: GPL-3.0-or-later
find_package(PkgConfig REQUIRED)

# Samba 4.22 uses libndr ABI 6; do not silently build with the older ABI 5 SDK.
pkg_check_modules(SAMBA REQUIRED IMPORTED_TARGET GLOBAL
    ndr>=6.0.0
    ndr_nbt
    dcerpc
    samba-credentials
    samba-hostconfig
    samba-util
    tevent
    talloc
)

find_library(DNSP_TEVENT_UTIL_LIBRARY NAMES tevent-util
    HINTS ${SAMBA_LIBRARY_DIRS} REQUIRED)
find_library(DNSP_SAMBA_ERRORS_LIBRARY NAMES samba-errors
    HINTS ${SAMBA_LIBRARY_DIRS} REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(KRB5 REQUIRED IMPORTED_TARGET GLOBAL krb5)

# ALT Samba provides the handwritten DNSSERVER helpers in this private library.
# Its ABI is tied to the installed Samba build, not to our public API.
find_library(DNSP_NDR_SAMBA_LIBRARY
    NAMES ndr-samba-private-samba
    HINTS ${SAMBA_LIBRARY_DIRS}
    PATH_SUFFIXES samba
    REQUIRED
)

add_library(dnsp SHARED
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
    "${PROJECT_SOURCE_DIR}/generated/gen_ndr/ndr_dnsp.c"
    "${PROJECT_SOURCE_DIR}/generated/gen_ndr/ndr_dnsserver.c"
    "${PROJECT_SOURCE_DIR}/generated/gen_ndr/ndr_dnsserver_c.c"
)

set_target_properties(dnsp PROPERTIES
    VERSION "${PROJECT_VERSION}"
    SOVERSION "${PROJECT_VERSION_MAJOR}"
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS YES
)

# The private dependency is outside the loader's default library directories.
# Keep its directory after installation, not only in CMake's build-tree RPATH.
get_filename_component(DNSP_SAMBA_PRIVATE_LIBRARY_DIR "${DNSP_NDR_SAMBA_LIBRARY}" DIRECTORY)
set_property(TARGET dnsp APPEND PROPERTY INSTALL_RPATH "${DNSP_SAMBA_PRIVATE_LIBRARY_DIR}")

target_include_directories(dnsp
    PUBLIC
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${PROJECT_SOURCE_DIR}"
        "${PROJECT_SOURCE_DIR}/generated"
)
target_link_libraries(dnsp PRIVATE
    PkgConfig::SAMBA
    PkgConfig::KRB5
    "${DNSP_NDR_SAMBA_LIBRARY}"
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
