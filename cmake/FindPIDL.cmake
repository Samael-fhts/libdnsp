# SPDX-License-Identifier: GPL-3.0-or-later
# PIDL reports an internal version (0.02), not its Samba package version.
find_program(PIDL_EXECUTABLE
    NAMES pidl
    DOC "Samba PIDL with matching Perl modules; must support the selected IDL snapshot"
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(PIDL REQUIRED_VARS PIDL_EXECUTABLE)
mark_as_advanced(PIDL_EXECUTABLE)

# Check the actual snapshot, including imports and both generation modes.
# Recheck on every configuration so replaced Perl modules cannot leave a
# cached success behind. Probe outputs are never used to build the library.
function(dnsp_check_pidl idl_directory sdk_version)
    set(check_directory "${PROJECT_BINARY_DIR}/CMakeFiles/pidl-check")
    set(generator_script "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/GenerateNdr.cmake")
    file(MAKE_DIRECTORY "${check_directory}")
    # Stale probe files must not make a non-generating executable pass.
    file(REMOVE_RECURSE "${check_directory}/stage" "${check_directory}/generated")

    message(STATUS "Checking PIDL generation for Samba SDK ${sdk_version}")
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            "-DPIDL_EXECUTABLE=${PIDL_EXECUTABLE}"
            "-DDNSP_IDL_DIR=${idl_directory}"
            "-DDNSP_OUTPUT_DIR=${check_directory}/generated"
            "-DDNSP_STAGE_DIR=${check_directory}/stage"
            -P "${generator_script}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE errors
        TIMEOUT 120
    )
    file(WRITE "${check_directory}/output.log" "${output}${errors}")

    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR
            "PIDL cannot generate the selected IDL during configuration (${result}).\n"
            "Samba SDK: ${sdk_version}\n"
            "IDL: ${idl_directory}\n"
            "Generator: ${PIDL_EXECUTABLE}\n"
            "Install a compatible samba-pidl package with its matching Perl modules, "
            "or set PIDL_EXECUTABLE to a compatible generator.\n"
            "No older IDL is selected automatically.\n"
            "Details: ${check_directory}/output.log\n"
            "${output}${errors}"
        )
    endif()

    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${PIDL_EXECUTABLE}" "${generator_script}"
        "${idl_directory}/dnsp.idl" "${idl_directory}/dnsserver.idl"
        "${idl_directory}/misc.idl" "${idl_directory}/idl_types.h"
    )
    message(STATUS "Checking PIDL generation for Samba SDK ${sdk_version} - works")
endfunction()
